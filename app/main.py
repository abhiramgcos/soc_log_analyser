"""VulnScan IP - log threat analyzer for Raspberry Pi 5.

Run:  uvicorn app.main:app --host 0.0.0.0 --port 6969
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import json
import os
import re
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders, UploadFile

from . import ai, report
from .detect import is_internal
from .knowledge import library
from .store import Jobs, Store, valid_id

VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
MAX_UPLOAD = int(float(os.environ.get("VULNSCAN_MAX_UPLOAD_MB", "100")) * 2**20)
MAX_FILES = int(os.environ.get("VULNSCAN_MAX_FILES", "40"))
MAX_QUEUE = int(os.environ.get("VULNSCAN_MAX_QUEUE", "4"))
API_KEY = os.environ.get("VULNSCAN_API_KEY", "")
REQUIRE_KEY = os.environ.get("VULNSCAN_REQUIRE_KEY", "0") == "1"
SCAN_LIMIT = (int(os.environ.get("VULNSCAN_SCANS_PER_HOUR", "40")), 3600)
AI_LIMIT = (int(os.environ.get("VULNSCAN_AI_PER_HOUR", "20")), 3600)

DESCRIPTION = """
**VulnScan IP** analyses *any* log file - web access/error logs, SSH/auth, sudo, UFW/iptables, Snort/Suricata,
Windows events, Zeek, auditd, Cisco ASA, AWS VPC/CloudTrail, CEF, JSON, CSV or plain text (also `.gz`, `.zip`, `.tar`)
- and returns detected attacks (MITRE ATT&CK mapped), attacker IP profiles, a kill chain, a timeline,
IOCs and remediation steps. A small local AI model on the Raspberry Pi 5 writes the executive summary.

### Quick start
```bash
curl -F "files=@/var/log/auth.log" -F "files=@access.log.gz" https://YOUR-HOST/api/scan
curl --data-binary @suricata.json -H "Content-Type: text/plain" "https://YOUR-HOST/api/scan?name=suricata.json"
```
Large scans: add `?wait=false`, then poll `GET /api/scans/{id}/status` and fetch `GET /api/scans/{id}`.
"""

app = FastAPI(title="VulnScan IP API", version=VERSION, description=DESCRIPTION,
              docs_url="/docs", redoc_url="/redoc",
              openapi_tags=[{"name": "scan", "description": "Upload logs and get results"},
                            {"name": "reports", "description": "HTML / Markdown / CSV / JSON exports"},
                            {"name": "ai", "description": "Local AI analyst (Ollama on the Pi)"},
                            {"name": "info", "description": "Attack library, health and Pi status"}])
store = Store()
jobs = Jobs(store)


# ------------------------------------------------------------------ middleware
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


class SecurityMiddleware:
    """Security headers + early request-size rejection (pure ASGI: safe for streaming)."""

    def __init__(self, app_):
        self.app = app_

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        if scope["method"] in ("POST", "PUT"):
            for k, v in scope["headers"]:
                if k == b"content-length" and v.isdigit() and int(v) > MAX_UPLOAD + 2**20:
                    body = json.dumps({"detail": f"Upload too large: limit is {MAX_UPLOAD // 2**20} MB per request "
                                                 "(compress logs with gzip/zip - compressed size is what counts)."}).encode()
                    await send({"type": "http.response.start", "status": 413,
                                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
                    await send({"type": "http.response.body", "body": body})
                    return
        path = scope.get("path", "")
        docs = path.startswith(("/docs", "/redoc", "/openapi.json"))

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h.setdefault("X-Content-Type-Options", "nosniff")
                h.setdefault("Referrer-Policy", "no-referrer")
                h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                if not docs:
                    h.setdefault("Content-Security-Policy", CSP)
                    h.setdefault("X-Frame-Options", "DENY")
                if path.startswith("/api/") and "cache-control" not in h:
                    h["Cache-Control"] = "no-store"
            await send(message)
        await self.app(scope, receive, send_wrapper)


app.add_middleware(SecurityMiddleware)


# ------------------------------------------------------------------ helpers
class RateLimiter:
    def __init__(self):
        self.hits = defaultdict(deque)

    def check(self, key, limit, window):
        now = time.time()
        dq = self.hits[key]
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return int(window - (now - dq[0])) + 1
        dq.append(now)
        if len(self.hits) > 20000:
            for k in [k for k, v in self.hits.items() if not v][:5000]:
                self.hits.pop(k, None)
        return 0


limiter = RateLimiter()


def client_ip(request: Request):
    peer = request.client.host if request.client else "0.0.0.0"
    if is_internal(peer):                       # cloudflared / reverse proxy on the LAN
        cf = request.headers.get("cf-connecting-ip")
        if cf:
            return cf.strip()[:64]
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return peer


def is_public(request: Request):
    return bool(request.headers.get("cf-connecting-ip") or request.headers.get("cf-ray")
                or request.headers.get("x-forwarded-for"))


def has_key(request: Request):
    if not API_KEY:
        return False
    k = request.headers.get("x-api-key") or request.query_params.get("key") or ""
    return bool(k) and hmac.compare_digest(k, API_KEY)


def is_admin(request: Request):
    peer = request.client.host if request.client else ""
    return has_key(request) or (not is_public(request) and is_internal(peer))


def guard(request: Request, bucket=None):
    if REQUIRE_KEY and API_KEY and is_public(request) and not has_key(request):
        raise HTTPException(401, "API key required (X-API-Key header).")
    if bucket and not is_admin(request):
        limit, window = bucket
        wait = limiter.check(f"{id(bucket)}:{client_ip(request)}", limit, window)
        if wait:
            raise HTTPException(429, f"Rate limit reached - try again in {wait // 60 + 1} min.",
                                headers={"Retry-After": str(wait)})


def safe_name(name, default="upload.log"):
    name = (name or default).replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip() or default
    return name[:120]


def copy_limited(src, dst_path, remaining):
    n = 0
    with open(dst_path, "wb") as out:
        while True:
            chunk = src.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            if n > remaining:
                raise ValueError("too large")
            out.write(chunk)
    return n


def get_result(sid):
    if not valid_id(sid):
        raise HTTPException(404, "Unknown scan id")
    r = store.get(sid)
    if r is None:
        job = jobs.get(sid)
        if job and job.status in ("queued", "running"):
            raise HTTPException(409, "Scan still running - poll /status")
        raise HTTPException(404, "Scan not found (it may have expired)")
    return r


def sse(agen, on_done=None):
    """Wrap an async generator of dicts as Server-Sent Events, with keep-alives so
    proxies (Cloudflare: 100 s idle limit) never time out while the model loads."""
    async def gen():
        q: asyncio.Queue = asyncio.Queue()

        async def pump():
            try:
                async for item in agen:
                    await q.put(item)
            except Exception as e:  # noqa: BLE001
                await q.put({"error": f"{type(e).__name__}: {e}"[:300]})
            finally:
                await q.put(None)
        task = asyncio.create_task(pump())
        text = []
        stats = None
        try:
            yield ": connected\n\n"
            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=8)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if item is None:
                    break
                if "t" in item:
                    text.append(item["t"])
                if item.get("done"):
                    stats = item.get("stats")
                yield f"data: {json.dumps(item)}\n\n"
            if on_done and stats is not None:
                await on_done("".join(text), stats)
        finally:
            task.cancel()
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"})


# ------------------------------------------------------------------ pages
@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(os.path.join(STATIC, "index.html"), headers={"Cache-Control": "no-cache"})


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return FileResponse(os.path.join(STATIC, "favicon.svg"), media_type="image/svg+xml")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


# ------------------------------------------------------------------ scan API
@app.post("/api/scan", tags=["scan"], summary="Scan uploaded logs (multipart files, raw body or JSON)",
          responses={200: {"description": "Finished analysis (when it completes within ~75 s)"},
                     202: {"description": "Accepted - poll the status URL"}, 413: {"description": "Too large"},
                     429: {"description": "Rate limited / server busy"}})
async def api_scan(request: Request,
                   wait: bool = Query(True, description="Wait for the result (up to ~75 s). false = return 202 at once."),
                   name: str | None = Query(None, description="Display name for raw-body uploads"),
                   warmup: bool = Query(False, description="Pre-load the AI model while scanning")):
    """Send logs in any of these ways:

    * **multipart/form-data** - one or more `files` fields (any name works) and/or a `text` field with pasted logs
    * **raw body** - `--data-binary @file.log` with any content type (`text/plain`, `application/gzip`, ...)
    * **JSON** - `{"text": "<log lines>", "name": "optional.log"}`

    Archives (`.gz .zip .tar .tgz .bz2 .xz`) are unpacked automatically. Limit: 100 MB per request.
    """
    guard(request, SCAN_LIMIT)
    if jobs.active() >= MAX_QUEUE:
        raise HTTPException(429, "The Pi is busy with other scans - please retry in a minute.", headers={"Retry-After": "30"})
    sid = store_id()
    tmp = jobs.tmpdir(sid)
    files, total = [], 0
    ctype = request.headers.get("content-type", "")
    try:
        if ctype.startswith("multipart/form-data"):
            form = await request.form(max_files=MAX_FILES, max_fields=20, max_part_size=MAX_UPLOAD)
            try:
                for key, val in form.multi_items():
                    if isinstance(val, UploadFile):
                        if not val.filename and not val.size:
                            continue
                        path = os.path.join(tmp, f"{len(files):03d}")
                        n = await run_in_threadpool(copy_limited, val.file, path, MAX_UPLOAD - total)
                        if n:
                            files.append((safe_name(val.filename), path))
                            total += n
                    elif isinstance(val, str) and val.strip() and key in ("text", "logs", "log", "content"):
                        data = val.encode("utf-8", "replace")
                        if total + len(data) > MAX_UPLOAD:
                            raise ValueError("too large")
                        path = os.path.join(tmp, f"{len(files):03d}")
                        with open(path, "wb") as f:
                            f.write(data)
                        files.append(("pasted-logs.txt", path))
                        total += len(data)
            finally:
                await form.close()
        elif ctype.startswith("application/json"):
            raw = await request.body()
            if len(raw) > MAX_UPLOAD:
                raise ValueError("too large")
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = None
            if isinstance(obj, dict) and isinstance(obj.get("text") or obj.get("logs"), str):
                data = (obj.get("text") or obj.get("logs")).encode("utf-8", "replace")
                nm = safe_name(obj.get("name"), "pasted-logs.txt")
            elif isinstance(obj, dict) and isinstance(obj.get("files"), list):
                for i, fobj in enumerate(obj["files"][:MAX_FILES]):
                    content = fobj.get("content") or ""
                    data = base64.b64decode(content) if fobj.get("base64") else content.encode("utf-8", "replace")
                    path = os.path.join(tmp, f"{i:03d}")
                    with open(path, "wb") as f:
                        f.write(data)
                    files.append((safe_name(fobj.get("name"), f"file{i}.log"), path))
                    total += len(data)
                data = None
            else:
                data, nm = raw, safe_name(name, "upload.json")       # a JSON log file posted as-is
            if data is not None and data.strip():
                path = os.path.join(tmp, "000")
                with open(path, "wb") as f:
                    f.write(data)
                files.append((nm, path))
                total += len(data)
        else:
            path = os.path.join(tmp, "000")
            with open(path, "wb") as f:
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > MAX_UPLOAD:
                        raise ValueError("too large")
                    f.write(chunk)
            if total:
                files.append((safe_name(name or request.headers.get("x-filename"), "upload.log"), path))
    except ValueError as e:
        jobs_cleanup(sid)
        if "too large" in str(e):
            raise HTTPException(413, f"Upload too large: limit is {MAX_UPLOAD // 2**20} MB per request.")
        raise HTTPException(400, f"Could not read the upload: {e}")
    except Exception as e:  # noqa: BLE001 - malformed multipart etc.
        jobs_cleanup(sid)
        raise HTTPException(400, f"Could not read the upload: {type(e).__name__}")
    if not files or total == 0:
        jobs_cleanup(sid)
        raise HTTPException(400, "No log data received. Send files as multipart 'files', a 'text' field, or a raw body.")
    display = files[0][0] if len(files) == 1 else f"{files[0][0]} + {len(files) - 1} more"
    return await start_job(sid, display, request, files, total, wait, warmup)


def store_id():
    import secrets
    return secrets.token_urlsafe(12)


def jobs_cleanup(sid):
    import shutil
    shutil.rmtree(os.path.join(jobs.tmpdir(sid)), ignore_errors=True)


async def start_job(sid, display, request, files, total, wait, warmup):
    job = jobs.submit(sid, display, client_ip(request), files, total, ai.MODEL)
    if warmup:
        asyncio.create_task(ai.warmup())
    if wait:
        t0 = time.time()
        while job.status in ("queued", "running") and time.time() - t0 < 75:
            await asyncio.sleep(0.2)
        if job.status == "done":
            return JSONResponse(store.get(sid))
        if job.status == "error":
            raise HTTPException(422, f"Analysis failed: {job.error}")
    return JSONResponse(status_code=202, content={**job.as_dict(), "status_url": f"/api/scans/{sid}/status",
                                                  "result_url": f"/api/scans/{sid}"})


@app.get("/api/scans/{sid}/status", tags=["scan"], summary="Progress of a running scan")
async def api_status(sid: str):
    if not valid_id(sid):
        raise HTTPException(404, "Unknown scan id")
    job = jobs.get(sid)
    if job:
        return job.as_dict()
    if store.get(sid) is not None:
        return {"scan_id": sid, "status": "done"}
    raise HTTPException(404, "Unknown scan id")


@app.get("/api/scans/{sid}", tags=["scan"], summary="Full analysis result")
async def api_result(sid: str, request: Request):
    guard(request)
    return JSONResponse(get_result(sid))


@app.delete("/api/scans/{sid}", tags=["scan"], summary="Delete a scan")
async def api_delete(sid: str, request: Request):
    guard(request)
    if not store.delete(sid):
        raise HTTPException(404, "Scan not found")
    return {"deleted": sid}


@app.get("/api/scans", tags=["scan"], summary="List all stored scans (owner only: LAN or API key)")
async def api_list(request: Request):
    if not is_admin(request):
        raise HTTPException(403, "Listing all scans is only available on the local network or with the API key. "
                                 "Your own scans are remembered in your browser.")
    return store.list()


# ------------------------------------------------------------------ reports
def _dl(request, filename):
    return {"Content-Disposition": f'{"attachment" if request.query_params.get("download") else "inline"}; filename="{filename}"'}


def _fname(r, ext):
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (r.get("meta", {}).get("name") or "scan"))[:50]
    return f"vulnscan_{base}_{r.get('meta', {}).get('scan_id', '')}.{ext}"


@app.get("/api/scans/{sid}/report.html", tags=["reports"], summary="Printable HTML incident report (Save as PDF)")
async def api_report_html(sid: str, request: Request):
    guard(request)
    r = get_result(sid)
    html_ = await run_in_threadpool(report.render_html, r)
    headers = _dl(request, _fname(r, "html"))
    headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"
    return Response(html_, media_type="text/html; charset=utf-8", headers=headers)


@app.get("/api/scans/{sid}/report.md", tags=["reports"], summary="Markdown incident report")
async def api_report_md(sid: str, request: Request):
    guard(request)
    r = get_result(sid)
    return Response(report.render_md(r), media_type="text/markdown; charset=utf-8", headers=_dl(request, _fname(r, "md")))


@app.get("/api/scans/{sid}/iocs.csv", tags=["reports"], summary="Indicators of compromise (CSV)")
async def api_iocs(sid: str, request: Request):
    guard(request)
    r = get_result(sid)
    return Response(report.render_iocs_csv(r), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(r, "iocs.csv")}"'})


@app.get("/api/scans/{sid}/ips.csv", tags=["reports"], summary="IP intelligence table (CSV)")
async def api_ips(sid: str, request: Request):
    guard(request)
    r = get_result(sid)
    return Response(report.render_ips_csv(r), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(r, "ips.csv")}"'})


@app.get("/api/scans/{sid}/result.json", tags=["reports"], summary="Full result as a JSON download")
async def api_json(sid: str, request: Request):
    guard(request)
    r = get_result(sid)
    return Response(json.dumps(r, indent=1), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{_fname(r, "json")}"'})


# ------------------------------------------------------------------ AI
class AskBody(BaseModel):
    question: str = Field(..., min_length=2, max_length=600, examples=["Which account was compromised and how?"])
    ip: str | None = Field(None, max_length=64, description="Optional IP to focus on")
    think: bool | None = Field(None, description="Deep thinking: slower, more careful reasoning (default: server setting)")


@app.get("/api/ai/status", tags=["ai"], summary="Local model name, status and size")
async def api_ai_status():
    return await ai.status()


@app.post("/api/ai/warmup", tags=["ai"], summary="Load the model into RAM ahead of time")
async def api_ai_warmup(request: Request):
    guard(request)
    asyncio.create_task(ai.warmup())
    return {"ok": True, "model": ai.MODEL}


@app.post("/api/scans/{sid}/ai/summary", tags=["ai"], summary="Stream an AI executive summary (Server-Sent Events)")
async def api_ai_summary(sid: str, request: Request,
                         think: bool | None = Query(None, description="Deep thinking (slower, more accurate)")):
    guard(request, AI_LIMIT)
    r = get_result(sid)

    async def save(text, stats):
        if text.strip():
            await run_in_threadpool(store.update, sid, "ai", {"model": (stats or {}).get("model") or ai.MODEL, "summary": text.strip(),
                                                              "generated": time.time(), "stats": stats})
    return sse(ai.stream(ai.summary_messages(r), think=think), on_done=save)


@app.post("/api/scans/{sid}/ai/ask", tags=["ai"], summary="Ask the local AI about this scan (Server-Sent Events)")
async def api_ai_ask(sid: str, body: AskBody, request: Request):
    guard(request, AI_LIMIT)
    r = get_result(sid)
    return sse(ai.stream(ai.ask_messages(r, body.question, body.ip), num_predict=360, think=body.think))


# ------------------------------------------------------------------ info
@app.get("/api/attacks", tags=["info"], summary="Every attack type VulnScan IP can detect")
async def api_attacks():
    return library()


@app.get("/api/health", tags=["info"], summary="Health check")
async def api_health():
    return {"status": "ok", "version": VERSION, "model": ai.MODEL, "time": time.time()}


_cpu_prev = None
_sys_cache = (0.0, None)


def _read(path, default=""):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return default


def _system():
    global _cpu_prev
    vals = list(map(int, _read("/proc/stat", "cpu 0 0 0 0 0").split("\n", 1)[0].split()[1:]))
    idle, total = vals[3] + (vals[4] if len(vals) > 4 else 0), sum(vals)
    cpu = None
    if _cpu_prev and total > _cpu_prev[1]:
        cpu = round(100.0 * (1 - (idle - _cpu_prev[0]) / (total - _cpu_prev[1])), 1)
    _cpu_prev = (idle, total)
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            mem[k] = int(v.split()[0]) * 1024
    temp = _read("/sys/class/thermal/thermal_zone0/temp").strip()
    load = _read("/proc/loadavg", "0 0 0").split()[:3]
    return {
        "model": _read("/proc/device-tree/model").strip("\x00\n ") or "Linux host",
        "cpu_percent": cpu, "cores": os.cpu_count(), "load": [float(x) for x in load],
        "temp_c": round(int(temp) / 1000, 1) if temp.isdigit() else None,
        "mem_total": mem.get("MemTotal"), "mem_available": mem.get("MemAvailable"),
        "uptime_s": int(float(_read("/proc/uptime", "0 0").split()[0])),
        "perf_mode": os.path.exists(os.path.join(os.path.dirname(HERE), "data", "perf-mode.state")),
        "scans_running": jobs.active(),
    }


@app.get("/api/system", tags=["info"], summary="Raspberry Pi status (CPU, temperature, RAM)")
async def api_system():
    global _sys_cache
    now = time.time()
    if now - _sys_cache[0] > 2 or _sys_cache[1] is None:
        _sys_cache = (now, _system())
    return _sys_cache[1]
