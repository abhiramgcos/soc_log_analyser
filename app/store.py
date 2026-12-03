"""Scan persistence (gzip JSON on disk, in-memory LRU) and background scan jobs."""
from __future__ import annotations

import gzip
import json
import os
import re
import secrets
import shutil
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from .scanner import Progress, scan

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("VULNSCAN_DATA", os.path.join(BASE, "data"))
SCANS = os.path.join(DATA, "scans")
TMP = os.path.join(DATA, "tmp")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,40}$")
MAX_SCANS = int(os.environ.get("VULNSCAN_MAX_SCANS", "300"))
MAX_AGE = float(os.environ.get("VULNSCAN_MAX_AGE_DAYS", "30")) * 86400
MAX_BYTES = int(float(os.environ.get("VULNSCAN_MAX_DECOMPRESSED_MB", "600")) * 2**20)
MAX_LINES = int(os.environ.get("VULNSCAN_MAX_LINES", "3000000"))


def valid_id(sid):
    return bool(sid) and bool(ID_RE.match(sid))


class Store:
    def __init__(self):
        os.makedirs(SCANS, exist_ok=True)
        shutil.rmtree(TMP, ignore_errors=True)
        os.makedirs(TMP, exist_ok=True)
        self.lock = threading.RLock()
        self.cache = OrderedDict()
        self.index_path = os.path.join(SCANS, "index.json")
        self.index = self._load_index()
        self.cleanup()

    # ----------------------------------------------------------- index
    def _load_index(self):
        try:
            with open(self.index_path) as f:
                data = json.load(f)
            return {e["id"]: e for e in data if valid_id(e.get("id")) and os.path.exists(self.path(e["id"]))}
        except (OSError, ValueError):
            return {}

    def _write_index(self):
        tmp = self.index_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(sorted(self.index.values(), key=lambda e: -e["created"]), f)
        os.replace(tmp, self.index_path)

    def path(self, sid):
        return os.path.join(SCANS, f"{sid}.json.gz")

    # ------------------------------------------------------------- CRUD
    def save(self, sid, result, client=None):
        data = json.dumps(result, separators=(",", ":")).encode()
        tmp = self.path(sid) + ".tmp"
        with gzip.open(tmp, "wb", compresslevel=5) as f:
            f.write(data)
        os.replace(tmp, self.path(sid))
        meta = result.get("meta", {})
        with self.lock:
            self.index[sid] = {
                "id": sid, "name": meta.get("name"), "created": meta.get("created", time.time()),
                "score": result["risk"]["score"], "level": result["risk"]["level"], "verdict": result["risk"]["verdict"],
                "detections": len(result["detections"]), "lines": result["stats"].get("lines"), "client": client,
            }
            self._write_index()
            self._remember(sid, result)
        self.cleanup()

    def _remember(self, sid, result):
        self.cache[sid] = result
        self.cache.move_to_end(sid)
        while len(self.cache) > 8:
            self.cache.popitem(last=False)

    def get(self, sid):
        if not valid_id(sid):
            return None
        with self.lock:
            if sid in self.cache:
                self.cache.move_to_end(sid)
                return self.cache[sid]
        try:
            with gzip.open(self.path(sid), "rb") as f:
                result = json.loads(f.read())
        except (OSError, ValueError):
            return None
        with self.lock:
            self._remember(sid, result)
        return result

    def update(self, sid, key, value):
        result = self.get(sid)
        if result is None:
            return False
        result[key] = value
        self.save(sid, result, client=self.index.get(sid, {}).get("client"))
        return True

    def delete(self, sid):
        if not valid_id(sid):
            return False
        with self.lock:
            self.cache.pop(sid, None)
            existed = self.index.pop(sid, None) is not None
            try:
                os.remove(self.path(sid))
                existed = True
            except OSError:
                pass
            self._write_index()
        return existed

    def list(self):
        with self.lock:
            return sorted(self.index.values(), key=lambda e: -e["created"])

    def cleanup(self):
        now = time.time()
        with self.lock:
            items = sorted(self.index.values(), key=lambda e: -e["created"])
            drop = [e["id"] for i, e in enumerate(items) if i >= MAX_SCANS or now - e["created"] > MAX_AGE]
        for sid in drop:
            self.delete(sid)


class Job:
    def __init__(self, sid, name, client, total_bytes):
        self.id = sid
        self.name = name
        self.client = client
        self.progress = Progress(total_bytes)
        self.status = "queued"
        self.error = None
        self.created = time.time()
        self.done_at = None

    def as_dict(self):
        d = {"scan_id": self.id, "status": self.status, "name": self.name, "progress": self.progress.as_dict()}
        if self.error:
            d["error"] = self.error
        return d


class Jobs:
    def __init__(self, store: Store):
        self.store = store
        self.jobs = {}
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
        self.lock = threading.Lock()

    def tmpdir(self, sid):
        d = os.path.join(TMP, sid)
        os.makedirs(d, exist_ok=True)
        return d

    def active(self):
        with self.lock:
            return sum(1 for j in self.jobs.values() if j.status in ("queued", "running"))

    def submit(self, sid, name, client, files, total_bytes, ai_model):
        job = Job(sid, name, client, total_bytes)
        with self.lock:
            self._purge()
            self.jobs[sid] = job
        job.future = self.pool.submit(self._run, job, files, ai_model)
        return job

    def get(self, sid):
        with self.lock:
            return self.jobs.get(sid)

    def _purge(self):
        now = time.time()
        for sid in [s for s, j in self.jobs.items() if j.done_at and now - j.done_at > 900]:
            self.jobs.pop(sid, None)

    def _run(self, job, files, ai_model):
        job.status = "running"
        opened = []
        try:
            for name, path in files:
                opened.append((name, open(path, "rb")))
            result = scan(opened, max_bytes=MAX_BYTES, max_lines=MAX_LINES, progress=job.progress)
            job.progress.stage = "saving"
            result["meta"] = {"scan_id": job.id, "name": job.name, "created": job.created,
                              "engine": "VulnScan IP 1.0", "ai_model": ai_model}
            result["ai"] = None
            self.store.save(job.id, result, client=job.client)
            job.progress.stage = "done"
            job.status = "done"
        except Exception as e:  # noqa: BLE001 - surface any parser crash to the client
            job.status = "error"
            job.error = f"{type(e).__name__}: {e}"[:400]
        finally:
            for _, f in opened:
                try:
                    f.close()
                except OSError:
                    pass
            shutil.rmtree(os.path.join(TMP, job.id), ignore_errors=True)
            job.done_at = time.time()
