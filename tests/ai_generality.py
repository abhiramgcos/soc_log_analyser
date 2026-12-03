"""Does the AI report stay accurate on logs other than the SOC lab sample?

Uploads each log to the running app (normal queue, so a visitor's own AI request is never cancelled),
asks for the default deep-thinking summary, and checks the answer against the rules engine's facts:
  * every IP in the report exists in the scan (no invented IPs)
  * no year is stated when the logs carry none, and otherwise only years inside the log's time span
  * the timeline has one bullet per fact-sheet item
  * the actions only name IPs the engine flagged
  * strong words (exploited / confirmed / compromised / successful) are listed for a human to review
The test scans are deleted afterwards; the report is written to tests/model_eval/.

    venv/bin/python tests/ai_generality.py OUT.md LOG [LOG ...]
"""
import json
import os
import re
import sys
import time

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import ai  # noqa: E402

BASE = os.environ.get("VULNSCAN_URL", "http://127.0.0.1:6969")
PAUSE = float(os.environ.get("PAUSE_S", "0"))     # seconds between logs (Groq free tier: 8K tokens/min)
RX_IP = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?!\d|\.\d)")
RX_YEAR = re.compile(r"(?<!CVE-)(?<![\d-])(19\d\d|20\d\d)(?![\d-])")
RX_STRONG = re.compile(r"\b(exploited|confirmed|compromised|successful(?:ly)?|succeeded|breach(?:ed)?)\b", re.I)


def wait_idle(c):
    while True:
        st = c.get(f"{BASE}/api/ai/status").json()
        if not st.get("busy") and not st.get("queue"):
            return
        print("   AI busy with someone else's request - waiting...", flush=True)
        time.sleep(15)


def section(text, name):
    m = re.search(rf"^##\s*{name}[^\n]*\n(.*?)(?=^##\s|\Z)", text, re.S | re.M | re.I)
    return m.group(1) if m else ""


def check(text, r):
    known = {i["ip"] for i in r["ips"]}
    for d in r["detections"]:
        known.update(d["attackers"])
        known.update(d["victims"])
    known.update(x["value"] for x in r["iocs"].get("ips", []))
    nets = {ip.rsplit(".", 1)[0] for ip in known if ip.count(".") == 3}
    out = []
    bad_ips = sorted({m.group(0) for m in RX_IP.finditer(text)
                      if m.group(1) not in known and not (m.group(2) and m.group(1).rsplit(".", 1)[0] in nets)})
    out.append(("No invented IPs", not bad_ips, ", ".join(bad_ips) or "all IPs are in the scan"))
    years = sorted(set(RX_YEAR.findall(text)))
    st = r["stats"]
    if st.get("year_assumed"):
        out.append(("No guessed year", not years, ", ".join(years) or "no year stated (logs carry none)"))
    elif st.get("time_start"):
        ok_years = {str(y) for y in range(time.gmtime(st["time_start"]).tm_year, time.gmtime(st["time_end"]).tm_year + 1)}
        wrong = [y for y in years if y not in ok_years]
        out.append(("Years match the logs", not wrong, ", ".join(wrong) or (", ".join(years) or "no year stated")))
    n_items = len(ai._fact_items(r))
    tl = section(text, "Attack timeline")
    bullets = len(re.findall(r"^\s*(?:[*\-•]|\d+\.)\s+\S", tl, re.M))
    if n_items:
        out.append(("Timeline bullets = fact items", bullets == n_items, f"{bullets} bullets for {n_items} items"))
    else:
        out.append(("No attack invented", bullets <= 1 and not r["detections"], tl.strip()[:120]))
    acts = section(text, "Immediate actions")
    flagged = {ip for d in r["detections"] for ip in d["attackers"]} | {
        m.group(1) for x in r["recommendations"] for m in RX_IP.finditer(x["title"] + " " + (x.get("command") or ""))}
    flagged |= {i["ip"] for i in r["ips"] if i["level"] in ("critical", "high") or "attacker" in i["roles"]}
    victims = {v for d in r["detections"] for v in d["victims"]}
    act_ips = {m.group(1) for m in RX_IP.finditer(acts)}
    stray = sorted(act_ips - flagged - victims)
    out.append(("Actions only name flagged IPs/hosts", not stray, ", ".join(stray) or f"{len(act_ips)} IPs, all flagged"))
    strong = [text[max(0, m.start() - 60):m.end() + 40].replace("\n", " ") for m in RX_STRONG.finditer(text)]
    return out, strong, n_items


def run(c, path):
    name = os.path.basename(path)
    with open(path, "rb") as f:
        r = c.post(f"{BASE}/api/scan", files=[("files", (name, f))], timeout=600).json()
    sid = r["meta"]["scan_id"]
    wait_idle(c)
    text, stats, err = [], {}, None
    with c.stream("POST", f"{BASE}/api/scans/{sid}/ai/summary?think=true", timeout=httpx.Timeout(900.0)) as s:
        for line in s.iter_lines():
            if not line.startswith("data: "):
                continue
            ev = json.loads(line[6:])
            if "t" in ev:
                text.append(ev["t"])
            elif ev.get("done"):
                stats = ev.get("stats") or {}
            elif ev.get("error"):
                err = ev["error"]
    return sid, r, "".join(text).strip(), stats, err


def main():
    out_md, logs = sys.argv[1], sys.argv[2:]
    rows, parts, used = [], [], []
    with httpx.Client(timeout=60.0) as c:
        for path in logs:
            name = os.path.basename(path)
            print(f"== {name}", flush=True)
            sid, r, text, stats, err = run(c, path)
            checks, strong, n_items = check(text, r) if text else ([("Answer produced", False, err or "empty")], [], 0)
            ok = all(x[1] for x in checks)
            for label, passed, detail in checks:
                print(f"   {'PASS' if passed else 'FAIL'} {label}: {detail}", flush=True)
            print(f"   {stats.get('model')} ({stats.get('engine')}): {stats.get('total_s')} s, {stats.get('tokens_per_s')} tok/s, "
                  f"{stats.get('tokens')} tokens incl. {stats.get('reasoning_tokens')} reasoning, strong words: {len(strong)}", flush=True)
            rows.append(f"| {name} | {', '.join(list(r['stats']['formats_named'])[:2])} | {r['risk']['level']} {r['risk']['score']} | "
                        f"{len(r['detections'])} / {n_items} | {'all pass' if ok else 'see below'} | {stats.get('total_s', '?')} s | "
                        f"{stats.get('model', '?')} |")
            parts.append(f"\n## {name}\n\nEngine: {r['risk']['level'].upper()} {r['risk']['score']}/100 - {r['headline']}\n\n"
                         + "\n".join(f"- {'PASS' if p else '**FAIL**'} {lbl}: {d}" for lbl, p, d in checks)
                         + ("\n- Strong words to review: " + " | ".join(f"`...{s.strip()}...`" for s in strong) if strong else
                            "\n- Strong words: none")
                         + f"\n- Speed: {json.dumps(stats)}\n\n<details><summary>AI report</summary>\n\n{text}\n\n</details>\n")
            c.delete(f"{BASE}/api/scans/{sid}")
            used.append(f"{stats.get('model', '?')} ({stats.get('engine', '?')})")
            if PAUSE and path != logs[-1]:
                time.sleep(PAUSE)          # stay under the cloud model's tokens-per-minute limit
    with open(out_md, "w") as f:
        f.write(f"# AI report accuracy on other logs (deep thinking; models used: {', '.join(sorted(set(used)))})\n\n"
                f"Generated {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC by `tests/ai_generality.py`.\n\n"
                "| Log | Format | Engine risk | Detections / fact items | Automatic checks | Time | Model |\n|---|---|---|---|---|---|---|\n"
                + "\n".join(rows) + "\n" + "".join(parts))
    print("wrote", out_md)


if __name__ == "__main__":
    main()
