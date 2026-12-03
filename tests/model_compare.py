"""Compare local LLMs on VulnScan IP's real tasks.

usage: VULNSCAN_AI_THINKING=off python tests/model_compare.py <label> [llama_url]
Writes tests/model_eval/<label>.md with outputs + speed for:
  1. incident summary of the SOC lab sample
  2. a trap question (the 200 response to the SQLi had the same size as the error pages)
  3. incident summary of a different log (nginx corpus: 5 attackers, exposed .env, web shell)
"""
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
label = sys.argv[1]
if len(sys.argv) > 2:
    os.environ["LLAMA_URL"] = sys.argv[2]
os.environ.setdefault("VULNSCAN_AI_BACKEND", "llamacpp")
os.environ["VULNSCAN_MODEL"] = label

from app import ai  # noqa: E402  (env must be set first)
from app.scanner import scan  # noqa: E402

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
r1 = scan([("soc_lab_logs.txt", open(f"{BASE}/tests/fixtures/soc_lab_logs.txt", "rb"))])
r2 = scan([("nginx_access.log", open(f"{BASE}/tests/corpus/nginx_access.log", "rb"))])
r1["recommendations"], r2["recommendations"]  # noqa: B018 - make sure they exist

TASKS = [
    ("Summary: SOC lab incident", ai.summary_messages(r1), 720),
    ("Question: was the SQL injection successful?",
     ai.ask_messages(r1, "Was the SQL injection successful? Answer yes, no or uncertain first, then justify it only with the evidence.",
                     "198.51.100.42"), 320),
    ("Summary: nginx incident (different log)", ai.summary_messages(r2), 720),
]


async def run():
    out = [f"# {label}  (thinking={'on' if ai.THINKING else 'off'})\n"]
    for title, msgs, n in TASKS:
        text, reason, stats, err = [], [], {}, None
        t0 = time.time()
        async for ev in ai.stream(msgs, num_predict=n):
            if "t" in ev:
                text.append(ev["t"])
            elif "r" in ev:
                reason.append(ev["r"])
            elif ev.get("done"):
                stats = ev["stats"]
            elif "error" in ev:
                err = ev["error"]
        dt = time.time() - t0
        print(f"[{label}] {title}: {dt:.0f}s {stats} {err or ''}", flush=True)
        out.append(f"\n## {title}\n\n`{dt:.0f} s · {stats}`\n")
        if err:
            out.append(f"\n**ERROR:** {err}\n")
        if reason:
            out.append(f"\n<details><summary>reasoning ({len(''.join(reason))} chars)</summary>\n\n{''.join(reason)}\n</details>\n")
        out.append("\n" + "".join(text).strip() + "\n")
    os.makedirs(f"{BASE}/tests/model_eval", exist_ok=True)
    with open(f"{BASE}/tests/model_eval/{label}.md", "w") as f:
        f.write("".join(out))


asyncio.run(run())
