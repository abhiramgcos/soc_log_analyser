import asyncio, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.scanner import scan
from app import ai
r = scan([("soc_lab_logs.txt", open("tests/fixtures/soc_lab_logs.txt", "rb"))])
msgs = ai.summary_messages(r)
print("PROMPT CHARS", len(msgs[1]["content"]))
async def main():
    out = []
    async for ev in ai.stream(msgs):
        if "t" in ev: out.append(ev["t"])
        elif "done" in ev: print("STATS", ev["stats"])
        elif "error" in ev: print("ERROR", ev)
    print("".join(out))
asyncio.run(main())
