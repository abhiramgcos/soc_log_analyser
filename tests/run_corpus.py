import os, sys, traceback
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.scanner import scan
D = sys.argv[1]
for name in sorted(os.listdir(D)):
    try:
        with open(os.path.join(D, name), "rb") as f:
            r = scan([(name, f)])
    except Exception:
        print(f"!!! {name} CRASHED"); traceback.print_exc(); continue
    fm = r["files"][0]["formats"] if r["files"] else {}
    print(f"== {name}: lines={r['stats']['lines']} formats={fm} risk={r['risk']['score']} {r['risk']['level']} warn={r['warnings']}")
    for d in r["detections"]:
        print(f"   [{d['severity']:8}] {d['name'][:70]:70} att={','.join(d['attackers'])[:40]} vic={','.join(d['victims'])[:30]}")
