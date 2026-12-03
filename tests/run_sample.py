import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.scanner import scan
path = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/soc_lab_logs.txt"
with open(path, "rb") as f:
    r = scan([(path.rsplit("/", 1)[-1], f)])
print("duration_ms", r["duration_ms"], "| lines", r["stats"]["lines"], "| events", r["stats"]["events"], "| formats", r["stats"]["formats"])
print("RISK", r["risk"])
print("HEADLINE", r["headline"])
print("SEV", r["severity_counts"])
for d in r["detections"]:
    print(f'{d["id"]} [{d["severity"]:8}|{d["confidence"]:6}] {d["stage_label"]:20} {d["name"]}  n={d["count"]} att={d["attackers"]} vic={d["victims"]}')
    print("     ", d["summary"])
print("--- IPs")
for i in r["ips"][:12]:
    print(f'{i["ip"]:16} {i["verdict"]:38} score={i["score"]:3} lvl={i["level"]:8} roles={i["roles"]} ev={i["events"]}')
print("--- chain", [(c["label"], c["severity"]) for c in r["kill_chain"] if c["observed"]])
print("--- recs"); [print(" ", x["priority"], x["title"], "|", x["command"]) for x in r["recommendations"]]
print("--- iocs", json.dumps(r["iocs"]))
print("--- timeline step", r["timeline"]["step"], "n", r["timeline"]["n"], {k: sum(v) for k, v in r["timeline"]["series"].items()})
print("warnings", r["warnings"], "| notable", len(r["notable_events"]), "| json size", len(json.dumps(r)))
