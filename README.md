# soc_log_analyser (VulnScan IP)

Log threat analyzer for the Raspberry Pi 5. Upload any log file (website or API). VulnScan IP then:
- finds every attacking IP
- names the attacks it made, mapped to MITRE ATT&CK
- rebuilds the attack on a timeline and a kill chain
- lists IOCs and response actions
- has an AI model write the incident summary: **gpt-oss-120b on Groq's cloud** when a Groq API key is set
  (only the detection facts are sent, never the raw logs), otherwise - and as automatic fallback - the **local**
  **Qwen3.5-4B** (Q5_K_M) on a native **llama.cpp** build with MTP speculative decoding and "deep thinking"
  (see `docs/model-choice.md` for the benchmark)

| | |
|---|---|
| Web app (LAN) | `http://<pi-address>:6969` |
| Public (optional) | any HTTPS tunnel or reverse proxy → port 6969 |
| API docs | `/docs` (Swagger) · `/redoc` |

## Install
```bash
git clone https://github.com/abhiramgcos/soc_log_analyser.git ~/vulnscan-ip && cd ~/vulnscan-ip
python3 -m venv venv && venv/bin/pip install -r requirements.txt
cp .env.example .env && chmod 600 .env      # optional: add a Groq API key
set -a; . ./.env; set +a
venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 6969
```
Then open http://127.0.0.1:6969. To run it at boot, edit the user and paths in `scripts/vulnscan-ip.service`
and install it in `/etc/systemd/system/`.

![Dashboard](docs/dashboard.png)

## Supported logs
Apache/Nginx/IIS access + error logs, auth.log/secure (sshd, sudo, su, cron, useradd), UFW/iptables/nftables,
Snort/Suricata fast alerts + EVE JSON, Windows Security events (XML/CSV/JSON exports), Zeek, auditd, Cisco ASA,
CEF/key=value firewalls, fail2ban, AWS VPC flow + CloudTrail, DNS query logs, generic JSON/CSV/syslog, shell history.
Syslog lines behind a prefix (exports, `grep` output, collectors) are recognised, and application logs (Android logcat,
Hadoop/Spark/log4j, HDFS, Tomcat, Zookeeper, OpenStack...) get a timeline from their own timestamp layouts.
Archives `.gz .zip .tar .tgz .bz2 .xz` and UTF-16 files are unpacked automatically.

### Accuracy on logs it was not written for
Besides its own test logs, the engine is checked against public real-world logs: the 16 Loghub system logs
(OpenSSH, Linux, Apache, Thunderbird, BGL, HPC, HDFS, Hadoop, Spark, Zookeeper, OpenStack, Windows CBS, Mac, Android,
HealthApp, Proxifier) and Elastic's 10,000-line Apache access log from a public website. Results (2026-11-26):
- SSH brute force: the 10 attacking IPs in OpenSSH and 22 in Linux are found, with failure counts that match a manual count;
  the one legitimate login is not flagged.
- Normal traffic is not reported as an attack: the public website log is "low risk" (35 bots probing WordPress/Joomla
  admin pages, all answered 404), and the 13 non-security logs report no threats.
- Fixed on the way: patterns no longer fire on User-Agent/Referer look-alikes (`; U; id)`, `Touch;`, Google
  redirect URLs), software downloads (`.tar.gz`) are not "secret backups", timestamps like `12:01:01` are not
  IPv6 addresses, the hourly cron run is not "persistence", a network-boot `tftp` service is not a "malware download",
  and SSH usernames cannot be crafted to blame another IP (the IP is always taken from the end of the sshd line).
- Logs that do not record the year (classic syslog) are reported without a year, so the AI never states a guessed one.

## API
```bash
curl -F "files=@/var/log/auth.log" -F "files=@access.log.gz" http://<pi-address>:6969/api/scan
curl --data-binary @ufw.log -H "Content-Type: text/plain" "http://<pi-address>:6969/api/scan?name=ufw.log"
# big files: start, then poll
curl -F "files=@big.log.gz" "http://<pi-address>:6969/api/scan?wait=false"     # -> {"scan_id": ...}
curl http://<pi-address>:6969/api/scans/<id>/status
curl http://<pi-address>:6969/api/scans/<id>            # full JSON result
curl -O http://<pi-address>:6969/api/scans/<id>/report.html   # printable report (Save as PDF)
```
Also available: `report.md`, `iocs.csv`, `ips.csv`, `result.json`, streaming AI endpoints `ai/summary` and `ai/ask` (SSE).

Limits (set in `scripts/vulnscan-ip.service`): 100 MB per upload (Cloudflare's own limit; compressed size
counts), 40 scans and 20 AI requests per hour per visitor IP, one scan at a time. Scans are kept 30 days (max 300).
Visitors only see their own scans (kept in their browser); the full list is visible from the LAN only.
To require a key on the public API set `VULNSCAN_API_KEY` + `VULNSCAN_REQUIRE_KEY=1` in the service file.

## Services
```bash
sudo systemctl status vulnscan-ip llama-server   # web app (port 6969) + local LLM (127.0.0.1:8081 only)
journalctl -u vulnscan-ip -f                     # web app logs
journalctl -u llama-server -f                    # model logs (speed, cache hits)
sudo systemctl restart vulnscan-ip               # after code changes
```

### Cloud AI (Groq, gpt-oss-120b)
With `GROQ_API_KEY` in `~/vulnscan-ip/.env` (mode 600, loaded by the service; never put keys in the unit
file or in code) the AI analyst uses `openai/gpt-oss-120b` on Groq: a report takes ~5-20 s instead of minutes.
```bash
# set / replace the key (input is hidden and stays out of shell history), then restart
read -rsp 'Groq API key: ' K && echo && (umask 077; f=~/vulnscan-ip/.env; touch "$f"; chmod 600 "$f"; \
  sed -i '/^GROQ_API_KEY=/d' "$f"; printf 'GROQ_API_KEY=%s\n' "$K" >> "$f") && unset K && sudo systemctl restart vulnscan-ip
curl -s 127.0.0.1:6969/api/ai/status            # "model":"gpt-oss-120b","cloud":true
# back to the local model only: remove the key (or put VULNSCAN_AI_BACKEND=llamacpp in .env), restart
sed -i '/^GROQ_API_KEY=/d' ~/vulnscan-ip/.env && sudo systemctl restart vulnscan-ip
```
- What leaves the Pi: the same fact sheet the local model gets (IPs, times, account names, hostnames, attack names,
  the engine's actions) - never raw log lines. The upload page and AI panel say so while Groq is active.
- "Deep thinking" maps to gpt-oss `reasoning_effort` medium (off = low). Model / effort: `GROQ_MODEL`,
  `GROQ_REASONING_EFFORT` in `.env`.
- Groq's limits (per account, e.g. 30 requests/min, 8K tokens/min, 1K requests/day for this model) cover ~2 reports a
  minute. If Groq rejects a request (rate limit, bad key, network), that request is answered by the local model on
  the Pi instead and the AI panel shows why. Set `VULNSCAN_AI_FALLBACK=off` to get the error instead.
- The local model keeps ~4 GB of RAM while it waits as the fallback. To free it: `sudo systemctl disable --now llama-server`
  (then a Groq failure is shown as an error).

### Local AI (llama.cpp)
- Engine: llama.cpp v1.0.0 compiled on this Pi (`-DGGML_NATIVE=ON`, ARM NEON + DotProd kernels), installed in `/opt/llama.cpp`,
  runs as user `llama`, listens on 127.0.0.1:8081 only. Source: `~/llama.cpp-build/src`.
- Model: `/opt/llama.cpp/models/Qwen3.5-4B-MTP-Q5_K_M.gguf` (3.2 GB, stays in RAM, ~100 s to load at boot).
- Flags: `/opt/llama.cpp/llama-server.env` (`--spec-type draft-mtp` speculative decoding, 8K context,
  `--reasoning-budget 1024` thinking tokens, and Pi-sized memory caps `--cache-ram 512 --ctx-checkpoints 6
  --checkpoint-min-step 512`: llama.cpp's defaults of an 8 GiB prompt cache and 32 checkpoints of ~50 MiB each
  would slowly fill the Pi's RAM). The model server uses ~3.7-4.6 GB; ~3 GB stays free.
- The model never reads raw logs: it gets a fact sheet from the rules engine in which every uncertain
  outcome is tagged `[UNCONFIRMED]` and every rejected one `[FAILED]`, plus the attacker list and the
  engine's top actions, so it cannot turn "may have succeeded" into "exploited".
- Speed on the Pi 5: reads the prompt at ~15 tok/s, writes at ~3-4 tok/s. A summary takes ~7-8 min with
  Deep thinking (default, the most faithful), or ~3 min with it switched off in the AI panel (faster, but may
  overstate unconfirmed findings). Follow-up questions reuse the cached fact sheet and start in ~25 s.
  Avoid running a browser on the Pi itself while it writes: the model uses all 4 cores, so the
  page's rendering halves its speed (browsing from another device is fine).
- Screenshots: `docs/dashboard.png`, `docs/ai-analyst.png`, `docs/ai-reasoning.png` (live thinking), `docs/report.png`.
- App settings (in `/etc/systemd/system/vulnscan-ip.service`): `VULNSCAN_AI_THINKING=on|off`,
  `VULNSCAN_AI_THINK_BUDGET`, `LLAMA_URL`, `VULNSCAN_MODEL` (display name).
- Change model: `scripts/install-llama-server.sh <file.gguf> <name> <llama-server flags>`, then set
  `VULNSCAN_MODEL` and restart vulnscan-ip. Re-run the comparison with `tests/model_compare.py`.
- Ollama is installed but disabled and its old model was deleted. To go back: `sudo systemctl enable --now ollama`,
  `ollama pull qwen2.5:1.5b`, then set `VULNSCAN_AI_BACKEND=ollama` and `VULNSCAN_MODEL=qwen2.5:1.5b`.

## Performance mode (camera off)
`scripts/perf-mode.sh` stopped and disabled the Pi camera (`roomcam.service`), printing (CUPS), ModemManager,
triggerhappy, Bluetooth and the second VNC server. Raspberry Pi Connect, SSH, networking and the desktop are untouched.
```bash
scripts/perf-mode.sh status
scripts/perf-mode.sh off      # restore the camera and everything else exactly as it was
scripts/perf-mode.sh on
```

## Layout
```
app/main.py        FastAPI app: API, rate limits, security headers, SSE
app/parsers.py     format detection + normalization (any log line -> Event)
app/signatures.py  attack payload / command signatures
app/detect.py      correlation engine: detections, IP risk, timeline, kill chain, IOCs, actions
app/knowledge.py   attack library (MITRE ATT&CK mapping, indicators, remediation)
app/ai.py          AI analyst: Groq cloud (gpt-oss-120b) or local llama.cpp, fallback between them, fact-only prompts, SSE
app/report.py      HTML / Markdown / CSV reports
app/static/        web UI (vanilla JS + SVG charts, no CDN)
scripts/           systemd units, llama.cpp installer, perf-mode.sh
tests/             run_sample.py (SOC lab log in tests/fixtures/), run_corpus.py tests/corpus  (17 log formats)
tests/model_compare.py  LLM benchmark on the Pi (outputs in tests/model_eval/)
tests/ai_generality.py  AI report accuracy on any logs you give it (checks IPs, years, timeline, actions)
docs/              model-choice.md (model research + benchmark), screenshots
```
