# Choosing the local AI model for VulnScan IP (Raspberry Pi 5, 8 GB)

Task: turn the rules engine's facts (detections, IPs, times, MITRE IDs) into an accurate incident
report, and answer analyst questions about a scan. Quality and faithfulness matter more than speed.

## Constraints
- 4x Cortex-A76 @ 2.4 GHz, NEON + DotProd, **no** i8mm/SVE/SME. LPDDR4X bandwidth bounds generation speed.
- ~5 GB RAM free next to the desktop (Pi Connect), Claude sessions and the web app; ~8 GB free disk.
- So: <= ~5 GB model + KV cache. 8B models fit only at 4-bit and are tight; 4B-class is the sweet spot.

## Candidates (public data, late 2026)
| Model | Size (GGUF) | Notes |
|---|---|---|
| Qwen3.5-4B (Qwen, 2026) | 3.2 GB Q5_K_M | MMLU-Pro 79.1, IFEval 89.8 (card); hybrid Gated DeltaNet (24/32 layers linear attention -> tiny KV cache); native MTP head for speculative decoding in llama.cpp; thinking + non-thinking modes |
| Qwen3-4B-Instruct-2507 | 2.5 GB Q4_K_M | MMLU-Pro 69.6, IFEval 83.4 - superseded by Qwen3.5-4B |
| Gemma 4 E4B (Google) | 4.6-5.4 GB at 4-bit | MMLU-Pro 69.4; really 8B with per-layer embeddings -> big file, ~2.5-3 tok/s on Pi 5 |
| Foundation-Sec-1.1-8B-Instruct (Cisco) | 4.9 GB Q4_K_M | security-specialised Llama-3.1-8B; strong on security knowledge, older general base; RAM-tight, slower |
| qwen2.5:1.5b (previous) | 1.0 GB | fast but makes factual mistakes |

## Engine
llama.cpp v1.0.0 built natively on the Pi (`-DGGML_NATIVE=ON`: NEON + DotProd + fp16 kernels, ARM
weight repacking). KleidiAI was tested but GCC 12 crashes compiling it, and it only accelerates Q4_0
files anyway. Ollama bundles a generic llama.cpp; the native build is used instead via `llama-server`.

Sources: Qwen/Qwen3.5-4B and Qwen/Qwen3-4B-Instruct-2507 model cards (huggingface.co), Gemma 4 model card
(ai.google.dev/gemma/docs/core/model_card_4), Cisco Foundation-Sec model cards (huggingface.co/fdtn-ai),
llama.cpp server README (MTP speculative decoding, reasoning budget), Arm learning path on llama.cpp for Pi 5.

## Test results on this Pi (2026-11-25, `tests/model_compare.py`, outputs in `tests/model_eval/`)
Three tasks per model, same prompts: (1) incident summary of the SOC lab log, (2) a trap question
("was the SQL injection successful?" - correct answer: uncertain/no, the one HTTP 200 had the same
3412-byte body as the error pages and the attacker actually got in over SSH), (3) summary of a
different incident (nginx log: 5 attackers, exposed .env, web shell, rejected Log4Shell).

| Model (llama.cpp v1.0.0 native, MTP where available) | Summary 1 | Trap question | Summary 2 | Prompt / generation speed | Time per summary |
|---|---|---|---|---|---|
| qwen2.5:1.5b (previous, Ollama) | minor errors | **wrong** ("Yes") | **wrong year**, called an attacker "compromised", cut off | 60-117 / 7-8 tok/s | ~1.7 min |
| Foundation-Sec-1.1-8B Q4_K_M (Cisco) | "exfiltration of malware", "SQLi success" | **wrong** ("Yes") even with full evidence | **wrong year** (2022), vague | 6.5-8.5 / 1.6-1.8 tok/s | ~6 min |
| **Qwen3.5-4B Q5_K_M, fast mode** | accurate | correct ("Uncertain") | good actions, but overstated "successful" exploits once | 15 / 3.4-4.1 tok/s (MTP accept 50-76%) | ~2.5-3.5 min (~1.7 min with cached prompt) |
| **Qwen3.5-4B Q5_K_M, deep thinking** (chosen default) | accurate | correct ("Uncertain", cites 3412-byte match) | faithful: lists real status codes, no false success | 15 / 3.1-4.1 tok/s (MTP accept 61-82%) | ~7.5 min |
| **Same + evidence-tagged fact sheet** (final, see below; 1 run per log) | accurate, all 8 steps, SQLi = "attempts" | correct ("Uncertain", quotes the evidence; run with the v2 prompt) | faithful: all 10 detections, unconfirmed = "possible", engine's actions | 15.7 / 4.0 tok/s (MTP accept 72-84%) | ~8 min (prompt ~1.6-1.8K tokens) |

Raw llama-bench (4 threads): Qwen3.5-4B Q5_K_M pp512 = 14.9 tok/s, tg = 2.3 tok/s without MTP.
MTP speculative decoding lifts generation to 3.1-4.1 tok/s (1.4-1.8x). Pi 5 stayed at 2.4 GHz,
66 C, no throttling.

## Decision
**Qwen3.5-4B (Q5_K_M, Unsloth MTP build) on llama.cpp v1.0.0 (native build) with MTP speculative
decoding, deep thinking on by default** (1024-token thinking budget). The UI has a "Deep thinking"
switch per request for ~2.5x faster answers. The security-tuned 8B model was larger, 2x slower and
less faithful to the given facts - for summarising a rules engine's findings, general reasoning and
instruction following matter more than security pre-training.

## Making the answers faithful (2026-11-26)
A second deep-thinking run (`tests/model_eval/Qwen3.5-4B-Q5_K_M-think-v2.md`) showed the remaining failure
mode of a 4B model: it sometimes upgrades hedged evidence ("strong sign the endpoint is injectable" ->
"SQLi confirmed", "the attack may have SUCCEEDED" -> "XSS, LFI and SSRF exploited") and miscounts attackers.
A prompt rule alone fixed the SOC summary and the trap question, but not the nginx summary. So the fact
sheet itself now carries the evidence level:
- each detection is tagged `[UNCONFIRMED]` (possible success, HTTP 500s, same-size HTTP 200) or `[FAILED]`
  (rejected / blocked) from the rules engine's structured outcome, and the system prompt forbids upgrading them;
- attacker IPs, attacker infrastructure and compromised hosts are listed with their verdicts;
- the top 8 rules-engine actions are included and the timeline asks for exactly N bullets in time order.

Result with the tagged fact sheet (deep thinking, the default; checked in the web UI):
- nginx incident: all 10 detections in time order with the right IPs; web shell, SSRF and the other
  unconfirmed attacks are reported as "possible"; the 5 actions are the engine's (block 91.240.118.5,
  185.220.101.9 and 103.77.40.2, remove the web shell, remove the exposed secrets).
- SOC lab incident: all 8 steps, the SQL injection reported as "attempts", only listed actions;
  8.0 min from a cold prompt (prompt 15.7 tok/s, generation 4.0 tok/s, MTP acceptance 72%).
- Fast mode (thinking off) is better than before but can still overstate an unconfirmed finding
  ("successfully accessed a web shell"). Use Deep thinking for reports; fast mode is for quick questions.

Found on the way (rules engine, not AI): web attackers were never recommended for blocking - only scanners
were - so the most dangerous IPs were missing from the action list. Fixed: P1 block when the attack may
have succeeded, P2 otherwise; web shells get "remove it and find how it was uploaded"; rejected attempts
get a P3 "confirm not vulnerable"; distributed /24 scans get one subnet block.

## Memory on the Pi
llama.cpp's server defaults suit big machines: an 8 GiB host prompt cache (`--cache-ram`) and 32 context
checkpoints per slot. For Qwen3.5-4B a checkpoint is the recurrent state of the 24 Gated DeltaNet layers
(32 heads x 128 x 128 x fp32 = 2 MiB per layer, ~50 MiB), and a cached prompt carries its checkpoints too.
Measured: llama-server's anonymous memory grew from 3.7 GB after loading to 5.0 GB after two hours of use.
Now `--cache-ram 512 --ctx-checkpoints 6 --checkpoint-min-step 512` caps it near 4.6 GB while keeping the
two caches that matter: a repeated summary starts at once, and a follow-up question reuses the fact sheet.
(Raspberry Pi OS boots with `cgroup_disable=memory`, so systemd's MemoryMax is not enforced; the service
has `OOMScoreAdjust=500` so the kernel would stop the model server, which restarts, before anything else.)

Also tried: KleidiAI (GCC 12 internal compiler error; only accelerates Q4_0 anyway). Not chosen:
Gemma 4 E4B (4.6-5.4 GB files, MMLU-Pro 69 vs 79), Qwen3.5-9B (does not fit in free RAM),
thinking-mode reasoning models without a budget (minutes of tokens per answer on a Pi).

## Accuracy on logs other than the SOC sample (2026-11-26)
`tests/ai_generality.py` uploads logs to the running app, asks for the deep-thinking report and checks it against the
engine's facts (invented IPs, guessed or wrong years, one timeline bullet per fact item, actions only against flagged
IPs; strong words such as "compromised" are listed for a human). 8 logs: three public real-world logs (Loghub OpenSSH,
Loghub Thunderbird, Elastic's 10,000-line website log) and five other formats (Windows XML, CloudTrail, Suricata EVE,
iptables, shell history).

| Model | Automatic checks | Time per report | Notes |
|---|---|---|---|
| Qwen3.5-4B (local, deep thinking) | 8/8 logs pass | 4-6 min | one "possible ... confirmed" wording; once padded the actions with 3 generic steps |
| gpt-oss-120b on Groq (reasoning medium) | 8/8 logs pass (after the fixes below) | 1-3.5 s | first run wrote "2025" for a 2015 log in the timeline -> prompt now says to copy start times exactly |

Found by these runs and fixed in the engine (not the AI): a CloudTrail log where the IP that brute-forced `dev-ops` then
called `StopLogging` as `dev-ops` was not flagged as a compromise (no console login succeeded). Successful AWS API calls
made as a user from the IP that brute-forced that user now raise "Account compromised (AWS API use from attacking IP)".
Results: `tests/model_eval/generality-2026-11-26.md` (local), `tests/model_eval/generality-groq-2026-11-26.md` (Groq).

## Cloud option: gpt-oss-120b on Groq (2026-11-26)
On request, the AI analyst now uses `openai/gpt-oss-120b` on Groq whenever `GROQ_API_KEY` is set in `.env`
(117B MoE, 5.1B active; ~475 tokens/s, so a report takes 1-4 s instead of ~8 min on the Pi). It gets exactly the same
fact sheet, never raw logs; the site's privacy note says so while the cloud model is active. The local Qwen3.5-4B stays
loaded as the per-request fallback for Groq errors (rate limit 8K tokens/min and 1K requests/day on this account,
bad key, network). Measured on the real API: deltas carry `content` and `reasoning`; usage (with
`completion_tokens_details.reasoning_tokens`) arrives in the last chunk; the Pi must use IPv4.
