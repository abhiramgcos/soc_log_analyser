#!/usr/bin/env bash
# Sequential model evaluation (one model in RAM at a time). Logs to tests/model_eval/sequence.log
set -u
cd "$(dirname "$0")/.."
BIN=${LLAMA_BIN:-$HOME/llama.cpp-build/src/build/bin}
LOG=tests/model_eval/sequence.log
mkdir -p tests/model_eval
wait_ok() { for i in $(seq 1 120); do curl -s -m 2 http://127.0.0.1:8091/health | grep -q '"ok"' && return 0; sleep 3; done; return 1; }
stop_srv() { for pid in $(pgrep -f "^$BIN/llama-server|^\./llama-server"); do kill "$pid"; done; sleep 3; }
echo "=== $(date +%T) Qwen3.5-4B thinking" >> $LOG
VULNSCAN_AI_THINKING=on ./venv/bin/python -I tests/model_compare.py Qwen3.5-4B-Q5_K_M-think http://127.0.0.1:8091 >> $LOG 2>&1
echo "=== $(date +%T) Qwen3.5-4B no-think (improved prompts)" >> $LOG
VULNSCAN_AI_THINKING=off ./venv/bin/python -I tests/model_compare.py Qwen3.5-4B-Q5_K_M-nothink-v2 http://127.0.0.1:8091 >> $LOG 2>&1
stop_srv
echo "=== $(date +%T) Foundation-Sec-1.1-8B" >> $LOG
nohup $BIN/llama-server -m "$HOME"/models/foundation-sec-1.1-8b-instruct-q4_k_m.gguf --alias Foundation-Sec-1.1-8B \
  --host 127.0.0.1 --port 8091 -c 8192 -t 4 -np 1 --jinja -ctk q8_0 -ctv q8_0 > /tmp/llama-fsec.log 2>&1 &
wait_ok || { echo "fsec server failed" >> $LOG; tail -20 /tmp/llama-fsec.log >> $LOG; exit 1; }
VULNSCAN_AI_THINKING=off ./venv/bin/python -I tests/model_compare.py Foundation-Sec-1.1-8B-Q4_K_M http://127.0.0.1:8091 >> $LOG 2>&1
stop_srv
echo "=== $(date +%T) ALL DONE" >> $LOG
