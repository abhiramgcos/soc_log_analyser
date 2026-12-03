#!/usr/bin/env bash
# Install the native llama.cpp build + a GGUF model as the `llama-server` systemd service.
#   install-llama-server.sh <model.gguf> <alias> [extra llama-server args...]
# The model file is MOVED into /opt/llama.cpp/models (same disk, saves space).
set -euo pipefail
BUILD=${LLAMA_BIN:-$HOME/llama.cpp-build/src/build/bin}
MODEL_SRC=${1:?usage: $0 <model.gguf> <alias> [args...]}
ALIAS=${2:?alias}
shift 2
ARGS="$*"
# Pi-safe memory caps unless given explicitly. llama.cpp's defaults (8 GiB host prompt cache, 32 context
# checkpoints per slot, ~50 MiB each for Qwen3.5's recurrent layers) can grow past the Pi's 8 GB RAM.
[[ " $ARGS " == *" --cache-ram "* || " $ARGS " == *" -cram "* ]] || ARGS="$ARGS --cache-ram 512"
[[ " $ARGS " == *" --ctx-checkpoints "* || " $ARGS " == *" -ctxcp "* ]] || ARGS="$ARGS --ctx-checkpoints 6 --checkpoint-min-step 512"
HERE=$(cd "$(dirname "$0")" && pwd)

id llama >/dev/null 2>&1 || sudo useradd -r -s /usr/sbin/nologin -d /opt/llama.cpp -M llama
sudo mkdir -p /opt/llama.cpp/bin /opt/llama.cpp/lib /opt/llama.cpp/models
sudo install -m 755 "$BUILD/llama-server" "$BUILD/llama-bench" "$BUILD/llama-cli" /opt/llama.cpp/bin/
sudo cp -a "$BUILD"/*.so* /opt/llama.cpp/lib/
NAME=$(basename "$MODEL_SRC")
if [[ "$MODEL_SRC" != /opt/llama.cpp/models/* ]]; then
  sudo mv "$MODEL_SRC" "/opt/llama.cpp/models/$NAME"
fi
sudo chmod 644 "/opt/llama.cpp/models/$NAME"
sudo tee /opt/llama.cpp/llama-server.env >/dev/null <<EOF
LLAMA_MODEL=/opt/llama.cpp/models/$NAME
LLAMA_ALIAS=$ALIAS
LLAMA_ARGS=$ARGS
EOF
sudo install -m 644 "$HERE/llama-server.service" /etc/systemd/system/llama-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now llama-server
sudo systemctl restart llama-server
echo "llama-server: $(systemctl is-active llama-server) - model $NAME, args: $ARGS"
