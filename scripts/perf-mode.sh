#!/usr/bin/env bash
# perf-mode.sh: free CPU/RAM on the Pi 5 for VulnScan IP + the local AI model.
#
#   perf-mode.sh on       stop + disable the services below (remembers what it changed)
#   perf-mode.sh off      restore exactly what "on" changed (camera, printing, ...)
#   perf-mode.sh status   show the current state
#
# Never touched: Raspberry Pi Connect (rpi-connect*), SSH, networking, the desktop
# session (Pi Connect screen sharing and `claude remote-control` run inside it),
# avahi (.local names), cron, time sync, swap.
set -euo pipefail

STATE_FILE="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)/data/perf-mode.state"

# unit:reason
UNITS=(
  "roomcam.service:Pi 5 camera (RoomCam live view, YOLO detection, AV1 recording)"
  "cups.path:printing"
  "cups.socket:printing"
  "cups.service:printing"
  "cups-browsed.service:network printer discovery"
  "ModemManager.service:cellular/USB modem manager"
  "triggerhappy.socket:hotkey daemon"
  "triggerhappy.service:hotkey daemon"
  "bluetooth.service:Bluetooth (no devices connected)"
  "hciuart.service:Bluetooth UART"
  "wayvnc-control.service:second VNC server (Pi Connect uses its own)"
  "wayvnc.service:second VNC server on :5900 (Pi Connect uses its own)"
)

cmd="${1:-status}"

status() {
  printf '%-26s %-10s %-10s %s\n' UNIT ACTIVE ENABLED PURPOSE
  for entry in "${UNITS[@]}"; do
    u="${entry%%:*}"; why="${entry#*:}"
    printf '%-26s %-10s %-10s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)" \
      "$(systemctl is-enabled "$u" 2>/dev/null || true)" "$why"
  done
  echo
  printf 'Kept running: rpi-connect=%s  ssh=%s  vulnscan-ip=%s  ollama=%s\n' \
    "$(systemctl --user is-active rpi-connect 2>/dev/null || echo '?')" \
    "$(systemctl is-active ssh 2>/dev/null || true)" \
    "$(systemctl is-active vulnscan-ip 2>/dev/null || true)" \
    "$(systemctl is-active ollama 2>/dev/null || true)"
}

on() {
  # snapshot every unit first: stopping one (e.g. cups.socket) can stop others
  : > "$STATE_FILE.tmp"
  for entry in "${UNITS[@]}"; do
    u="${entry%%:*}"
    systemctl cat "$u" >/dev/null 2>&1 || continue
    echo "$u $(systemctl is-active "$u" 2>/dev/null || true) $(systemctl is-enabled "$u" 2>/dev/null || true)" >> "$STATE_FILE.tmp"
  done
  while read -r u _ _; do
    sudo systemctl disable --now "$u" >/dev/null 2>&1 || sudo systemctl stop "$u" || true
    echo "off: $u"
  done < "$STATE_FILE.tmp"
  # keep the original snapshot if "on" is run twice
  if [[ -s "$STATE_FILE" ]]; then rm -f "$STATE_FILE.tmp"; else mv "$STATE_FILE.tmp" "$STATE_FILE"; fi
  echo "Performance mode ON. Restore with: $0 off"
}

off() {
  if [[ ! -s "$STATE_FILE" ]]; then echo "Nothing recorded to restore."; exit 0; fi
  while read -r u was_active was_enabled; do
    [[ "$was_enabled" == "enabled" ]] && sudo systemctl enable "$u" >/dev/null 2>&1 || true
    [[ "$was_active" == "active" ]] && sudo systemctl start "$u" || true
    echo "restored: $u (active=$was_active enabled=$was_enabled)"
  done < "$STATE_FILE"
  rm -f "$STATE_FILE"
  echo "Performance mode OFF. Camera and other services restored."
}

case "$cmd" in
  on) on ;;
  off|restore) off ;;
  status) status ;;
  *) echo "usage: $0 on|off|status"; exit 1 ;;
esac
