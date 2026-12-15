#!/usr/bin/env bash
# Stop the TachyonCoin node and the miner screen.
cd "$(dirname "$0")"
TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
if [[ -x ui/stop-mining.sh ]]; then ./ui/stop-mining.sh || true; fi
PIDF="$TH/mainnet-node.pid"
if [[ -f "$PIDF" ]]; then
  P="$(cat "$PIDF")"
  if kill -0 "$P" 2>/dev/null; then kill "$P" && echo "Node stopped."; fi
  rm -f "$PIDF"
fi
pkill -f "proxy.py --host 127.0.0.1 --port ${TACHYON_UI_PORT:-8080}" 2>/dev/null || true
echo "Stopped."
