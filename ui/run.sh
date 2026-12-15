#!/usr/bin/env bash
# Serve the TachyonCoin CRT miner and wallet on loopback.
#   ./ui/run.sh
#   TACHYON_RPC=http://127.0.0.1:18420 TACHYON_UI_PORT=8080 ./ui/run.sh
set -euo pipefail
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi
HOST="${TACHYON_UI_HOST:-127.0.0.1}"
PORT="${TACHYON_UI_PORT:-8080}"
exec python3 ./proxy.py --host "$HOST" --port "$PORT"
