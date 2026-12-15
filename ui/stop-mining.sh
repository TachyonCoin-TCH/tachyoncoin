#!/usr/bin/env bash
# Stop the mainnet node that ./ui/start-mining.sh mainnet started.
#   ./ui/stop-mining.sh
set -euo pipefail
PIDFILE="${TACHYON_HOME:-$HOME/.tachyoncoin}/mainnet-node.pid"
GW_PIDFILE="${TACHYON_HOME:-$HOME/.tachyoncoin}/mainnet-gateway.pid"
TUN_PIDFILE="${TACHYON_HOME:-$HOME/.tachyoncoin}/mainnet-tunnel.pid"
if [[ -f "$TUN_PIDFILE" ]]; then
  TUN="$(cat "$TUN_PIDFILE")"
  if kill -0 "$TUN" 2>/dev/null && grep -q cloudflared "/proc/$TUN/cmdline" 2>/dev/null; then
    kill "$TUN" && echo "Wallet tunnel stopped."
  fi
  rm -f "$TUN_PIDFILE"
fi
NG_PIDFILE="${TACHYON_HOME:-$HOME/.tachyoncoin}/mainnet-ngrok.pid"
if [[ -f "$NG_PIDFILE" ]]; then
  NG="$(cat "$NG_PIDFILE")"
  if kill -0 "$NG" 2>/dev/null && grep -q ngrok "/proc/$NG/cmdline" 2>/dev/null; then
    kill "$NG" && echo "Wallet ngrok tunnel stopped."
  fi
  rm -f "$NG_PIDFILE"
fi
if [[ -f "$GW_PIDFILE" ]]; then
  GW="$(cat "$GW_PIDFILE")"
  if kill -0 "$GW" 2>/dev/null && grep -q gateway.py "/proc/$GW/cmdline" 2>/dev/null; then
    kill "$GW" && echo "Wallet gateway stopped."
  fi
  rm -f "$GW_PIDFILE"
fi
if [[ ! -f "$PIDFILE" ]]; then
  echo "No mainnet node recorded at $PIDFILE" >&2
  exit 1
fi
PID="$(cat "$PIDFILE")"
if kill -0 "$PID" 2>/dev/null && grep -q tachyoncoin-node "/proc/$PID/cmdline" 2>/dev/null; then
  kill "$PID"
  for _ in $(seq 1 50); do
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.2
  done
  echo "Mainnet node stopped."
else
  echo "That node is not running."
fi
rm -f "$PIDFILE"
