#!/usr/bin/env bash
# Live pool smoke test: log in to 67.217.243.187:3333 with a throwaway tchq1
# wallet and mine for about 2-3 minutes. Passes on login plus an accepted share,
# or on login plus a job and hashes if the share target is not hit.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${1:-$ROOT/build}"
SECONDS_TO_MINE="${TACHYON_SMOKE_SECONDS:-150}"
POOL="${TACHYON_POOL:-67.217.243.187:3333}"
THREADS="${TACHYON_THREADS:-2}"
MODE="${TACHYON_RANDOMX_MODE:-light}"

MINER="$BUILD/tachyoncoin-pool-miner"
WALLET_BIN="$BUILD/tachyoncoin-wallet"
[[ -x "$MINER" ]] || { echo "Missing $MINER" >&2; exit 1; }
[[ -x "$WALLET_BIN" ]] || { echo "Missing $WALLET_BIN" >&2; exit 1; }

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
WALLET="$WORKDIR/smoke-wallet.json"
ADDR="$("$WALLET_BIN" keygen --quiet --out "$WALLET")"
case "$ADDR" in
  tchq1*) ;;
  *) echo "New wallet did not default to tchq1: $ADDR" >&2; exit 1 ;;
esac
echo "Throwaway payout address: $ADDR"

LOG="$WORKDIR/miner.log"
"$MINER" --pool "$POOL" --address "$ADDR" --worker macos-ci --threads "$THREADS" --mode "$MODE" >"$LOG" 2>&1 &
PID=$!
cleanup_miner() {
  if kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
}
trap 'cleanup_miner; rm -rf "$WORKDIR"' EXIT

deadline=$((SECONDS + SECONDS_TO_MINE))
while (( SECONDS < deadline )); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "Miner exited early. Log:" >&2
    cat "$LOG" >&2 || true
    exit 1
  fi
  sleep 2
done
cleanup_miner

echo "----- miner log -----"
cat "$LOG"
echo "----- end miner log -----"

if ! grep -q "Authorized as ${ADDR}" "$LOG"; then
  echo "FAIL: pool login was not confirmed." >&2
  exit 1
fi
echo "LOGIN: ok"

HASHRATE_LINE="$(grep 'hashrate=' "$LOG" | tail -n 1 || true)"
HEIGHT_LINE="$(grep 'height=' "$LOG" | tail -n 1 || true)"
ACCEPTED="$(grep 'accepted=' "$LOG" | tail -n 1 | sed -n 's/.*accepted=\([0-9][0-9]*\).*/\1/p')"
HASHRATE="$(printf '%s\n' "$HASHRATE_LINE" | sed -n 's/.*hashrate=\([0-9.][0-9.]*\).*/\1/p')"
HEIGHT="$(printf '%s\n' "$HEIGHT_LINE" | sed -n 's/.*height=\([0-9][0-9]*\).*/\1/p')"
ACCEPTED="${ACCEPTED:-0}"
HASHRATE="${HASHRATE:-0}"
HEIGHT="${HEIGHT:-0}"

echo "HASHRATE: ${HASHRATE} H/s"
echo "HEIGHT: ${HEIGHT}"
echo "ACCEPTED: ${ACCEPTED}"

if [[ "$ACCEPTED" =~ ^[0-9]+$ ]] && (( ACCEPTED >= 1 )); then
  echo "RESULT: login and accepted share"
  exit 0
fi

HASHRATE_OK=0
awk -v h="$HASHRATE" 'BEGIN { exit !(h+0 > 0) }' && HASHRATE_OK=1
if (( HEIGHT > 0 )) && (( HASHRATE_OK == 1 )); then
  echo "RESULT: login, job, and hashes (share target not hit)"
  exit 0
fi

echo "FAIL: logged in, but neither an accepted share nor a job plus hashes was observed." >&2
exit 1
