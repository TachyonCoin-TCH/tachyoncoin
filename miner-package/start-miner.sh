#!/usr/bin/env bash
# Start mining TachyonCoin mainnet. Block rewards go to YOUR wallet.
#   ./start-miner.sh                 make (or reuse) a wallet on this computer and mine to it
#   ./start-miner.sh tchq1YOURADDRESS mine to a wallet you already have (tch1 legacy addresses also work)
#   TACHYON_WALLET_TYPE=tch1 ./start-miner.sh   make a legacy tch1 wallet on the first start
set -euo pipefail
cd "$(dirname "$0")"

TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required." >&2
  exit 1
fi

ADDR="${1:-${TACHYON_PAYOUT:-}}"
MODE=""
if [[ -n "$ADDR" ]]; then
  if ! python3 - "$ADDR" <<'PY'
import sys
from pathlib import Path
here = Path.cwd()
for candidate in (here / "ui", here.parent / "ui"):
    if (candidate / "wallet.py").is_file():
        sys.path.insert(0, str(candidate))
        break
from wallet import decode_address
try:
    decode_address(sys.argv[1])
except Exception:
    sys.exit(1)
PY
  then
    echo "That is not a TachyonCoin address. New wallets start with tchq1 (77 characters). Legacy wallets start with tch1 (76 characters)." >&2
    echo "The prefix, length, hex, checksum, and account type must all match. Copy the address again from the Receive screen. Rewards sent to a mistyped address would be lost." >&2
    exit 2
  fi
  MODE="given"
else
  # No address: use the wallet on this computer (made once, then reused on every later start).
  if ! RESOLVED="$(python3 ui/minerwallet.py resolve "$TH" --type "${TACHYON_WALLET_TYPE:-tchq1}")"; then
    exit 1
  fi
  read -r ADDR MODE STATE <<< "$RESOLVED"
fi

# Peers to join: environment TACHYON_ADDNODE, or the lines of SEEDS.txt.
SEEDS=""
if [[ -n "${TACHYON_ADDNODE:-}" ]]; then
  SEEDS="$TACHYON_ADDNODE"
elif [[ -f SEEDS.txt ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="$(echo "$line" | tr -d '[:space:]')"
    if [[ -n "$line" ]]; then SEEDS="${SEEDS:+$SEEDS,}$line"; fi
  done < SEEDS.txt
fi

if [[ -z "$SEEDS" && "${TACHYON_SOLO:-0}" != "1" ]]; then
  echo "No seed peer is listed in SEEDS.txt yet, so this node cannot find the TachyonCoin network." >&2
  echo "If you mine now you would build a private chain next to the real one, and those blocks would be lost" >&2
  echo "when you join. Check the Mine page of the TachyonCoin site for a seed address, put it in SEEDS.txt, and run this again." >&2
  echo "(For testing only: TACHYON_SOLO=1 ./start-miner.sh)" >&2
  exit 3
fi
if [[ -z "$SEEDS" ]]; then
  echo "WARNING: solo mode. Blocks you mine now belong to a private branch and will be dropped if you later join the network." >&2
fi

if [[ "$MODE" == "given" && -n "${1:-${TACHYON_PAYOUT:-}}" ]]; then
  python3 ui/minerwallet.py save-given "$TH" "$ADDR" || true
fi

PORT="${TACHYON_UI_PORT:-8080}"
echo
echo "===================== YOUR TACHYONCOIN WALLET ====================="
case "$MODE" in
  local)
    if [[ "${STATE:-}" == "new" ]]; then
      echo "New wallet made on this computer. Its key never leaves this computer."
    else
      echo "Using the wallet already on this computer."
    fi ;;
  kept-local)
    echo "Using the payout wallet this computer already mined to." ;;
  kept-given)
    echo "Keeping the payout address this computer already mined to." ;;
  given)
    echo "Using the address you gave." ;;
esac
python3 ui/minerwallet.py info "$TH" || true
echo
echo "The mining screen at http://127.0.0.1:${PORT} shows this wallet's balance."
echo "See this again later with: ./show-wallet.sh"
echo "==================================================================="
echo

export TACHYON_PAYOUT="$ADDR"
if [[ -n "$SEEDS" ]]; then export TACHYON_ADDNODE="$SEEDS"; fi
export TACHYON_GATEWAY="${TACHYON_GATEWAY:-0}"
echo "Rewards go to $ADDR"
if [[ -n "$SEEDS" ]]; then echo "Joining peers: $SEEDS"; fi
exec ./ui/start-mining.sh mainnet
