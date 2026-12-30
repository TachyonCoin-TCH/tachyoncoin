#!/usr/bin/env bash
# Solo-mine mainnet with a local full node. Rewards go to miner_payout.
# This is separate from pool mining. The node must see at least one peer
# unless allow_isolated_mining = true.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -x build/tachyoncoin-node ]]; then
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
  cmake --build build -j"$(nproc)" --target tachyoncoin-node tachyoncoin-wallet
fi

CONF="${TACHYON_CONF:-$HOME/.tachyoncoin/mainnet.conf}"
if [[ ! -f "$CONF" ]]; then
  echo "Missing $CONF. Run ./ui/start-mining.sh mainnet once to create keys and the filled config." >&2
  exit 1
fi

echo "Starting a solo full node from $CONF"
echo "RPC stays on loopback. Forward TCP 9733 if other nodes should reach you."
# New nodes start from the pinned snapshot downloaded from peers, then validate
# every block after it. Pass --full-sync (or set TACHYON_FULL_SYNC=1) to sync from genesis.
SYNC_ARGS=(--snapshot-sync)
if [[ "${1:-}" == "--full-sync" || "${TACHYON_FULL_SYNC:-0}" == "1" ]]; then
  SYNC_ARGS=()
  echo "Full sync: starting from genesis."
else
  echo "Snapshot sync is on for a new chain (use --full-sync to sync from genesis instead)."
fi
exec ./build/tachyoncoin-node --config "$CONF" --mine "${SYNC_ARGS[@]}"
