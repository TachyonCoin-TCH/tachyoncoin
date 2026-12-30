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
exec ./build/tachyoncoin-node --config "$CONF" --mine
