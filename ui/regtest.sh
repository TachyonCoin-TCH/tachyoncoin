#!/usr/bin/env bash
# Start a loopback regtest leader whose block subsidy pays the UI wallet.
# Build the node first (cmake -S . -B build && cmake --build build -j).
# Then run ./ui/regtest.sh and, in another shell, ./ui/run.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UI="$ROOT/ui"
DATA="$UI/data/regtest"
mkdir -p "$DATA"

NODE=""
for candidate in "$ROOT/build/tachyoncoin-node" "$ROOT/build-ui/tachyoncoin-node" "$ROOT/build-release/tachyoncoin-node"; do
  if [[ -x "$candidate" ]]; then
    NODE="$candidate"
    break
  fi
done
if [[ -z "$NODE" ]]; then
  echo "tachyoncoin-node was not found. Build it, then run this script again." >&2
  exit 1
fi

python3 - "$DATA" "$UI" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from wallet import SCHEME_ED25519, Wallet

data = Path(sys.argv[1])
ui_wallet = Wallet.load_or_create(Path(sys.argv[2]) / "data" / "wallet.json")
extra = {}
for name, seed in (("prover", bytes([0xA1]) * 32), ("federation", bytes([0xA2]) * 32)):
    extra[name] = Wallet(seed)
sequencer = ui_wallet if ui_wallet.scheme == SCHEME_ED25519 else Wallet.generate(scheme=SCHEME_ED25519)
lines = [
    'network = "regtest"',
    'chain_id = "tachyoncoin-regtest"',
    f'data_dir = "{data / "node"}"',
    'listen = "127.0.0.1:18420"',
    'mode = "leader"',
    'p2p = "false"',
    f'miner_payout = "{ui_wallet.address}"',
    "slot_ms = 400",
    "genesis_timestamp_ms = 1700000000000",
    "enable_faucet = true",
    "[fees]",
    "execution_fee = 1",
    "anchor_vbytes = 202",
    "sat_per_vb = 50",
    "spread_txs = 4096",
    "[consensus]",
    "halving_interval = 300000",
    "initial_subsidy = 5000000000",
    "max_supply = 3000000000000000",
    "retarget_interval = 2016",
    "target_spacing_secs = 600",
    "pow_limit_bits = 545259519",
    "pq_activation_height = 1",
    "defi_activation_height = 1",
    "mine = false",
    "[genesis]",
    f'sequencer = "{sequencer.address}"',
    f'prover = "{extra["prover"].address}"',
    f'faucet = "{sequencer.address}"',
    f'federation = "{extra["federation"].address}"',
    f'fee_collector = "{ui_wallet.address}"',
    "[[genesis.allocations]]",
    f'address = "{ui_wallet.address}"',
    "amount = 0",
    "[keys]",
    f'sequencer_secret = "{sequencer.seed.hex()}"',
    f'prover_secret = "{extra["prover"].seed.hex()}"',
    f'faucet_secret = "{sequencer.seed.hex()}"',
    f'federation_secret = "{extra["federation"].seed.hex()}"',
]
path = data / "leader.toml"
path.write_text("\n".join(lines) + "\n")
print(path)
PY

echo "regtest leader on http://127.0.0.1:18420 (subsidy pays the UI wallet)"
exec "$NODE" --config "$DATA/leader.toml"
