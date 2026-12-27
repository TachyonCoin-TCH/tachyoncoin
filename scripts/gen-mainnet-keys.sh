#!/bin/sh
# Writes the mainnet key files on THIS machine only. start-mining.sh mainnet runs it for you
# on the first start and keeps the files in ~/.tachyoncoin/mainnet-keys.
# Do not commit the output directory, and never share it.
#
# Sequencer, prover, faucet and federation stay Ed25519: the node signs blocks and
# federation deposits with those keys. The payout wallet defaults to ML-DSA-44.
set -eu
umask 077
out="${1:-./mainnet-keys}"
wallet="${TACHYONCOIN_WALLET:-./build/tachyoncoin-wallet}"
if [ ! -x "$wallet" ]; then
  echo "build tachyoncoin-wallet first, or set TACHYONCOIN_WALLET" >&2
  exit 1
fi
mkdir -p "$out"
chmod 700 "$out"
for role in sequencer prover faucet federation; do
  # --quiet prints only the address. The key file still holds the secret.
  "$wallet" keygen --ed25519 --quiet --out "$out/$role.json" >/dev/null
  chmod 600 "$out/$role.json"
  python3 -c "import json; print('$role', json.load(open('$out/$role.json'))['address'])"
done
"$wallet" keygen --quiet --out "$out/payout.json" >/dev/null
chmod 600 "$out/payout.json"
python3 -c "import json; print('payout', json.load(open('$out/payout.json'))['address'])"
echo "Key files written. Back them up and never share them."
echo "payout is the ML-DSA-44 wallet that receives the mining subsidy."
