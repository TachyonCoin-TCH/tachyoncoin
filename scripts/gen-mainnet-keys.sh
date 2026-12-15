#!/bin/sh
# Writes the mainnet key files on THIS machine only. start-mining.sh mainnet runs it for you
# on the first start and keeps the files in ~/.tachyoncoin/mainnet-keys.
# Do not commit the output directory, and never share it.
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
for role in sequencer prover faucet federation payout; do
  # keygen also prints the secret to stdout. Keep that out of the terminal and scrollback.
  "$wallet" keygen --out "$out/$role.json" >/dev/null
  chmod 600 "$out/$role.json"
  python3 -c "import json; print('$role', json.load(open('$out/$role.json'))['address'])"
done
echo "Key files written. Back them up and never share them."
echo "payout is the wallet that receives the mining subsidy."
