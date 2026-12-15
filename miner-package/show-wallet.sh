#!/usr/bin/env bash
# Show the address your miner pays, and where its key file is (to back it up).
#   ./show-wallet.sh                address and key file path
#   ./show-wallet.sh --show-secret  also print the secret key (only on your own screen, never share it)
set -euo pipefail
cd "$(dirname "$0")"
TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
python3 ui/minerwallet.py info "$TH" "$@"
