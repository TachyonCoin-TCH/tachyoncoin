#!/usr/bin/env bash
# Build TachyonCoin and run the regtest demo.
# Requires Bitcoin Core (bitcoind on PATH, or BITCOIND=/path/to/bitcoind)
# and the C++ dependencies listed in the README.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -x /tmp/bitcoin-core/bin/bitcoind && -z "${BITCOIND:-}" ]]; then
  export BITCOIND=/tmp/bitcoin-core/bin/bitcoind
fi

if [[ -z "${BITCOIND:-}" ]] && ! command -v bitcoind >/dev/null 2>&1; then
  echo "bitcoind not found. Install Bitcoin Core 28.x or set BITCOIND." >&2
  exit 1
fi

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
./build/tachyoncoin-demo
