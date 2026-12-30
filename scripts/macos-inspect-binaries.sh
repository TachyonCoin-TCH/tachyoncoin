#!/usr/bin/env bash
# Print linkage and minimum macOS version for the pool miner binaries.
set -euo pipefail
BUILD="${1:-build}"
for bin in "$BUILD/tachyoncoin-pool-miner" "$BUILD/tachyoncoin-wallet"; do
  echo "===== $bin ====="
  otool -L "$bin"
  echo "----- vtool -----"
  vtool -show-build "$bin" || true
  if otool -L "$bin" | grep -E '/opt/homebrew|/usr/local/opt|/usr/local/Cellar' >/dev/null; then
    echo "ERROR: $bin still links a Homebrew dylib" >&2
    exit 1
  fi
  if [[ "$bin" == *tachyoncoin-wallet ]] && ! otool -L "$bin" | grep -E '/usr/lib/libcurl' >/dev/null; then
    echo "ERROR: $bin must link the system libcurl" >&2
    exit 1
  fi
done
