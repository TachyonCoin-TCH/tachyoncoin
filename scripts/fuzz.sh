#!/usr/bin/env bash
# Build the libFuzzer harnesses with Clang and run one target.
# Usage: ./scripts/fuzz.sh <target> [seconds]
set -euo pipefail
cd "$(dirname "$0")/.."

target="${1:-}"
seconds="${2:-60}"
if [[ -z "$target" ]]; then
  echo "usage: $0 <fuzz_tx_deserialize|fuzz_block_deserialize|fuzz_rpc_json|fuzz_merkle_proof|fuzz_tach_opreturn|fuzz_state_transition|fuzz_p2p_frame> [seconds]" >&2
  exit 2
fi

if ! command -v clang++ >/dev/null 2>&1; then
  echo "clang++ not found. Install it with: sudo apt install -y llvm clang" >&2
  exit 1
fi

cmake -S . -B build-fuzz \
  -DTACHYON_FUZZ=ON \
  -DCMAKE_C_COMPILER=clang \
  -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build-fuzz --target tachyoncoin-gen-corpus "$target" -j"$(nproc)"
./build-fuzz/tachyoncoin-gen-corpus

mkdir -p "fuzz/corpus/${target}" fuzz/crashes
./build-fuzz/"$target" "fuzz/corpus/${target}" \
  -max_total_time="${seconds}" \
  -timeout=5 \
  -rss_limit_mb=2048 \
  -dict=fuzz/tachyoncoin.dict \
  -artifact_prefix="fuzz/crashes/${target}-"
