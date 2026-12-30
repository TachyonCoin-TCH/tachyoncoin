#!/usr/bin/env bash
# Configure, build and inspect the macOS pool miner using the static dependency prefix.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DEPS="${TACHYON_MACOS_DEPS:-$ROOT/.macos-deps}"
LOGDIR="$ROOT/dist"
mkdir -p "$LOGDIR"
LOG="$LOGDIR/macos-build.log"

# Codemagic keeps CMake in the Android SDK, which is not always on PATH.
if ! command -v cmake >/dev/null 2>&1; then
  for cand in \
    /usr/local/share/android-sdk/cmake/3.31.6/bin/cmake \
    /usr/local/share/android-sdk/cmake/4.1.2/bin/cmake \
    /opt/homebrew/bin/cmake \
    /usr/local/bin/cmake; do
    if [[ -x "$cand" ]]; then
      export PATH="$(dirname "$cand"):$PATH"
      break
    fi
  done
fi
if ! command -v pkg-config >/dev/null 2>&1 && ! command -v pkgconf >/dev/null 2>&1; then
  for cand in /opt/homebrew/bin/pkg-config /usr/local/bin/pkg-config; do
    if [[ -x "$cand" ]]; then
      export PATH="$(dirname "$cand"):$PATH"
      break
    fi
  done
fi

export TACHYON_MACOS_DEPS="$DEPS"
export CMAKE_PREFIX_PATH="$DEPS${CMAKE_PREFIX_PATH:+:$CMAKE_PREFIX_PATH}"
export OPENSSL_ROOT_DIR="$DEPS"
export PKG_CONFIG_PATH="$DEPS/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

set +e
{
  echo "cmake: $(command -v cmake || true)"
  cmake --version | head -n 1 || true
  echo "pkg-config: $(command -v pkg-config || command -v pkgconf || true)"
  echo "TACHYON_MACOS_DEPS=$TACHYON_MACOS_DEPS"
  ls -l "$DEPS/lib" || true
  pkg-config --libs libsodium libsecp256k1 || true
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$DEPS" \
    -DOPENSSL_ROOT_DIR="$DEPS" \
    -DOPENSSL_USE_STATIC_LIBS=TRUE
  # Package targets first. The wallet step needs tachyoncoin-wallet.
  cmake --build build -j"$(sysctl -n hw.logicalcpu)" \
    --target tachyoncoin-pool-miner tachyoncoin-wallet tachyon_pow
  ./scripts/macos-inspect-binaries.sh build
  # Node and unit tests are useful, but a failure here must not block packaging.
  if ! cmake --build build -j"$(sysctl -n hw.logicalcpu)" \
      --target tachyoncoin_tests tachyoncoin-node; then
    echo "warning: node or unit-test build failed; packaging can continue"
  fi
} 2>&1 | tee "$LOG"
status=${PIPESTATUS[0]}
set -e

if [[ -f build/CMakeFiles/CMakeConfigureLog.yaml ]]; then
  cp build/CMakeFiles/CMakeConfigureLog.yaml "$LOGDIR/CMakeConfigureLog.yaml"
fi
if [[ -f build/CMakeFiles/CMakeError.log ]]; then
  cp build/CMakeFiles/CMakeError.log "$LOGDIR/CMakeError.log"
fi
exit "$status"
