#!/usr/bin/env bash
# Configure, build and inspect the macOS pool miner using the static dependency prefix.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DEPS="${TACHYON_MACOS_DEPS:-$ROOT/.macos-deps}"
case "$DEPS" in
  /*) ;;
  *) DEPS="$ROOT/$DEPS" ;;
esac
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

HOST_ARCH="$(uname -m)"
TARGET_ARCH="${TACHYON_MACOS_ARCH:-$HOST_ARCH}"
if [[ "$TARGET_ARCH" == "aarch64" ]]; then TARGET_ARCH="arm64"; fi
if [[ "$TARGET_ARCH" == "amd64" ]]; then TARGET_ARCH="x86_64"; fi
CMAKE_ARCH_ARGS=()
if [[ "$TARGET_ARCH" != "$HOST_ARCH" && ! ( "$HOST_ARCH" == "aarch64" && "$TARGET_ARCH" == "arm64" ) ]]; then
  CMAKE_ARCH_ARGS+=(-DCMAKE_OSX_ARCHITECTURES="$TARGET_ARCH")
  if [[ "$TARGET_ARCH" == "x86_64" ]]; then
    CMAKE_ARCH_ARGS+=(-DCMAKE_OSX_DEPLOYMENT_TARGET="${CMAKE_OSX_DEPLOYMENT_TARGET:-10.15}")
  fi
  echo "Cross-building for $TARGET_ARCH on $HOST_ARCH"
fi

# pipefail makes a cmake or inspect failure fail this script even though
# the log is copied through tee.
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
    -DOPENSSL_USE_STATIC_LIBS=TRUE \
    ${CMAKE_ARCH_ARGS[@]+"${CMAKE_ARCH_ARGS[@]}"}
  cmake --build build -j"$(sysctl -n hw.logicalcpu)" \
    --target tachyoncoin-pool-miner tachyoncoin-wallet tachyon_pow \
      tachyoncoin_tests tachyoncoin-node
  ./scripts/macos-inspect-binaries.sh build
} 2>&1 | tee "$LOG"

if [[ -f build/CMakeFiles/CMakeConfigureLog.yaml ]]; then
  cp build/CMakeFiles/CMakeConfigureLog.yaml "$LOGDIR/CMakeConfigureLog.yaml"
fi
if [[ -f build/CMakeFiles/CMakeError.log ]]; then
  cp build/CMakeFiles/CMakeError.log "$LOGDIR/CMakeError.log"
fi
