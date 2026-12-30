#!/usr/bin/env bash
# Build static OpenSSL, libsodium, secp256k1 and LevelDB for a portable Mac miner.
# Usage: ./scripts/macos-static-deps.sh [prefix]
set -euo pipefail

PREFIX="${1:-${TACHYON_MACOS_DEPS:-$PWD/.macos-deps}}"
JOBS="${TACHYON_JOBS:-$(sysctl -n hw.logicalcpu)}"
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
  MIN_OS="${CMAKE_OSX_DEPLOYMENT_TARGET:-11.0}"
  OPENSSL_TARGET="darwin64-arm64-cc"
else
  MIN_OS="${CMAKE_OSX_DEPLOYMENT_TARGET:-10.15}"
  OPENSSL_TARGET="darwin64-x86_64-cc"
fi

if [[ -f "$PREFIX/lib/libcrypto.a" && -f "$PREFIX/lib/libsodium.a" && -f "$PREFIX/lib/libleveldb.a" && -f "$PREFIX/lib/libsecp256k1.a" ]]; then
  echo "Static Mac dependencies already present in $PREFIX"
  exit 0
fi

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
mkdir -p "$PREFIX"

fetch() {
  local url="$1" out="$2" expect="$3"
  curl -fsSL -o "$out" "$url"
  local got
  if command -v shasum >/dev/null 2>&1; then
    got="$(shasum -a 256 "$out" | awk '{print $1}')"
  else
    got="$(sha256sum "$out" | awk '{print $1}')"
  fi
  if [[ "$got" != "$expect" ]]; then
    echo "SHA-256 mismatch for $url (got $got)" >&2
    exit 1
  fi
}

export MACOSX_DEPLOYMENT_TARGET="$MIN_OS"
export CFLAGS="-O2 -mmacosx-version-min=${MIN_OS}"
export CXXFLAGS="-O2 -mmacosx-version-min=${MIN_OS}"

echo "Building static OpenSSL for $OPENSSL_TARGET minos $MIN_OS"
fetch "https://github.com/openssl/openssl/releases/download/openssl-3.3.2/openssl-3.3.2.tar.gz" \
  "$WORKDIR/openssl.tgz" "2e8a40b01979afe8be0bbfb3de5dc1c6709fedb46d6c89c10da114ab5fc3d281"
tar -xzf "$WORKDIR/openssl.tgz" -C "$WORKDIR"
(
  cd "$WORKDIR/openssl-3.3.2"
  ./Configure "$OPENSSL_TARGET" no-shared no-tests --prefix="$PREFIX" --openssldir="$PREFIX/ssl" \
    -mmacosx-version-min="$MIN_OS"
  make -j"$JOBS"
  make install_sw
)

echo "Building static libsodium"
fetch "https://download.libsodium.org/libsodium/releases/libsodium-1.0.20.tar.gz" \
  "$WORKDIR/sodium.tgz" "ebb65ef6ca439333c2bb41a0c1990587288da07f6c7fd07cb3a18cc18d30ce19"
tar -xzf "$WORKDIR/sodium.tgz" -C "$WORKDIR"
(
  cd "$WORKDIR/libsodium-1.0.20"
  ./configure --prefix="$PREFIX" --disable-shared --enable-static
  make -j"$JOBS"
  make install
)

echo "Building static secp256k1"
fetch "https://github.com/bitcoin-core/secp256k1/archive/refs/tags/v0.5.1.tar.gz" \
  "$WORKDIR/secp.tgz" "081f4730becba2715a6b0fd198fedd9e649a6caaa6a7d6d3cf0f9fa7483f2cf1"
tar -xzf "$WORKDIR/secp.tgz" -C "$WORKDIR"
cmake -S "$WORKDIR/secp256k1-0.5.1" -B "$WORKDIR/secp-build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN_OS" \
  -DBUILD_SHARED_LIBS=OFF \
  -DSECP256K1_BUILD_TESTS=OFF \
  -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
  -DSECP256K1_BUILD_BENCHMARK=OFF \
  -DSECP256K1_ENABLE_MODULE_RECOVERY=ON
cmake --build "$WORKDIR/secp-build" -j"$JOBS"
cmake --install "$WORKDIR/secp-build"

echo "Building static LevelDB"
fetch "https://github.com/google/leveldb/archive/refs/tags/1.23.tar.gz" \
  "$WORKDIR/leveldb.tgz" "9a37f8a6174f09bd622bc723b55881dc541cd50747cbd08831c2a82d620f6d76"
tar -xzf "$WORKDIR/leveldb.tgz" -C "$WORKDIR"
cmake -S "$WORKDIR/leveldb-1.23" -B "$WORKDIR/leveldb-build" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MIN_OS" \
  -DBUILD_SHARED_LIBS=OFF \
  -DLEVELDB_BUILD_TESTS=OFF \
  -DLEVELDB_BUILD_BENCHMARKS=OFF
cmake --build "$WORKDIR/leveldb-build" -j"$JOBS"
cmake --install "$WORKDIR/leveldb-build"

echo "Static Mac dependencies installed in $PREFIX"
