#!/usr/bin/env bash
# Print linkage and minimum macOS version for the pool miner binaries.
set -euo pipefail
BUILD="${1:-build}"
TARGET_ARCH="${TACHYON_MACOS_ARCH:-}"
if [[ "$TARGET_ARCH" == "aarch64" ]]; then TARGET_ARCH="arm64"; fi
if [[ "$TARGET_ARCH" == "amd64" ]]; then TARGET_ARCH="x86_64"; fi

for bin in "$BUILD/tachyoncoin-pool-miner" "$BUILD/tachyoncoin-wallet"; do
  echo "===== $bin ====="
  otool -L "$bin"
  echo "----- vtool -----"
  vtool -show-build "$bin" || true
  echo "----- arch -----"
  file "$bin"
  lipo -info "$bin"
  if otool -L "$bin" | grep -E '/opt/homebrew|/usr/local/opt|/usr/local/Cellar' >/dev/null; then
    echo "ERROR: $bin still links a Homebrew dylib" >&2
    exit 1
  fi
  if [[ "$bin" == *tachyoncoin-wallet ]] && ! otool -L "$bin" | grep -E '/usr/lib/libcurl' >/dev/null; then
    echo "ERROR: $bin must link the system libcurl" >&2
    exit 1
  fi
  if [[ -n "$TARGET_ARCH" ]]; then
    INFO="$(lipo -info "$bin")"
    if [[ "$INFO" != *"architecture: ${TARGET_ARCH}"* && "$INFO" != *": ${TARGET_ARCH}"* ]]; then
      echo "ERROR: $bin is not ${TARGET_ARCH}: $INFO" >&2
      exit 1
    fi
    if [[ "$TARGET_ARCH" == "x86_64" ]] && [[ "$INFO" == *"arm64"* ]]; then
      echo "ERROR: $bin still contains an arm64 slice: $INFO" >&2
      exit 1
    fi
  fi
done

if [[ -e "$BUILD/tachyoncoin_tests" ]]; then
  echo "===== $BUILD/tachyoncoin_tests ====="
  file "$BUILD/tachyoncoin_tests"
  lipo -info "$BUILD/tachyoncoin_tests"
  if [[ -n "$TARGET_ARCH" ]]; then
    INFO="$(lipo -info "$BUILD/tachyoncoin_tests")"
    if [[ "$INFO" != *"architecture: ${TARGET_ARCH}"* && "$INFO" != *": ${TARGET_ARCH}"* ]]; then
      echo "ERROR: $BUILD/tachyoncoin_tests is not ${TARGET_ARCH}: $INFO" >&2
      exit 1
    fi
    if [[ "$TARGET_ARCH" == "x86_64" ]] && [[ "$INFO" == *"arm64"* ]]; then
      echo "ERROR: $BUILD/tachyoncoin_tests still contains an arm64 slice: $INFO" >&2
      exit 1
    fi
  fi
fi
