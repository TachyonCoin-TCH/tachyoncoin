#!/usr/bin/env bash
# Pack a macOS pool-miner tarball from a Release build directory.
#   ./scripts/pack-macos-miner.sh build dist
# Writes tachyoncoin-miner-macos-<arm64|x86_64>.tar.gz and a matching .sha256 file.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${1:-$ROOT/build}"
OUTDIR="${2:-$ROOT/dist}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "pack-macos-miner.sh must run on macOS." >&2
  exit 1
fi

MINER="$BUILD/tachyoncoin-pool-miner"
WALLET="$BUILD/tachyoncoin-wallet"
# Prefer the miner slice so an Apple Silicon host can pack an Intel tarball.
ARCH=""
if command -v lipo >/dev/null 2>&1 && [[ -f "$MINER" ]]; then
  INFO="$(lipo -info "$MINER" || true)"
  if [[ "$INFO" == *"x86_64"* && "$INFO" != *"arm64"* ]]; then
    ARCH="x86_64"
  elif [[ "$INFO" == *"arm64"* && "$INFO" != *"x86_64"* ]]; then
    ARCH="arm64"
  fi
fi
if [[ -z "$ARCH" ]]; then
  ARCH="$(uname -m)"
fi
case "$ARCH" in
  arm64|aarch64) ARCH_TAG="arm64" ;;
  x86_64|amd64) ARCH_TAG="x86_64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

POW=""
for cand in "$BUILD/libtachyon_pow.dylib" "$BUILD/libtachyon_pow.so"; do
  if [[ -f "$cand" ]]; then POW="$cand"; break; fi
done
[[ -x "$MINER" ]] || { echo "Missing $MINER" >&2; exit 1; }
[[ -x "$WALLET" ]] || { echo "Missing $WALLET" >&2; exit 1; }

mkdir -p "$OUTDIR"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
NAME="tachyoncoin-miner-macos-${ARCH_TAG}"
mkdir -p "$STAGE/$NAME"
cp "$MINER" "$WALLET" "$STAGE/$NAME/"
if [[ -n "$POW" ]]; then cp "$POW" "$STAGE/$NAME/"; fi
cp "$ROOT/scripts/install-macos.sh" "$STAGE/$NAME/"
chmod +x "$STAGE/$NAME/tachyoncoin-pool-miner" "$STAGE/$NAME/tachyoncoin-wallet" "$STAGE/$NAME/install-macos.sh"

TAR="$OUTDIR/${NAME}.tar.gz"
tar -C "$STAGE" -czf "$TAR" "$NAME"
if command -v shasum >/dev/null 2>&1; then
  HASH="$(shasum -a 256 "$TAR" | awk '{print $1}')"
else
  HASH="$(sha256sum "$TAR" | awk '{print $1}')"
fi
printf '%s  %s\n' "$HASH" "${NAME}.tar.gz" > "$TAR.sha256"
echo "$TAR"
echo "SHA-256 $HASH"
