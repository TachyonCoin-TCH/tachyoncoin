#!/usr/bin/env bash
# Tachyon Coin (TCH) pool-miner installer for macOS (Apple Silicon and Intel).
#   bash scripts/install-macos.sh
#   bash scripts/install-macos.sh tchq1YOURADDRESS
# Installs Xcode command line tools packages via Homebrew, builds or unpacks
# tachyoncoin-pool-miner, keeps any existing wallet in ~/.tachyoncoin, and
# starts pool mining to 67.217.243.187:3333. Safe to run again.
#
# Environment:
#   TACHYON_HOME                 wallet directory (default ~/.tachyoncoin)
#   TACHYON_POOL                 HOST:PORT (default 67.217.243.187:3333)
#   TACHYON_THREADS              miner threads (default 2)
#   TACHYON_RANDOMX_MODE         light or fast (default light)
#   TACHYON_NO_START=1           install only; do not start mining
#   TACHYON_MACOS_TARBALL_URL    optional prebuilt tarball
#   TACHYON_MACOS_TARBALL_SHA256 expected SHA-256 of that tarball
#   TACHYON_SOURCE_URL           source tarball if this script is not run from a checkout
#   TACHYON_JOBS                 compile jobs
set -euo pipefail

POOL="${TACHYON_POOL:-67.217.243.187:3333}"
TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
INSTALL_DIR="${TACHYON_POOL_MINER_DIR:-$HOME/tachyoncoin-pool-miner}"
THREADS="${TACHYON_THREADS:-2}"
MODE="${TACHYON_RANDOMX_MODE:-light}"
WALLET="$TH/miner-wallet.json"
SOURCE_URL="${TACHYON_SOURCE_URL:-https://github.com/TachyonCoin-TCH/tachyoncoin/archive/refs/heads/main.tar.gz}"
ADDR_ARG="${1:-${TACHYON_PAYOUT:-}}"

say() { printf '%s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    die "Neither shasum nor sha256sum is available to verify downloads."
  fi
}

ncpu() {
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.logicalcpu 2>/dev/null || sysctl -n hw.ncpu
  else
    echo 2
  fi
}

if [[ "$(uname -s)" != "Darwin" ]]; then
  die "This installer is for macOS. On Linux use the pool miner package for that system."
fi

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARCH_TAG="arm64" ;;
  x86_64|amd64) ARCH_TAG="x86_64" ;;
  *) die "Unsupported Mac architecture: $ARCH" ;;
esac

say "=== TachyonCoin macOS pool miner installer ($ARCH_TAG) ==="

if ! xcode-select -p >/dev/null 2>&1; then
  say "Xcode command line tools are missing. Install them with: xcode-select --install"
  die "Re-run this installer after the command line tools finish installing."
fi

if ! command -v brew >/dev/null 2>&1; then
  if [[ -x /opt/homebrew/bin/brew ]]; then
    eval "$(/opt/homebrew/bin/brew shellenv)"
  elif [[ -x /usr/local/bin/brew ]]; then
    eval "$(/usr/local/bin/brew shellenv)"
  fi
fi
if ! command -v brew >/dev/null 2>&1; then
  say "Homebrew is missing. Installing it (non-interactive)..."
  NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  if [[ -x /opt/homebrew/bin/brew ]]; then
    eval "$(/opt/homebrew/bin/brew shellenv)"
  elif [[ -x /usr/local/bin/brew ]]; then
    eval "$(/usr/local/bin/brew shellenv)"
  fi
fi
command -v brew >/dev/null 2>&1 || die "Homebrew is required. Install it from https://brew.sh and re-run."

BREW_PREFIX="$(brew --prefix)"
export HOMEBREW_PREFIX="$BREW_PREFIX"
export PATH="$BREW_PREFIX/bin:$PATH"

NEED_BREW=()
for formula in cmake pkg-config openssl@3 libsodium secp256k1 nlohmann-json curl leveldb; do
  if ! brew list --versions "$formula" >/dev/null 2>&1; then
    NEED_BREW+=("$formula")
  fi
done
if (( ${#NEED_BREW[@]} > 0 )); then
  say "Installing Homebrew packages: ${NEED_BREW[*]}"
  brew install "${NEED_BREW[@]}"
else
  say "Homebrew build dependencies: OK"
fi

OPENSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || brew --prefix openssl)"
export PKG_CONFIG_PATH="$OPENSSL_PREFIX/lib/pkgconfig:$BREW_PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
export CMAKE_PREFIX_PATH="$OPENSSL_PREFIX:$BREW_PREFIX:${CMAKE_PREFIX_PATH:-}"

mkdir -p "$TH"
chmod 700 "$TH"
mkdir -p "$INSTALL_DIR"

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
REPO_ROOT=""
if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/../CMakeLists.txt" && -f "$SCRIPT_DIR/../src/main_pool_miner.cpp" ]]; then
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [[ -f "./CMakeLists.txt" && -f "./src/main_pool_miner.cpp" ]]; then
  REPO_ROOT="$(pwd)"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

install_bins_from() {
  local src="$1"
  [[ -x "$src/tachyoncoin-pool-miner" ]] || die "Pool miner binary missing in $src"
  cp "$src/tachyoncoin-pool-miner" "$INSTALL_DIR/tachyoncoin-pool-miner"
  if [[ -x "$src/tachyoncoin-wallet" ]]; then
    cp "$src/tachyoncoin-wallet" "$INSTALL_DIR/tachyoncoin-wallet"
  fi
  if [[ -f "$src/libtachyon_pow.dylib" ]]; then
    cp "$src/libtachyon_pow.dylib" "$INSTALL_DIR/libtachyon_pow.dylib"
  fi
  chmod +x "$INSTALL_DIR/tachyoncoin-pool-miner"
  if [[ -x "$INSTALL_DIR/tachyoncoin-wallet" ]]; then
    chmod +x "$INSTALL_DIR/tachyoncoin-wallet"
  fi
}

USED_PREBUILT=0
if [[ -n "${TACHYON_MACOS_TARBALL_URL:-}" ]]; then
  [[ -n "${TACHYON_MACOS_TARBALL_SHA256:-}" ]] || die "TACHYON_MACOS_TARBALL_SHA256 is required when TACHYON_MACOS_TARBALL_URL is set."
  say "Downloading $TACHYON_MACOS_TARBALL_URL"
  curl -fsSL -o "$TMP/miner.tar.gz" "$TACHYON_MACOS_TARBALL_URL" || die "Download failed."
  GOT="$(sha256_file "$TMP/miner.tar.gz")"
  if [[ "$GOT" != "$TACHYON_MACOS_TARBALL_SHA256" ]]; then
    die "SHA-256 mismatch (got $GOT). Nothing was installed."
  fi
  say "SHA-256 OK: $GOT"
  mkdir -p "$TMP/unpack"
  tar -xzf "$TMP/miner.tar.gz" -C "$TMP/unpack"
  BINDIR=""
  while IFS= read -r found; do
    BINDIR="$(dirname "$found")"
    break
  done <<EOF
$(find "$TMP/unpack" -type f -name tachyoncoin-pool-miner -print)
EOF
  [[ -n "$BINDIR" ]] || die "The tarball does not contain tachyoncoin-pool-miner."
  install_bins_from "$BINDIR"
  USED_PREBUILT=1
fi

if [[ "$USED_PREBUILT" != "1" ]]; then
  if [[ -z "$REPO_ROOT" ]]; then
    say "Downloading source $SOURCE_URL"
    curl -fsSL -o "$TMP/src.tar.gz" "$SOURCE_URL" || die "Source download failed."
    if [[ -n "${TACHYON_SOURCE_SHA256:-}" ]]; then
      GOT="$(sha256_file "$TMP/src.tar.gz")"
      if [[ "$GOT" != "$TACHYON_SOURCE_SHA256" ]]; then
        die "Source SHA-256 mismatch (got $GOT)."
      fi
      say "Source SHA-256 OK: $GOT"
    else
      say "Source SHA-256: $(sha256_file "$TMP/src.tar.gz")"
    fi
    mkdir -p "$TMP/src"
    tar -xzf "$TMP/src.tar.gz" -C "$TMP/src"
    REPO_ROOT=""
    while IFS= read -r found; do
      REPO_ROOT="$(dirname "$found")"
      break
    done <<EOF
$(find "$TMP/src" -maxdepth 2 -type f -name CMakeLists.txt -print)
EOF
    [[ -n "$REPO_ROOT" && -f "$REPO_ROOT/src/main_pool_miner.cpp" ]] || die "Downloaded source is incomplete."
  fi
  say "Building the pool miner from $REPO_ROOT"
  JOBS="${TACHYON_JOBS:-$(ncpu)}"
  cmake -S "$REPO_ROOT" -B "$TMP/build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$CMAKE_PREFIX_PATH" \
    -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX"
  cmake --build "$TMP/build" -j"$JOBS" --target tachyoncoin-pool-miner tachyoncoin-wallet tachyon_pow
  install_bins_from "$TMP/build"
fi

if [[ -n "$ADDR_ARG" ]]; then
  ADDR="$ADDR_ARG"
  case "$ADDR" in
    tchq1*|tch1*) ;;
    *) die "Payout address must start with tchq1 or tch1." ;;
  esac
  say "Mining to the address you gave: $ADDR"
elif [[ -f "$WALLET" ]]; then
  ADDR="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$WALLET")"
  say "Existing wallet kept: $WALLET"
  say "Payout address: $ADDR"
else
  [[ -x "$INSTALL_DIR/tachyoncoin-wallet" ]] || die "tachyoncoin-wallet is required to create a wallet."
  ADDR="$("$INSTALL_DIR/tachyoncoin-wallet" keygen --quiet --out "$WALLET")"
  chmod 600 "$WALLET"
  say "New wallet created: $WALLET"
  say "Payout address: $ADDR"
  say "Back up $WALLET. Anyone with that file can spend the TCH."
fi

case "$ADDR" in
  tchq1*|tch1*) ;;
  *) die "Wallet address is not a tchq1 or tch1 address: $ADDR" ;;
esac

mkdir -p "$HOME/.local/bin"
ln -sfn "$INSTALL_DIR/tachyoncoin-pool-miner" "$HOME/.local/bin/tachyoncoin-pool-miner" 2>/dev/null || true

say ""
say "Installed: $INSTALL_DIR/tachyoncoin-pool-miner"
say "Pool:      $POOL"
say "Address:   $ADDR"
say "Stop with Ctrl+C."
say ""

if [[ "${TACHYON_NO_START:-0}" == "1" ]]; then
  say "TACHYON_NO_START=1: not starting the miner."
  say "Start later:"
  say "  $INSTALL_DIR/tachyoncoin-pool-miner --pool $POOL --address $ADDR --threads $THREADS --mode $MODE"
  exit 0
fi

exec "$INSTALL_DIR/tachyoncoin-pool-miner" --pool "$POOL" --address "$ADDR" --worker mac --threads "$THREADS" --mode "$MODE"
