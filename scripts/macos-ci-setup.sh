#!/usr/bin/env bash
# Prepare a Mac CI host: Homebrew API installs only when a tool is missing,
# then static third-party libraries for a portable miner binary.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX="${TACHYON_MACOS_DEPS:-$ROOT/.macos-deps}"

export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_CLEANUP=1
export HOMEBREW_NO_ANALYTICS=1
export HOMEBREW_NO_ENV_HINTS=1
unset HOMEBREW_NO_INSTALL_FROM_API || true

if command -v brew >/dev/null 2>&1; then
  # A leftover homebrew/core tap is incompatible with current Homebrew bottle metadata.
  brew untap homebrew/core >/dev/null 2>&1 || true
  echo "Running brew update once so bottle metadata comes from the Homebrew API."
  HOMEBREW_NO_AUTO_UPDATE=0 brew update
fi

need_brew=()
if ! command -v cmake >/dev/null 2>&1; then
  # Codemagic ships CMake inside the Android SDK, which is not always on PATH.
  for cand in \
    /usr/local/share/android-sdk/cmake/3.31.6/bin/cmake \
    /usr/local/share/android-sdk/cmake/4.1.2/bin/cmake; do
    if [[ -x "$cand" ]]; then
      export PATH="$(dirname "$cand"):$PATH"
      break
    fi
  done
fi
command -v cmake >/dev/null 2>&1 || need_brew+=(cmake)
if ! command -v pkg-config >/dev/null 2>&1 && ! command -v pkgconf >/dev/null 2>&1; then
  need_brew+=(pkg-config)
fi
if (( ${#need_brew[@]} > 0 )); then
  echo "Installing missing bottles only: ${need_brew[*]}"
  brew install --force-bottle "${need_brew[@]}"
fi

command -v cmake >/dev/null 2>&1 || { echo "cmake is required" >&2; exit 1; }
echo "cmake: $(command -v cmake) ($(cmake --version | head -n 1))"

"$ROOT/scripts/macos-static-deps.sh" "$PREFIX"
echo "TACHYON_MACOS_DEPS=$PREFIX"
