#!/usr/bin/env bash
# TachyonCoin (TCH) one-line miner installer for Debian, Ubuntu, WSL Ubuntu and Chromebook Linux.
#   curl -fsSL https://tachyon-coin.com/install.sh | bash
# Installs build tools if missing, downloads and checks the miner package, unpacks it to
# ~/tachyoncoin-miner, keeps your wallet files, moves an old private or far-behind chain aside
# (never deletes it), then starts the miner with its own local wallet. Safe to run again.
set -euo pipefail

ZIP_URL="${TACHYON_ZIP_URL:-https://tachyon-coin.com/downloads/tachyoncoin-miner-mainnet.zip}"
ZIP_SHA256="d0d4251b62678766f8e6c8cb983d7f941c4048a53d1fa2cb0b6bf6af6b69491a"
DIR="$HOME/tachyoncoin-miner"
TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
UI_PORT="${TACHYON_UI_PORT:-8080}"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$TH/install-miner.log"
REF_BLOCKS_URL="${TACHYON_REF_BLOCKS_URL:-https://tachyon-coin.com/mainnet-blocks.txt}"
PKGS="build-essential cmake python3 python3-cryptography unzip curl ca-certificates pkg-config libssl-dev libsodium-dev libsecp256k1-dev nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev"

say(){ printf '%s\n' "$*"; }
die(){ printf '\nERROR: %s\n' "$*" >&2; exit 1; }

if [[ "$(uname -s)" != "Linux" ]]; then
  die "This installer is for Linux (Ubuntu, WSL Ubuntu, Chromebook Linux). On macOS follow the manual steps on the Mine page."
fi
if [[ "$(id -u)" == "0" ]]; then SUDO=""; elif command -v sudo >/dev/null 2>&1; then SUDO="sudo"; else SUDO="none"; fi

say "=== TachyonCoin miner installer ==="

# 1. Build tools
missing=()
for c in g++ cmake make python3 unzip curl pkg-config sha256sum; do command -v "$c" >/dev/null 2>&1 || missing+=("$c"); done
python3 -c 'import cryptography' >/dev/null 2>&1 || missing+=("python3-cryptography")
if (( ${#missing[@]} > 0 )); then
  command -v apt-get >/dev/null 2>&1 || die "Missing: ${missing[*]}. Install the build tools listed on the Mine page, then run this again."
  [[ "$SUDO" != "none" ]] || die "Missing: ${missing[*]}, and sudo is not available to install them."
  say ""
  say "Some build tools are missing (${missing[*]})."
  say "Installing these packages with apt (you may be asked for your password):"
  say "  $PKGS"
  $SUDO apt-get update
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y $PKGS
else
  say "Build tools: OK"
fi

mkdir -p "$TH" && chmod 700 "$TH"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 2. Download and verify
say "Downloading $ZIP_URL"
curl -fsSL -o "$TMP/miner.zip" "$ZIP_URL" || die "Download failed. Check your internet connection and try again."
GOT="$(sha256sum "$TMP/miner.zip" | awk '{print $1}')"
if [[ "$GOT" != "$ZIP_SHA256" ]]; then
  die "The downloaded file does not match the expected SHA-256 (got $GOT). Nothing was installed. Try again later."
fi
say "SHA-256 OK: $GOT"
unzip -q "$TMP/miner.zip" -d "$TMP/x" || die "Could not unpack the download."
[[ -x "$TMP/x/tachyoncoin-miner/start-miner.sh" ]] || die "The download does not contain the miner."

# 3. Stop an old miner (only processes that belong to this user's miner)
stop_old(){
  if [[ -x "$DIR/stop-miner.sh" ]]; then (cd "$DIR" && ./stop-miner.sh >/dev/null 2>&1) || true; fi
  local pf="$TH/mainnet-node.pid"
  if [[ -f "$pf" ]]; then
    local p; p="$(cat "$pf" 2>/dev/null || true)"
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null && tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -q tachyoncoin-node; then
      kill "$p" 2>/dev/null || true
      for _ in $(seq 1 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
    fi
    rm -f "$pf"
  fi
  # the miner screen on this user's UI port
  local pid
  for pid in $(pgrep -u "$(id -u)" -f "proxy.py --host 127.0.0.1 --port $UI_PORT" 2>/dev/null || true); do
    kill "$pid" 2>/dev/null || true
  done
  sleep 1
}
stop_old

curl -fsSL -m 15 -o "$TH/install-ref-blocks.txt" "$REF_BLOCKS_URL" 2>/dev/null || rm -f "$TH/install-ref-blocks.txt"

# 4. Unpack (old program folder moved aside; wallet and keys in $TH are kept)
if [[ -e "$DIR" ]]; then
  mv "$DIR" "$HOME/tachyoncoin-miner-old-$STAMP"
  say "Previous miner folder moved to $HOME/tachyoncoin-miner-old-$STAMP"
fi
mv "$TMP/x/tachyoncoin-miner" "$DIR"
PREV="$(ls -d "$HOME"/tachyoncoin-miner-old-* 2>/dev/null | sort | tail -n 1 || true)"
if [[ -n "$PREV" && -x "$PREV/build/tachyoncoin-node" && ! -d "$DIR/build" ]]; then
  cp -a "$PREV/build" "$DIR/build"
fi
if [[ ! -x "$DIR/build/tachyoncoin-node" ]]; then
  say "Building the node so the old chain can be checked (a few minutes)..."
  (cd "$DIR" && cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="${CXX:-g++}" >/dev/null 2>&1 && cmake --build build -j"${TACHYON_JOBS:-2}" --target tachyoncoin-node >>"$TH/install-build.log" 2>&1) || say "Build failed here; the start step will show the error."
fi
chmod +x "$DIR"/*.sh "$DIR"/ui/*.sh 2>/dev/null || true
say "Miner unpacked to $DIR"
if [[ -f "$TH/miner-wallet.json" ]]; then say "Existing miner wallet kept: $TH/miner-wallet.json"; fi

# 5. Old chain that is a private chain or far behind: move aside, never delete.
# The old node is started briefly (not mining) and its blocks are compared with the
# mainnet checkpoint (block 5094) and, below that, with recent mainnet blocks listed in
# mainnet-blocks.txt hosted next to this installer. If neither can tell, the chain is kept.
CHAIN="$TH/mainnet"
OLDNODE=""
for c in "$DIR/build/tachyoncoin-node"; do
  [[ -x "$c" ]] && { OLDNODE="$c"; break; }
done
if [[ -d "$CHAIN" && -n "$OLDNODE" && -f "$TH/mainnet.conf" ]]; then
  "$OLDNODE" --config "$TH/mainnet.conf" >>"$TH/mainnet-node.log" 2>&1 </dev/null &
  NP=$!
  # RPC binds only after bootstrap. A long saved chain can take well over a minute.
  if [[ -f "$DIR/ui/node-wait.sh" ]]; then
    # shellcheck source=/dev/null
    source "$DIR/ui/node-wait.sh"
    wait_for_node_rpc "http://127.0.0.1:9732" "$NP" "$TH/mainnet-node.log" || true
  else
    CHAIN_WAIT="${TACHYON_NODE_START_TIMEOUT:-600}"
    waited=0
    while (( waited < CHAIN_WAIT )); do
      curl -s -o /dev/null -m 2 -X POST http://127.0.0.1:9732 -d '{}' && break
      kill -0 "$NP" 2>/dev/null || break
      if (( waited > 0 && waited % 5 == 0 )); then
        say "Still loading the saved chain (${waited}s elapsed)..."
      fi
      sleep 1
      waited=$((waited + 1))
    done
  fi
  VERDICT="$(python3 - "$TH/install-ref-blocks.txt" <<'PY'
import json, urllib.request
def call(method, params=None):
    b = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    r = json.load(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9732", data=b, headers={"Content-Type": "application/json"}), timeout=5))
    if r.get("error"):
        raise RuntimeError(r["error"])
    return r["result"]
CHECKPOINT = (5094, "9c9cc4c12fa12facbe799333f4fff04ec1df7fc71d80b5ea4304d4b03a000000")
try:
    head = call("tachyoncoin_getChainHead")
    h = int(head["height"])
    refs = [CHECKPOINT]
    try:
        import sys
        for line in open(sys.argv[1]):
            a = line.split()
            if len(a) == 2 and a[0].isdigit():
                refs.append((int(a[0]), a[1]))
    except OSError:
        pass
    verdict = "keep unknown"
    for rh, rhash in sorted(refs, reverse=True):
        if h >= rh:
            local = call("tachyoncoin_getBlockByHeight", {"height": rh}).get("hash", "")
            if local != rhash:
                verdict = "move its block %d is not the mainnet block (private chain)" % rh
            elif rh == CHECKPOINT[0]:
                verdict = "keep matches the mainnet checkpoint"
            else:
                verdict = "keep matches mainnet at block %d" % rh
            break
    print(verdict, h)
except Exception as exc:
    print("keep could not inspect the old chain:", exc)
PY
)"
  kill "$NP" 2>/dev/null || true
  for _ in $(seq 1 50); do kill -0 "$NP" 2>/dev/null || break; sleep 0.2; done
  wait "$NP" 2>/dev/null || true
  say "Old chain check: $VERDICT"
  if [[ "$VERDICT" == move* ]]; then
    mv "$CHAIN" "$TH/mainnet-backup-$STAMP"
    say "Old chain moved to $TH/mainnet-backup-$STAMP. It was not deleted."
    say "The node will download the real chain from the network."
  fi
elif [[ -d "$CHAIN" ]]; then
  say "Existing chain kept (could not build a node to inspect it)."
fi

# 6. Start with no address: local wallet is made once and reused
cd "$DIR"
say ""
say "Starting the miner. The first build takes about 5 to 15 minutes. Log: $LOG"
setsid nohup ./start-miner.sh >"$LOG" 2>&1 </dev/null &
START_PID=$!
for _ in $(seq 1 1800); do
  if curl -fsS -o /dev/null -m 2 "http://127.0.0.1:$UI_PORT/api/state" 2>/dev/null; then break; fi
  if ! kill -0 "$START_PID" 2>/dev/null && ! curl -fsS -o /dev/null -m 2 "http://127.0.0.1:$UI_PORT/api/state" 2>/dev/null; then
    say "The miner stopped during start. Last lines of $LOG:"
    tail -n 25 "$LOG" || true
    exit 1
  fi
  sleep 1
done

say ""
cat "$LOG" | sed -n '1,40p' | grep -v '^\s*$' | head -n 30 || true
say ""
say "Waiting up to 4 minutes for peers and sync..."
for _ in $(seq 1 48); do
  P="$(./check-miner.sh 2>/dev/null | awk '/^Peers:/ {print $2}')"
  HH="$(./check-miner.sh 2>/dev/null | awk '/^Height:/ {print $2}')"
  [[ "$P" =~ ^[0-9]+$ ]] && (( P >= 1 )) && [[ "$HH" =~ ^[0-9]+$ ]] && (( HH > 0 )) && break
  sleep 5
done
./check-miner.sh || true
say ""
./show-wallet.sh || true
say ""
say "A new node starts from the pinned chain snapshot (block 180,000) downloaded from its peers,"
say "then checks every block after it. If no peer serves the snapshot, it syncs from genesis instead."
say "To sync from genesis on purpose:  TACHYON_FULL_SYNC=1 ./start-miner.sh"
say "Open the miner screen:  http://127.0.0.1:$UI_PORT   and press START MINING if it is not mining."
say "Check later:  cd ~/tachyoncoin-miner  then  ./check-miner.sh   (Peers should be 1 or more)"
say "Stop:         cd ~/tachyoncoin-miner  then  ./stop-miner.sh"
