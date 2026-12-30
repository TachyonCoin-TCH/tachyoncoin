#!/usr/bin/env bash
# Build if needed, start a leader that pays this wallet, and open the miner.
#   ./ui/start-mining.sh            # testnet
#   ./ui/start-mining.sh regtest    # easy local blocks
#   ./ui/start-mining.sh mainnet    # the real chain, hosted from this computer
#
# environment (all optional):
#   TACHYON_JOBS=2        parallel compile jobs (default 2; a full -j can run a small PC out of memory)
#   TACHYON_HOME=...      key, config and chain folder (default ~/.tachyoncoin)
#   TACHYON_NODE_MINE=1   let the node seal a block every slot on its own, with no START MINING click
#   TACHYON_UI_PORT=8080  port of the miner screen
#   TACHYON_PAYOUT=tchq1...   pay the block subsidy to this wallet address (legacy tch1, and testnet/regtest ttchq1/rtchq1, also work)
#   TACHYON_ADDNODE=HOST:9733 join this peer (comma-separate several)
#   TACHYON_NODE_START_TIMEOUT=600  seconds to wait for RPC while the node loads its saved chain
#   TACHYON_RANDOMX_MODE=light|fast  RandomX memory mode, saved in your config (light about 256 MB RAM, fast about 2.5 GB RAM)
#   TACHYON_FULL_SYNC=1   mainnet: sync the whole chain from genesis instead of starting from the pinned snapshot
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UI="$ROOT/ui"
# rpc_probe, node_pid_alive, wait_for_node_rpc: patient bootstrap wait.
# shellcheck source=node-wait.sh
source "$UI/node-wait.sh"
NETWORK="${1:-testnet}"
PORT="${TACHYON_UI_PORT:-8080}"
JOBS="${TACHYON_JOBS:-2}"
MAINNET_GENESIS="4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000"

if [[ "$NETWORK" != "mainnet" && "$NETWORK" != "testnet" && "$NETWORK" != "regtest" ]]; then
  echo "Use mainnet, testnet or regtest." >&2
  exit 1
fi

find_bin() {
  local name="$1" dir
  for dir in build build-ui build-release; do
    if [[ -x "$ROOT/$dir/$name" ]]; then
      echo "$ROOT/$dir/$name"
      return 0
    fi
  done
  return 1
}

pick_cxx() {
  if [[ -n "${CXX:-}" ]]; then echo "$CXX"
  elif command -v g++ >/dev/null 2>&1; then echo "g++"
  else echo "c++"; fi
}

# Prints "<chain_id> <genesis_hash>" of the node that answers at $1.
rpc_identity() {
  python3 - "$1" <<'PY'
import json, sys, urllib.request
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tachyoncoin_getChainHead", "params": {}}).encode()
req = urllib.request.Request(sys.argv[1], data=body, headers={"Content-Type": "application/json"})
head = json.load(urllib.request.urlopen(req, timeout=2)).get("result", {})
print(head.get("chain_id", ""), head.get("genesis_hash", ""))
PY
}

NODE=""
UI_DATA=""
LOG=""
PIDFILE=""
NODE_ARGS=()

if [[ "$NETWORK" == "mainnet" ]]; then
  # ---- mainnet: build what is missing, make keys once, start the node on this computer ----
  TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
  KEYS="$TH/mainnet-keys"
  CONF="$TH/mainnet.conf"
  JOINCONF="$TH/mainnet-join.conf"
  UI_DATA="$TH/mainnet-ui"
  LOG="$TH/mainnet-node.log"
  PIDFILE="$TH/mainnet-node.pid"

  # Security fix: a changed shared header needs a clean rebuild. Reusing object files
  # across the config-struct size change can link a node that aborts at startup with
  # "free(): invalid pointer". If any source is newer than the built node, wipe build.
  _node_bin="$(find_bin tachyoncoin-node 2>/dev/null || true)"
  if [[ -n "$_node_bin" && -d "$ROOT/build" ]] && find "$ROOT/src" "$ROOT/include" \( -name '*.cpp' -o -name '*.hpp' \) -newer "$_node_bin" 2>/dev/null | grep -q .; then
    echo "Sources changed since the last build; doing a clean rebuild to avoid an ABI mismatch."
    rm -rf "$ROOT/build"
  fi
  WANT=()
  for target in tachyoncoin-node tachyoncoin-wallet tachyon-miner tachyon_pow; do
    find_bin "$target" >/dev/null || WANT+=("$target")
  done
  if (( ${#WANT[@]} > 0 )); then
    echo "Building ${WANT[*]} with $JOBS jobs. The first build takes several minutes."
    cmake -S "$ROOT" -B "$ROOT/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="$(pick_cxx)"
    cmake --build "$ROOT/build" -j"$JOBS" --target "${WANT[@]}"
  fi
  NODE="$(find_bin tachyoncoin-node)"
  WALLET="$(find_bin tachyoncoin-wallet)"

  mkdir -p "$TH"
  chmod 700 "$TH"
  if [[ ! -f "$CONF" ]]; then
    if [[ -e "$KEYS" ]]; then
      for role in sequencer prover faucet federation payout; do
        if [[ ! -f "$KEYS/$role.json" ]]; then
          echo "$KEYS exists but $role.json is missing. Restore your backup of $KEYS, or move that folder away only if you have never mined on this computer." >&2
          exit 1
        fi
      done
    else
      echo "First run: making mainnet keys on this computer."
      TMPKEYS="$KEYS.new.$$"
      rm -rf "$TMPKEYS"
      TACHYONCOIN_WALLET="$WALLET" "$ROOT/scripts/gen-mainnet-keys.sh" "$TMPKEYS"
      mv "$TMPKEYS" "$KEYS"
      echo "Keys saved in $KEYS"
    fi
    chmod 700 "$KEYS"
    python3 - "$UI" "$ROOT/config/tachyoncoin.mainnet.conf" "$KEYS" "$CONF" "$TH/mainnet" <<'PY'
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from nodecfg import fill_mainnet_config, load_mainnet_keys
template, keys, conf, data = (Path(p) for p in sys.argv[2:6])
text = fill_mainnet_config(template.read_text(), data, load_mainnet_keys(keys))
tmp = conf.with_name(conf.name + ".tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
tmp.replace(conf)
os.chmod(conf, 0o600)
print("Wrote " + str(conf))
PY
  fi

  # Optional: TACHYON_PAYOUT=tchq1... (or a legacy tch1 address) pays the block subsidy to a wallet you
  # already have, and TACHYON_ADDNODE=HOST:9733[,HOST2:9733] joins those peers.
  # Both are written into your local config on every start.
  if [[ -n "${TACHYON_PAYOUT:-}" || -n "${TACHYON_ADDNODE:-}" ]]; then
    python3 - "$CONF" "$UI" <<'PY'
import os, re, sys
from pathlib import Path
conf = Path(sys.argv[1])
sys.path.insert(0, sys.argv[2])
from wallet import decode_address
text = conf.read_text()
payout = os.environ.get("TACHYON_PAYOUT", "").strip()
peers = [p.strip() for p in os.environ.get("TACHYON_ADDNODE", "").split(",") if p.strip()]
if payout:
    try:
        decode_address(payout)
    except Exception:
        sys.exit("TACHYON_PAYOUT is not a TachyonCoin address (new wallets start with tchq1; legacy wallets start with tch1).")
    text, n = re.subn(r'(?m)^miner_payout = .*$', 'miner_payout = "' + payout + '"', text, count=1)
    if n != 1:
        sys.exit("miner_payout line not found in " + str(conf))
if peers:
    for peer in peers:
        if not re.fullmatch(r"[A-Za-z0-9.\-]+:[0-9]{1,5}", peer):
            sys.exit("TACHYON_ADDNODE entries look like HOST:9733, got: " + peer)
    text, n = re.subn(r'(?m)^addnode = .*$', 'addnode = [' + ", ".join('"' + p + '"' for p in peers) + ']', text, count=1)
    if n != 1:
        sys.exit("addnode line not found in " + str(conf))
tmp = conf.with_name(conf.name + ".tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
tmp.replace(conf)
PY
  fi

  # RandomX mode: TACHYON_RANDOMX_MODE=light (about 256 MB RAM, any computer) or fast (about 2.5 GB RAM, faster mining).
  # The choice is written into [consensus] randomx_mode of your local config, so it is kept on every later start.
  # With the variable unset, the mode already in the config stays. Both modes follow the same chain.
  if [[ -n "${TACHYON_RANDOMX_MODE:-}" ]]; then
    case "$TACHYON_RANDOMX_MODE" in light|fast) ;; *) echo "TACHYON_RANDOMX_MODE must be light or fast." >&2; exit 2 ;; esac
    python3 - "$CONF" "$TACHYON_RANDOMX_MODE" <<'PY'
import os, re, sys
from pathlib import Path
conf = Path(sys.argv[1]); mode = sys.argv[2]
out, section, done = [], "", False
for line in conf.read_text().splitlines():
    st = line.strip()
    if st.startswith("[") and st.endswith("]"):
        if section == "consensus" and not done:
            out.append('randomx_mode = "' + mode + '"'); done = True
        section = st.strip("[]").strip()
    elif section == "consensus" and re.match(r"randomx_mode\s*=", st):
        line = 'randomx_mode = "' + mode + '"'; done = True
    out.append(line)
if not done:
    if section == "consensus":
        out.append('randomx_mode = "' + mode + '"')
    else:
        sys.exit("no [consensus] section in " + str(conf))
tmp = conf.with_name(conf.name + ".tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write("\n".join(out) + "\n")
tmp.replace(conf)
PY
  fi
  echo "RandomX mode: $(grep -E '^randomx_mode' "$CONF" | head -n 1 | tr -d ' "' | cut -d= -f2)   (change it: TACHYON_RANDOMX_MODE=light|fast ./start-miner.sh)"

  # M-3: a local RPC token so only the miner UI on this machine can call admin methods (mine/faucet).
  TOKENFILE="$TH/rpc_token"
  if [[ ! -f "$TOKENFILE" ]]; then
    ( umask 077; (openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n") > "$TOKENFILE" )
    chmod 600 "$TOKENFILE"
  fi
  RPC_TOKEN="$(tr -d "[:space:]" < "$TOKENFILE")"
  python3 - "$CONF" "$RPC_TOKEN" <<'PY'
import os, re, sys
from pathlib import Path
conf = Path(sys.argv[1]); tok = sys.argv[2]
text = conf.read_text()
if re.search(r"(?m)^rpc_token = .*$", text):
    text = re.sub(r"(?m)^rpc_token = .*$", 'rpc_token = "' + tok + '"', text, count=1)
else:
    text = re.sub(r"(?m)^(mode = .*)$", r"\1" + chr(10) + 'rpc_token = "' + tok + '"', text, count=1)
tmp = conf.with_name(conf.name + ".tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
tmp.replace(conf)
PY
  export TACHYON_RPC_TOKEN="$RPC_TOKEN"

  # A copy with no secrets that friends can use to join: tachyoncoin-node --config mainnet-join.conf --addnode HOST:9733
  python3 - "$UI" "$CONF" "$JOINCONF" <<'PY'
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from nodecfg import make_join_config
text = make_join_config(Path(sys.argv[2]).read_text())
out = Path(sys.argv[3])
out.write_text(text)
os.chmod(out, 0o644)
PY

  # The miner screen uses the payout key as its wallet, so its balance is the mining income.
  mkdir -p "$UI_DATA"
  chmod 700 "$UI_DATA"
  python3 - "$UI" "$KEYS" "$UI_DATA" <<'PY'
import json, os, sys
from pathlib import Path
keys, data = Path(sys.argv[2]), Path(sys.argv[3])
payout = json.loads((keys / "payout.json").read_text())
wallet = data / "wallet.json"
if not wallet.exists():
    fd = os.open(wallet, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(payout, handle, indent=2)
        handle.write("\n")
elif json.loads(wallet.read_text()).get("address") not in (payout["address"], os.environ.get("TACHYON_PAYOUT", "").strip()):
    print("WARNING: the screen wallet is not the payout wallet, so its balance will not show your mining income.", file=sys.stderr)
    print("         Delete " + str(wallet) + " to go back to the payout wallet.", file=sys.stderr)
setup = data / "setup.json"
if not setup.exists():
    fd = os.open(setup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({"complete": True, "network": "mainnet", "threads": 1, "intensity": 80}, handle, indent=2)
        handle.write("\n")
PY
  RPC="http://127.0.0.1:9732"
  ADDRESS="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$KEYS/payout.json")"
  if [[ -n "${TACHYON_PAYOUT:-}" ]]; then ADDRESS="$TACHYON_PAYOUT"; fi
  if [[ "${TACHYON_NODE_MINE:-0}" == "1" ]]; then NODE_ARGS+=(--mine); fi
  # New mainnet nodes start from the pinned snapshot downloaded from peers, then
  # validate every block after it. TACHYON_FULL_SYNC=1 syncs from genesis instead.
  # The node only tries this when its data folder is empty, and falls back to a
  # normal sync if no peer serves the pinned snapshot.
  if [[ "${TACHYON_FULL_SYNC:-0}" != "1" ]]; then
    NODE_ARGS+=(--snapshot-sync)
    echo "Snapshot sync is on for a new chain (set TACHYON_FULL_SYNC=1 to sync from genesis instead)."
  else
    echo "TACHYON_FULL_SYNC=1: syncing from genesis."
  fi
  NODE_ARGS=(--config "$CONF" "${NODE_ARGS[@]}")
else
  # ---- testnet and regtest ----
  # Security fix: a changed shared header needs a clean rebuild. Reusing object files
  # across the config-struct size change can link a node that aborts at startup with
  # "free(): invalid pointer". If any source is newer than the built node, wipe build.
  _node_bin="$(find_bin tachyoncoin-node 2>/dev/null || true)"
  if [[ -n "$_node_bin" && -d "$ROOT/build" ]] && find "$ROOT/src" "$ROOT/include" \( -name '*.cpp' -o -name '*.hpp' \) -newer "$_node_bin" 2>/dev/null | grep -q .; then
    echo "Sources changed since the last build; doing a clean rebuild to avoid an ABI mismatch."
    rm -rf "$ROOT/build"
  fi
  NODE="$(find_bin tachyoncoin-node || true)"
  if [[ -z "$NODE" || ! -f "$ROOT/build/libtachyon_pow.so" ]]; then
    echo "Building tachyoncoin-node..."
    cmake -S "$ROOT" -B "$ROOT/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="$(pick_cxx)"
    cmake --build "$ROOT/build" -j"$(nproc)" --target tachyoncoin-node tachyoncoin-wallet tachyon_pow
    NODE="$ROOT/build/tachyoncoin-node"
  fi
  UI_DATA="$UI/data"
  mkdir -p "$UI_DATA"
  CONFIG="$(python3 - "$UI" "$NETWORK" <<'PY'
import os, re, sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from nodecfg import rpc_url, write_leader
from wallet import Wallet
ui = Path(sys.argv[1])
network = sys.argv[2]
wallet = Wallet.load_or_create(ui / "data" / "wallet.json")
path = write_leader(ui / "data" / "nodes" / network, wallet, network)
payout = os.environ.get("TACHYON_PAYOUT", "").strip()
address = wallet.address
if payout:
    from wallet import decode_address
    try:
        decode_address(payout)
    except Exception:
        raise SystemExit("TACHYON_PAYOUT is not a TachyonCoin address (new wallets start with tchq1 or the testnet/regtest forms ttchq1/rtchq1; legacy wallets start with tch1).")
    text = path.read_text()
    text, n = re.subn(r'(?m)^miner_payout = .*$', 'miner_payout = "' + payout + '"', text, count=1)
    if n != 1:
        raise SystemExit("miner_payout line not found in " + str(path))
    path.write_text(text)
    address = payout
print(path)
print(rpc_url(network))
print(address)
PY
)"
  TOML="$(echo "$CONFIG" | sed -n '1p')"
  RPC="$(echo "$CONFIG" | sed -n '2p')"
  ADDRESS="$(echo "$CONFIG" | sed -n '3p')"
  LOG="$UI/data/nodes/$NETWORK/node.log"
  PIDFILE="$UI/data/nodes/$NETWORK/node.pid"
  NODE_ARGS=(--config "$TOML")
fi

NODE_PID=""
if ! rpc_probe "$RPC" 2>/dev/null; then
  if [[ -f "$PIDFILE" ]]; then
    NODE_PID="$(tr -d '[:space:]' < "$PIDFILE" || true)"
  fi
  if [[ -n "$NODE_PID" ]] && node_pid_is_tachyon "$NODE_PID"; then
    echo "The $NETWORK node is already running (pid $NODE_PID) and still loading its saved chain."
  else
    echo "Starting $NETWORK node at $RPC"
    nohup "$NODE" "${NODE_ARGS[@]}" >>"$LOG" 2>&1 &
    NODE_PID=$!
    echo "$NODE_PID" >"$PIDFILE"
  fi
  echo "Waiting for the $NETWORK node to finish loading and open RPC at $RPC."
  echo "A long saved chain can take a minute or more. Progress is printed while it loads."
  wait_rc=0
  wait_for_node_rpc "$RPC" "$NODE_PID" "$LOG" || wait_rc=$?
  if (( wait_rc != 0 )); then
    if [[ "$NETWORK" == "mainnet" || "$wait_rc" -eq 1 ]]; then
      if [[ "$wait_rc" -eq 1 ]]; then
        echo "The $NETWORK node exited during startup. Read the log: $LOG" >&2
      else
        echo "The $NETWORK node did not open RPC in time. Read the log: $LOG" >&2
      fi
      exit 1
    fi
    echo "The node has not answered yet. The screen will show NODE OFFLINE. Log: $LOG" >&2
  fi
fi

if [[ "$NETWORK" == "mainnet" ]]; then
  if rpc_probe "$RPC" 2>/dev/null; then
    read -r CHAIN GENESIS < <(rpc_identity "$RPC")
    if [[ "$GENESIS" != "$MAINNET_GENESIS" ]]; then
      echo "Something at $RPC answered with chain '$CHAIN' and genesis '$GENESIS', not the TachyonCoin mainnet genesis. Stopping the node I started." >&2
      if [[ -f "$PIDFILE" ]]; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; fi
      exit 1
    fi
    echo "Genesis $GENESIS (matches mainnet)"
  else
    echo "The mainnet node did not start. Read the log: $LOG" >&2
    tail -n 5 "$LOG" >&2 || true
    exit 1
  fi
  LAN="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  echo
  echo "=================== TACHYONCOIN MAINNET ==================="
  echo "KEYS     $KEYS"
  echo "CONFIG   $CONF   (holds the secret keys too)"
  echo "FOR FRIENDS  $JOINCONF   (no secrets; this one is safe to share)"
  echo "CHAIN    $TH/mainnet"
  echo "Back up the whole folder $TH now, onto a USB stick or another"
  echo "computer. Without it, your mined TCH and your chain are gone."
  echo "Never share it, never post it, never put it in git."
  echo
  echo "Peers connect to  HOST:9733"
  echo "  inside your network:  ${LAN:-this-computer}:9733"
  echo "  from the internet:    YOUR-PUBLIC-IP:9733  (forward TCP 9733 on your router)"
  echo "Friends join with: tachyoncoin-node --config mainnet-join.conf --addnode HOST:9733"
  echo "RPC stays private on 127.0.0.1:9732. Do not forward 9732."
  echo "Stop the node with ./ui/stop-mining.sh"
  echo "============================================================"
  echo
fi

# ---- wallet gateway: the only public door for the phone and desktop wallet apps ----
# It forwards read methods and already-signed transactions only. TACHYON_GATEWAY=0 turns it off.
GW_PORT="${TACHYON_GATEWAY_PORT:-9734}"
GW_PIDFILE="${PIDFILE%node.pid}gateway.pid"
GW_LOG="${LOG%.log}-gateway.log"
if [[ "${TACHYON_GATEWAY:-1}" != "0" ]]; then
  if [[ -f "$GW_PIDFILE" ]] && kill -0 "$(cat "$GW_PIDFILE")" 2>/dev/null && grep -q gateway.py "/proc/$(cat "$GW_PIDFILE")/cmdline" 2>/dev/null; then
    echo "Wallet gateway already running (pid $(cat "$GW_PIDFILE"))"
  else
    nohup python3 "$UI/gateway.py" --rpc "$RPC" --port "$GW_PORT" >>"$GW_LOG" 2>&1 &
    echo $! >"$GW_PIDFILE"
    sleep 0.5
  fi
  GW_LAN="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  echo
  echo "WALLET GATEWAY  port $GW_PORT  (wallet apps: read balances and send signed transactions only)"
  echo "  this computer:        http://127.0.0.1:$GW_PORT"
  echo "  phones on your Wi-Fi: http://${GW_LAN:-THIS-COMPUTER-IP}:$GW_PORT"
  echo "  from the internet:    http://YOUR-PUBLIC-IP:$GW_PORT  (forward TCP $GW_PORT on your router)"
  echo "  The wallet app connects to the built-in HTTPS address on its own. Log: $GW_LOG"
  echo
  # Optional HTTPS for the web wallet (an HTTPS page cannot call an http:// node), with no router setup:
  # TACHYON_TUNNEL=1 opens a Cloudflare quick tunnel to the gateway port ONLY (never 9732 or 9733).
  if [[ "${TACHYON_TUNNEL:-0}" == "1" ]]; then
    TUN_PIDFILE="${PIDFILE%node.pid}tunnel.pid"
    TUN_LOG="${LOG%.log}-tunnel.log"
    if ! command -v cloudflared >/dev/null 2>&1; then
      echo "TACHYON_TUNNEL=1 needs cloudflared. Install it once:" >&2
      echo "  curl -L -o /tmp/cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb && sudo dpkg -i /tmp/cloudflared.deb" >&2
    else
      if [[ -f "$TUN_PIDFILE" ]] && kill -0 "$(cat "$TUN_PIDFILE")" 2>/dev/null; then kill "$(cat "$TUN_PIDFILE")" 2>/dev/null || true; fi
      : >"$TUN_LOG"
      nohup cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:$GW_PORT" >>"$TUN_LOG" 2>&1 &
      echo $! >"$TUN_PIDFILE"
      TUN_URL=""
      for _ in $(seq 1 60); do
        TUN_URL="$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$TUN_LOG" | head -n1 || true)"
        [[ -n "$TUN_URL" ]] && break
        sleep 0.5
      done
      if [[ -n "$TUN_URL" ]]; then
        echo "WALLET HTTPS URL  $TUN_URL"
        echo "  Phones anywhere could use this address. No port forwarding needed."
        echo "  It only reaches the gateway. The address changes every time the tunnel restarts."
      else
        echo "The tunnel did not report a URL yet. Log: $TUN_LOG" >&2
      fi
      echo
    fi
  fi

  # Permanent HTTPS address through ngrok, exposing the gateway port ONLY (never 9732 or 9733):
  #   TACHYON_NGROK_DOMAIN=your-name.ngrok-free.dev ./ui/start-mining.sh mainnet
  if [[ -n "${TACHYON_NGROK_DOMAIN:-}" ]]; then
    NG_DOMAIN="${TACHYON_NGROK_DOMAIN#https://}"
    NG_DOMAIN="${NG_DOMAIN#http://}"
    NG_DOMAIN="${NG_DOMAIN%%/*}"
    NG_PIDFILE="${PIDFILE%node.pid}ngrok.pid"
    NG_LOG="${LOG%.log}-ngrok.log"
    if ! command -v ngrok >/dev/null 2>&1; then
      echo "TACHYON_NGROK_DOMAIN is set but ngrok is not installed. Install it once (Ubuntu/WSL):" >&2
      echo "  curl -sSL https://ngrok-agent.s3.amazonaws.com/ngrok.asc | sudo tee /etc/apt/trusted.gpg.d/ngrok.asc >/dev/null" >&2
      echo "  echo deb https://ngrok-agent.s3.amazonaws.com buster main | sudo tee /etc/apt/sources.list.d/ngrok.list" >&2
      echo "  sudo apt update && sudo apt install -y ngrok" >&2
      echo "Then add your authtoken (copy it from the ngrok dashboard yourself; do not paste it into a chat):" >&2
      echo "  ngrok config add-authtoken YOUR_TOKEN" >&2
    else
      if [[ -f "$NG_PIDFILE" ]] && kill -0 "$(cat "$NG_PIDFILE")" 2>/dev/null && grep -q ngrok "/proc/$(cat "$NG_PIDFILE")/cmdline" 2>/dev/null; then
        kill "$(cat "$NG_PIDFILE")" 2>/dev/null || true
        sleep 1
      fi
      : >"$NG_LOG"
      nohup ngrok http --url="https://$NG_DOMAIN" "$GW_PORT" --log=stdout >>"$NG_LOG" 2>&1 &
      echo $! >"$NG_PIDFILE"
      NG_OK=""
      for _ in $(seq 1 40); do
        if grep -q "started tunnel" "$NG_LOG" 2>/dev/null; then NG_OK=1; break; fi
        if grep -qE "ERR_NGROK|lvl=eror" "$NG_LOG" 2>/dev/null; then break; fi
        kill -0 "$(cat "$NG_PIDFILE")" 2>/dev/null || break
        sleep 0.5
      done
      echo
      if [[ -n "$NG_OK" ]]; then
        echo "WALLET HTTPS URL  https://$NG_DOMAIN"
        echo "  The wallet app uses this address automatically. It only reaches the gateway."
      else
        echo "ngrok did not start the tunnel. Last lines of $NG_LOG:" >&2
        tail -n 8 "$NG_LOG" >&2 || true
        echo "If it says authtoken, run: ngrok config add-authtoken YOUR_TOKEN  (copy the token from the ngrok dashboard yourself)" >&2
      fi
      echo
    fi
  fi
fi

echo "Payout $ADDRESS"
echo "Miner http://127.0.0.1:${PORT}"
export TACHYON_RPC="$RPC"
export TACHYON_UI_PORT="$PORT"
export TACHYON_UI_DATA="$UI_DATA"
exec "$UI/run.sh"
