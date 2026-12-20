#!/usr/bin/env bash
# Wait for a TachyonCoin node to finish loading its saved chain and open RPC.
# The node binds RPC only after bootstrap, so a long chain can take well over
# the old ~16s launcher wait even while the process is healthy.
#
# Sourced by ui/start-mining.sh. Also runnable for tests:
#   ./ui/node-wait.sh RPC_URL PID [LOGFILE]
#
# Environment (optional):
#   TACHYON_NODE_START_TIMEOUT         seconds to wait while the node stays alive (default 600)
#   TACHYON_NODE_START_POLL            seconds between probes (default 0.4)
#   TACHYON_NODE_START_PROGRESS_SECS   seconds between progress lines (default 5)

# JSON-RPC probe used by the launcher. Silent on failure.
rpc_probe() {
  python3 - "$1" <<'PY'
import json, sys, urllib.request
url = sys.argv[1]
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tachyoncoin_getChainHead", "params": {}}).encode()
urllib.request.urlopen(urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}), timeout=0.6).read()
PY
}

# True when PID is a live, non-zombie process.
node_pid_alive() {
  local pid="${1:-}" stat state
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  if [[ -r "/proc/$pid/stat" ]]; then
    stat="$(cat "/proc/$pid/stat" 2>/dev/null || true)"
    [[ -n "$stat" ]] || return 1
    # comm can contain spaces; state is the first field after the last ')'
    state="${stat##*) }"
    state="${state%% *}"
    [[ "$state" != "Z" && "$state" != "X" ]] || return 1
  fi
  return 0
}

# True when PID looks like the tachyoncoin-node we (or a previous start) launched.
node_pid_is_tachyon() {
  local pid="${1:-}"
  node_pid_alive "$pid" || return 1
  [[ -r "/proc/$pid/cmdline" ]] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q tachyoncoin-node
}

node_start_timeout_secs() {
  local timeout="${TACHYON_NODE_START_TIMEOUT:-600}"
  if ! [[ "$timeout" =~ ^[1-9][0-9]*$ ]]; then
    echo "TACHYON_NODE_START_TIMEOUT must be a positive integer number of seconds." >&2
    return 1
  fi
  echo "$timeout"
}

# Wait until RPC answers, the launched PID exits, or the timeout elapses.
# Returns 0 if RPC is up, 1 if the process died, 2 if still alive at timeout.
wait_for_node_rpc() {
  local rpc="$1"
  local pid="${2:-}"
  local log="${3:-}"
  local timeout poll progress_every start now elapsed last_progress
  timeout="$(node_start_timeout_secs)" || return 2
  poll="${TACHYON_NODE_START_POLL:-0.4}"
  progress_every="${TACHYON_NODE_START_PROGRESS_SECS:-5}"
  if ! [[ "$progress_every" =~ ^[1-9][0-9]*$ ]]; then
    progress_every=5
  fi

  start="$(date +%s)"
  last_progress=0
  while true; do
    if rpc_probe "$rpc" 2>/dev/null; then
      now="$(date +%s)"
      elapsed=$((now - start))
      if (( elapsed >= progress_every )); then
        echo "Node RPC is ready after ${elapsed}s."
      fi
      return 0
    fi

    if [[ -n "$pid" ]] && ! node_pid_alive "$pid"; then
      echo "The node process (pid $pid) exited while loading its saved chain. RPC never opened." >&2
      if [[ -n "$log" ]]; then
        echo "Read the log: $log" >&2
        # Give the crashing process a moment to flush its last log lines.
        sleep 0.2
        if [[ -f "$log" ]]; then
          tail -n 20 "$log" >&2 || true
        fi
      fi
      return 1
    fi

    now="$(date +%s)"
    elapsed=$((now - start))
    if (( elapsed >= timeout )); then
      echo "The node is still running but RPC at $rpc did not answer within ${timeout}s." >&2
      echo "A long saved chain can take several minutes to load. Leave the node running, or raise TACHYON_NODE_START_TIMEOUT and start again." >&2
      if [[ -n "$log" ]]; then
        echo "Log: $log" >&2
      fi
      return 2
    fi

    if (( elapsed >= progress_every && elapsed - last_progress >= progress_every )); then
      echo "Still loading the saved chain (${elapsed}s elapsed). The node is running; RPC opens after bootstrap finishes."
      last_progress=$elapsed
    fi
    sleep "$poll"
  done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  if [[ $# -lt 2 ]]; then
    echo "Usage: $0 RPC_URL PID [LOGFILE]" >&2
    exit 2
  fi
  wait_for_node_rpc "$1" "$2" "${3:-}"
fi
