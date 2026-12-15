#!/usr/bin/env bash
# Show what the local mainnet node sees on the network: peers, relay mode, mempool.
#   bash ui/net-status.sh
# Reads the node's local RPC (127.0.0.1 only). Read-only; changes nothing.
set -euo pipefail
RPC="${TACHYON_RPC:-http://127.0.0.1:9732}"
python3 - "$RPC" <<'PY'
import json, sys, urllib.request

rpc = sys.argv[1]

def call(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        out = json.loads(resp.read())
    if "error" in out:
        raise SystemExit(method + ": " + out["error"].get("message", "error") +
                         "\nThis node is older than the network update (or it is not running).")
    return out["result"]

try:
    net = call("tachyoncoin_getNetworkInfo")
except OSError:
    raise SystemExit("The node is not answering on " + rpc + ". Start it first.")
peers = call("tachyoncoin_getPeerInfo")["peers"]
pool = call("tachyoncoin_getMempoolInfo")
print("Height:            ", net.get("height"))
print("P2P listening on:  ", net.get("listen", "off"))
print("Peers:             ", len(peers), "(outbound", net.get("outbound", 0), "/ inbound", str(net.get("inbound", 0)) + ")")
print("Known addresses:   ", net.get("known_addresses", 0), "  banned IPs:", net.get("banned", 0))
print("Seeds:             ", ", ".join(net.get("seeds", [])) or "none")
print("Mempool:           ", pool["size"], "txs (" + str(pool["local"]) + " sent through this node,", pool["conflict_slots"], "conflicts)")
print()
if not peers:
    print("No peers connected yet. That is normal if nobody else is online right now.")
for p in peers:
    side = "in " if p["inbound"] else "out"
    relay = "new relay" if p["version"] >= 2 else "old node"
    print(f'  {side} {p["addr"]:<24} {relay:<9} blocks rx {p["blocks_received"]:<6} txs rx {p["txs_received"]:<6} ban score {p["ban_score"]}')
PY
