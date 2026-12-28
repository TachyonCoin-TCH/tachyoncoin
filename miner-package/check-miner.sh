#!/usr/bin/env bash
# Show the height of your node, the difficulty, and the balance of your payout address.
cd "$(dirname "$0")"
TH="${TACHYON_HOME:-$HOME/.tachyoncoin}"
python3 - "$TH/mainnet.conf" <<'PY'
import json, re, sys, urllib.request
from pathlib import Path
GENESIS = "4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000"
URL = "http://127.0.0.1:9732"
def call(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    data = json.load(urllib.request.urlopen(req, timeout=4))
    if data.get("error"):
        raise SystemExit(str(data["error"]))
    return data["result"]
try:
    head = call("tachyoncoin_getChainHead")
except Exception as exc:
    sys.exit("The node is not answering on 127.0.0.1:9732 (" + str(exc) + "). Start it with ./start-miner.sh")
print("Chain:        ", head["chain_id"], "| genesis", "OK (mainnet)" if head["genesis_hash"] == GENESIS else "DIFFERENT - not mainnet")
print("Height:       ", head["height"])
print("Tip block:    ", head["block_hash"])
info = call("tachyoncoin_getmininginfo")
print("Difficulty:   ", "bits 0x" + info["next_bits"], "(ceiling 0x" + info["pow_limit_bits"] + ")")
try:
    net = call("tachyoncoin_getNetworkInfo")
    npeers = net["inbound"] + net["outbound"]
    print("Peers:        ", npeers, "connected (" + str(net["outbound"]) + " out, " + str(net["inbound"]) + " in)")
    lh = int(head["height"])
    best = net.get("peer_height")
    syncing = net.get("syncing")
    if best is None:
        try:
            pinfo = call("tachyoncoin_getPeerInfo").get("peers", [])
            hs = sorted(int(p["height"]) for p in pinfo if p.get("height") is not None and p.get("ready", True))
            best = hs[(len(hs) - 1) // 2] if hs else None
        except BaseException:
            best = None
    if best is not None:
        best = int(best)
        if syncing is True or (syncing is None and lh + 2 < best):
            print("Sync:          SYNCING", lh, "/", best, "(local height / network peer height). Wait until caught up before mining.")
        else:
            print("Sync:          caught up (local height", lh, ", network peer height", best, ")")
    elif npeers:
        print("Sync:          peer height unknown (peer runs an older node)")
    else:
        print("Sync:          no peers, cannot compare heights")
    print("Mempool:      ", net["mempool"], "pending transactions")
except SystemExit:
    print("Peers:         (this node is older than the network update)")
text = open(sys.argv[1]).read()
m = re.search(r'(?m)^miner_payout = "((?:ttchq1|rtchq1|tchq1|ttch1|rtch1|tch1)[0-9a-f]{72})"', text)
if m:
    acct = call("tachyoncoin_getAccount", {"address": m.group(1)})
    print("Payout wallet:", m.group(1))
    print("Balance:      ", acct["balance_tch"], "TCH on this node's chain")
    home = str(Path(sys.argv[1]).parent)
    holder = None
    for cand in (Path(home) / "miner-wallet.json", Path(home) / "mainnet-keys" / "payout.json", Path(home) / "mainnet-ui" / "wallet.json"):
        try:
            if json.load(open(cand)).get("address") == m.group(1):
                holder = cand
                break
        except Exception:
            pass
    if holder:
        print("Key file:     ", holder, "(back it up; never share it)")
    else:
        print("Key file:      not on this computer (the key is in the wallet where the address was made)")
PY
