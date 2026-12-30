#!/usr/bin/env python3
"""Print a mainnet checkpoint candidate from a trusted RPC endpoint.

This script does not edit source. After two independent reads agree, copy the
height and hash into kMainnetCheckpoints in src/network.cpp and rebuild.

Example:
  python3 scripts/fetch-checkpoint.py --rpc https://rpc.tachyon-coin.com/rpc --height 179000
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request


def rpc(url: str, method: str, params: dict) -> dict:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode())
    if "error" in payload:
        raise SystemExit(payload["error"])
    return payload["result"]


def block_hash(url: str, height: int) -> str:
    block = rpc(url, "tachyoncoin_getBlockByHeight", {"height": height})
    value = block.get("hash") or block.get("block_hash")
    if not isinstance(value, str) or len(value) != 64:
        raise SystemExit("RPC did not return a 32-byte block hash")
    return value.lower()


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch a verified mainnet checkpoint candidate")
    parser.add_argument("--rpc", default="https://rpc.tachyon-coin.com/rpc")
    parser.add_argument("--height", type=int, required=True)
    parser.add_argument("--confirm-rpc", default="", help="Optional second RPC that must return the same hash")
    args = parser.parse_args()
    first = block_hash(args.rpc, args.height)
    second = block_hash(args.rpc, args.height)
    if first != second:
        raise SystemExit("the same RPC returned two different hashes")
    if args.confirm_rpc:
        other = block_hash(args.confirm_rpc, args.height)
        if other != first:
            raise SystemExit("the second RPC returned a different hash")
    print(f"{{{args.height}, \"{first}\"}},")
    print("Add that line to kMainnetCheckpoints only after you trust both reads.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
