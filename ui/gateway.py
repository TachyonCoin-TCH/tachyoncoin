#!/usr/bin/env python3
"""TachyonCoin wallet gateway.

The node's JSON-RPC (9732 mainnet, 19732 testnet, 29732 regtest) listens on
127.0.0.1 only, and it has admin methods (generate, faucet) that must never be
public. This gateway is the one door phones and the desktop wallet use:

* it forwards ONLY read methods and submit-a-signed-transaction;
* it adds gateway_getHistory, built from an index of the chain it keeps itself;
* it sends CORS headers so the wallet app can call it;
* it rate-limits per client IP and caps request size.

It never holds keys. Wallets sign on their own device and send only the signed
transaction bytes.

    python3 ui/gateway.py --rpc http://127.0.0.1:9732 --port 9734
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wallet import decode_address, encode_address  # noqa: E402

VERSION = "2"
MAX_STATUS_HASHES = 50
MAX_BODY = 32 * 1024
MAX_TX_HEX = 16384
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEXANY = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
DAG_ACTIVATION_HEIGHT = 14_700
BLOCK_MAGICS = (b"TACH.block.v2", b"TACH.block.v3", b"TACH.block.v4")

# Methods passed straight to the node. Anything else is refused.
FORWARD = {
    "tachyoncoin_getChainHead",
    "tachyoncoin_getAccount",
    "tachyoncoin_getTransaction",
    "tachyoncoin_getFeeSchedule",
    "tachyoncoin_getsupply",
    "tachyoncoin_status",
    "tachyoncoin_sendTransaction",
    # Read-only explorer methods (no admin, page sizes capped in check_params and in the node).
    "tachyoncoin_getmininginfo",
    "tachyoncoin_getBlockByHeight",
    "tachyoncoin_getBlockByHash",
    "tachyoncoin_getRecentBlocks",
    "tachyoncoin_getRecentTransactions",
    # Soft receipts (read-only): per-tx state, peers that relayed it, first-seen time, conflicts.
    "tachyoncoin_getTxStatus",
    "tachyoncoin_getTxStatuses",
    "tachyoncoin_getPendingTransactions",
    "tachyoncoin_getMempoolInfo",
    # Public mining stats: difficulty, estimated network hashrate, average block time, peer count.
    "tachyoncoin_getNetworkStats",
}
LOCAL = {"gateway_getHistory", "gateway_info", "gateway_txStatus", "gateway_pendingByAddress"}
# Wallet-facing aliases (gateway_ names) for the node's soft-receipt methods.
ALIASES = {"gateway_txStatus": "tachyoncoin_getTxStatus", "gateway_pendingByAddress": "tachyoncoin_getPendingTransactions"}


class RpcError(Exception):
    def __init__(self, message: str, code: int = -32000):
        super().__init__(message)
        self.code = code


def rpc_call(url: str, method: str, params=None, timeout: float = 5.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    if data.get("error"):
        raise RpcError(str(data["error"].get("message") or "node error"))
    return data.get("result")


def parse_header(hex_text: str):
    """Decode a serialized block (TACH.block.v2/v3/v4), including BlockDAG parent_hashes."""
    try:
        raw = bytes.fromhex(hex_text)
    except ValueError:
        return None
    magic = next((item for item in BLOCK_MAGICS if raw.startswith(item)), None)
    if magic is None or len(raw) < 15:
        return None
    i = 13

    def need(n):
        nonlocal i
        if i + n > len(raw):
            raise ValueError("short block")
        chunk = raw[i : i + n]
        i += n
        return chunk

    def need_str():
        n = int.from_bytes(need(2), "little")
        return need(n)

    try:
        chain_id = need_str().decode("utf-8", "replace")
        height = int.from_bytes(need(8), "little")
        parent = need(32)
        slot = int.from_bytes(need(8), "little")
        timestamp_ms = int.from_bytes(need(8), "little")
        state_root = need(32)
        tx_root = need(32)
        waves = int.from_bytes(need(4), "little")
        coinbase = int.from_bytes(need(8), "little")
        bits = int.from_bytes(need(4), "little")
        nonce = int.from_bytes(need(4), "little")
        miner = need(32)
    except ValueError:
        return None
    parsed = {
        "version": magic.decode(),
        "chain_id": chain_id,
        "height": height,
        "parent": parent.hex(),
        "slot": slot,
        "timestamp_ms": timestamp_ms,
        "state_root": state_root.hex(),
        "tx_root": tx_root.hex(),
        "waves": waves,
        "coinbase": coinbase,
        "bits": bits,
        "nonce": nonce,
        "miner": encode_address(miner),
        "coinbase_message": "",
        "parent_hashes": [],
        "tx_count": 0,
    }
    try:
        if i + 4 > len(raw):
            return parsed
        ntx = int.from_bytes(need(4), "little")
        if ntx > 10000:
            return parsed
        for _ in range(ntx):
            ln = int.from_bytes(need(4), "little")
            if ln > 1_000_000:
                raise ValueError("tx too large")
            need(ln)
        parsed["tx_count"] = ntx
        if magic in (b"TACH.block.v3", b"TACH.block.v4"):
            parsed["coinbase_message"] = need_str().decode("utf-8", "replace")
        if magic == b"TACH.block.v4":
            np = int.from_bytes(need(4), "little")
            if np == 0 or np > 10:
                raise ValueError("DAG parent count")
            parsed["parent_hashes"] = [need(32).hex() for _ in range(np)]
        if i + 64 <= len(raw):
            parsed["signature"] = need(64).hex()
    except ValueError:
        pass
    return parsed


def block_coinbase_and_miner(block: dict, header: dict | None = None):
    """Coinbase and miner from a parsed header, falling back to the node's JSON fields."""
    header = header or {}
    miner = str(header.get("miner") or block.get("miner") or "")
    coinbase = header.get("coinbase")
    if coinbase is None and block.get("coinbase") not in (None, ""):
        try:
            coinbase = int(block.get("coinbase"))
        except (TypeError, ValueError):
            coinbase = None
    return coinbase, miner


def canonical(address: str) -> str:
    """Accept any tch1/ttch1/rtch1 form and key the index by the public key."""
    return decode_address(address).hex()


class Index:
    """Per-address history, rebuilt by reading blocks from the node."""

    def __init__(self, rpc: str):
        self.rpc = rpc
        self.mu = threading.Lock()
        self.genesis = ""
        self.height = -1
        self.hashes: dict[int, str] = {}
        self.by_key: dict[str, list[dict]] = {}
        self.error: str | None = None
        self.stop = threading.Event()

    def reset(self, genesis: str) -> None:
        self.genesis = genesis
        self.height = -1
        self.hashes = {}
        self.by_key = {}

    def _add(self, key: str, entry: dict) -> None:
        self.by_key.setdefault(key, []).append(entry)

    def _ingest(self, block: dict) -> None:
        height = int(block.get("height", 0))
        header = parse_header(str(block.get("hex") or "")) or {}
        ts = int(block.get("timestamp_ms") or header.get("timestamp_ms") or 0)
        coinbase, miner = block_coinbase_and_miner(block, header)
        # Index paid coinbase, including 0 for BlockDAG red blocks. Skip genesis-style
        # zero coinbase before DAG activation so empty rewards stay out of history.
        if miner and coinbase is not None and (int(coinbase) > 0 or height >= DAG_ACTIVATION_HEIGHT):
            try:
                key = canonical(miner)
            except Exception:
                key = ""
            if key:
                self._add(
                    key,
                    {
                        "hash": str(block.get("hash") or ""),
                        "kind": "reward",
                        "sender": "",
                        "receiver": miner,
                        "amount": str(int(coinbase)),
                        "fee": "0",
                        "height": height,
                        "timestamp_ms": ts,
                    },
                )
        for tx in block.get("txs") or []:
            entry = {
                "hash": str(tx.get("hash") or ""),
                "kind": str(tx.get("kind") or "transfer"),
                "sender": str(tx.get("sender") or ""),
                "receiver": str(tx.get("receiver") or ""),
                "amount": str(tx.get("amount") or "0"),
                "fee": str(tx.get("fee") or "0"),
                "height": height,
                "timestamp_ms": ts,
            }
            keys = set()
            for side in (entry["sender"], entry["receiver"]):
                try:
                    keys.add(canonical(side))
                except Exception:
                    pass
            for key in keys:
                self._add(key, entry)
        self.hashes[height] = str(block.get("hash") or "")
        self.height = height

    def sync_once(self) -> None:
        head = rpc_call(self.rpc, "tachyoncoin_getChainHead", timeout=3)
        tip = int(head.get("height", 0))
        genesis = str(head.get("genesis_hash") or "")
        with self.mu:
            if genesis != self.genesis:
                self.reset(genesis)
            if self.height >= 0:
                if self.height > tip:
                    self.reset(genesis)
                else:
                    check = rpc_call(self.rpc, "tachyoncoin_getBlockByHeight", {"height": self.height}, timeout=5)
                    if str(check.get("hash") or "") != self.hashes.get(self.height):
                        self.reset(genesis)
            start = self.height + 1
        for height in range(start, tip + 1):
            if self.stop.is_set():
                return
            block = rpc_call(self.rpc, "tachyoncoin_getBlockByHeight", {"height": height}, timeout=5)
            with self.mu:
                if self.height == height - 1:
                    self._ingest(block)

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self.sync_once()
                with self.mu:
                    self.error = None
            except Exception as exc:  # node offline, keep trying
                with self.mu:
                    self.error = str(exc) or exc.__class__.__name__
            self.stop.wait(1.0)

    def history(self, address: str, limit: int) -> dict:
        key = canonical(address)
        with self.mu:
            items = list(self.by_key.get(key, []))
            indexed = self.height
        items.reverse()
        out = []
        for item in items[:limit]:
            entry = dict(item)
            entry["state"] = "confirmed"
            entry["confirmations"] = max(0, indexed - int(entry.get("height", 0)) + 1)
            out.append(entry)
        return {"address": address, "indexed_height": indexed, "count": len(items), "txs": out}


def pending_for(rpc: str, address: str) -> list:
    """Unconfirmed txs for an address with their soft-receipt status. Empty if the node is too old or offline."""
    try:
        res = rpc_call(rpc, "tachyoncoin_getPendingTransactions", {"address": address, "limit": 50}, timeout=3)
        txs = res.get("txs") if isinstance(res, dict) else None
        return txs if isinstance(txs, list) else []
    except Exception:
        return []


class Bucket:
    def __init__(self, rate: float, burst: float):
        self.rate, self.burst = rate, burst
        self.tokens: dict[str, tuple[float, float]] = {}
        self.mu = threading.Lock()

    def take(self, who: str, cost: float = 1.0) -> bool:
        now = time.monotonic()
        with self.mu:
            tokens, last = self.tokens.get(who, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= cost
            self.tokens[who] = (tokens - cost if ok else tokens, now)
            if len(self.tokens) > 50_000:
                self.tokens = {k: v for k, v in self.tokens.items() if now - v[1] < 60}
            return ok


def check_params(method: str, params) -> dict:
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise RpcError("params must be an object", -32602)
    if method in ("tachyoncoin_getTxStatus", "gateway_txStatus"):
        value = params.get("hash", params.get("tx", params.get("txid", params.get("id"))))
        if not isinstance(value, str) or not HEX64.match(value):
            raise RpcError("hash must be 64 hex characters", -32602)
        return {"hash": value.lower()}
    if method == "tachyoncoin_getNetworkStats":
        window = params.get("window", 30)
        if isinstance(window, bool) or not isinstance(window, int):
            raise RpcError("window must be an integer", -32602)
        return {"window": max(1, min(window, 144))}
    if method == "tachyoncoin_getTxStatuses":
        hashes = params.get("hashes")
        if not isinstance(hashes, list) or not hashes or len(hashes) > MAX_STATUS_HASHES:
            raise RpcError("hashes must be a list of 1 to %d tx hashes" % MAX_STATUS_HASHES, -32602)
        for value in hashes:
            if not isinstance(value, str) or not HEX64.match(value):
                raise RpcError("each hash must be 64 hex characters", -32602)
        return {"hashes": [h.lower() for h in hashes]}
    if method in ("tachyoncoin_getAccount", "gateway_getHistory", "tachyoncoin_getPendingTransactions", "gateway_pendingByAddress"):
        address = params.get("address")
        if not isinstance(address, str) or len(address) > 100:
            raise RpcError("address required", -32602)
        try:
            decode_address(address)
        except Exception:
            raise RpcError("bad address", -32602)
        # The node reads tch1 addresses; ttch1/rtch1 carry the same key.
        out = {"address": encode_address(decode_address(address))}
        if method == "gateway_getHistory":
            limit = params.get("limit", 50)
            out["limit"] = max(1, min(int(limit) if isinstance(limit, int) else 50, 200))
        if method in ("tachyoncoin_getPendingTransactions", "gateway_pendingByAddress"):
            limit = params.get("limit", 50)
            out["limit"] = max(1, min(int(limit) if isinstance(limit, int) and not isinstance(limit, bool) else 50, 50))
        return out
    if method == "tachyoncoin_getBlockByHeight":
        h = params.get("height")
        if isinstance(h, bool) or not isinstance(h, (int, str)):
            raise RpcError("height required", -32602)
        try:
            hi = int(h)
        except Exception:
            raise RpcError("height must be an integer", -32602)
        if hi < 0:
            raise RpcError("height must be >= 0", -32602)
        return {"height": hi}
    if method == "tachyoncoin_getBlockByHash":
        value = params.get("hash")
        if not isinstance(value, str) or not HEX64.match(value):
            raise RpcError("hash must be 64 hex characters", -32602)
        return {"hash": value}
    if method in ("tachyoncoin_getRecentBlocks", "tachyoncoin_getRecentTransactions"):
        out: dict = {}
        limit = params.get("limit")
        if limit is not None and not isinstance(limit, bool):
            try:
                out["limit"] = max(1, min(int(limit), 50))
            except Exception:
                raise RpcError("limit must be an integer", -32602)
        before = params.get("before")
        if before is not None and not isinstance(before, bool):
            try:
                bi = int(before)
            except Exception:
                raise RpcError("before must be an integer", -32602)
            if bi < 0:
                raise RpcError("before must be >= 0", -32602)
            out["before"] = bi
        return out
    if method == "tachyoncoin_getTransaction":
        value = params.get("hash", params.get("tx"))
        if not isinstance(value, str) or not HEX64.match(value):
            raise RpcError("hash must be 64 hex characters", -32602)
        return {"hash": value}
    if method == "tachyoncoin_sendTransaction":
        value = params.get("tx")
        if not isinstance(value, str) or len(value) > MAX_TX_HEX or not HEXANY.match(value):
            raise RpcError("tx must be signed transaction hex", -32602)
        magic = bytes.fromhex(value[:20])
        if not (magic.startswith(b"TACH.tx.v2") or magic.startswith(b"TACH.tx.v3")):
            raise RpcError("only signed TACH.tx.v2 or TACH.tx.v3 transactions", -32602)
        return {"tx": value}
    return {}


class Gateway(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, rpc: str, index: Index, rate: float, burst: float, send_rate: float):
        super().__init__(addr, Handler)
        self.rpc = rpc
        self.index = index
        self.reads = Bucket(rate, burst)
        self.sends = Bucket(send_rate, 5)
        self.global_bucket = Bucket(rate * 20, burst * 20)  # M-5 global cap


class Handler(BaseHTTPRequestHandler):
    server: Gateway
    server_version = "TachyonGateway/" + VERSION
    sys_version = ""

    def log_message(self, fmt, *args):
        if os.environ.get("TACHYON_GATEWAY_LOG") == "1":
            sys.stderr.write("gateway %s %s\n" % (self.client_address[0], fmt % args))

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, ngrok-skip-browser-warning")
        self.send_header("Access-Control-Max-Age", "600")

    def _json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        if self.path.split("?")[0] in ("/", "/health"):
            self._json(self._info())
        else:
            self._json({"error": "not found"}, 404)

    def _info(self):
        idx = self.server.index
        with idx.mu:
            return {"service": "tachyoncoin-gateway", "version": VERSION, "indexed_height": idx.height,
                    "genesis_hash": idx.genesis, "node_ok": idx.error is None, "node_error": idx.error,
                    "methods": sorted(FORWARD | LOCAL)}

    def _client(self) -> str:
        who = self.client_address[0]
        # Behind the ngrok tunnel every request arrives from 127.0.0.1. ngrok appends the real client
        # address as the LAST X-Forwarded-For entry; earlier entries (and CF-Connecting-IP, which ngrok
        # does not set) can be written by the client, so they are ignored.
        if who in ("127.0.0.1", "::1"):
            entries = [e.strip() for e in (self.headers.get("X-Forwarded-For") or "").split(",")]
            entries = [e for e in entries if e]
            if entries and len(entries[-1]) <= 64:
                return entries[-1]
        return who

    def do_POST(self):  # noqa: N802
        who = self._client()
        req_id = None
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise RpcError("request too large or empty", -32600)
            request = json.loads(self.rfile.read(length).decode())
            if not isinstance(request, dict):
                raise RpcError("batch requests are not supported", -32600)
            req_id = request.get("id")
            if isinstance(req_id, (dict, list)):
                req_id = None
            method = request.get("method")
            if not isinstance(method, str) or method not in FORWARD | LOCAL:
                raise RpcError("method not allowed", -32601)
            bucket = self.server.sends if method == "tachyoncoin_sendTransaction" else self.server.reads
            cost = 1.0
            raw_params = request.get("params")
            if method == "tachyoncoin_getTxStatuses" and isinstance(raw_params, dict) and isinstance(raw_params.get("hashes"), list):
                cost = 1.0 + len(raw_params["hashes"]) / 10.0  # a 50-hash batch costs 6 reads
            if not bucket.take(who, cost) or not self.server.global_bucket.take("*", cost):
                self._json({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32029, "message": "rate limited, slow down"}}, 429)
                return
            params = check_params(method, request.get("params"))
            if method == "gateway_info":
                result = self._info()
            elif method in ALIASES:
                try:
                    result = rpc_call(self.server.rpc, ALIASES[method], params, timeout=5)
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            elif method == "gateway_getHistory":
                result = self.server.index.history(params["address"], params["limit"])
                result["pending"] = pending_for(self.server.rpc, params["address"])
            else:
                timeout = 30 if method == "tachyoncoin_sendTransaction" else 5
                try:
                    result = rpc_call(self.server.rpc, method, params, timeout=timeout)
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            self._json({"jsonrpc": "2.0", "id": req_id, "result": result})
        except RpcError as exc:
            self._json({"jsonrpc": "2.0", "id": req_id, "error": {"code": exc.code, "message": str(exc)}})
        except (ValueError, UnicodeDecodeError):
            self._json({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32700, "message": "parse error"}}, 400)


def lan_address() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main() -> None:
    ap = argparse.ArgumentParser(description="Public, read-and-submit-only gateway for TachyonCoin wallets")
    ap.add_argument("--rpc", default=os.environ.get("TACHYON_RPC", "http://127.0.0.1:9732"))
    ap.add_argument("--host", default=os.environ.get("TACHYON_GATEWAY_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("TACHYON_GATEWAY_PORT", "9734")))
    ap.add_argument("--rate", type=float, default=10.0, help="read requests per second per IP")
    ap.add_argument("--burst", type=float, default=40.0)
    ap.add_argument("--send-rate", type=float, default=0.5, help="submitted transactions per second per IP")
    args = ap.parse_args()
    host = args.rpc.split("//", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
    if host not in ("127.0.0.1", "localhost", "[::1]"):
        print("The gateway only talks to a node RPC on this computer (127.0.0.1).", file=sys.stderr)
        sys.exit(2)
    index = Index(args.rpc)
    threading.Thread(target=index.run, daemon=True).start()
    server = Gateway((args.host, args.port), args.rpc, index, args.rate, args.burst, args.send_rate)
    print(f"Wallet gateway http://{lan_address()}:{args.port}  (node {args.rpc}; read and submit only)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        index.stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
