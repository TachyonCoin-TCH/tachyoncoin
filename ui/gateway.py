#!/usr/bin/env python3
"""TachyonCoin wallet & DEX gateway.

The node's JSON-RPC (9732 mainnet, 19732 testnet, 29732 regtest) listens on
127.0.0.1 only, and it has admin methods (generate, faucet) that must never be
public. This gateway is the one door phones, the web wallet, and tachyon-coin.com
use:

* it forwards ONLY read methods and submit-a-signed-transaction;
* it adds gateway_getHistory, built from an index of the chain it keeps itself;
* it indexes on-chain TACH.tx.v4 DEX events into SQLite (reorg-safe) and serves
  gateway_getTokenChart and gateway_listMarketTokens;
* it replays on-chain TACH.tx.v4 token balance changes (reorg-safe) and serves
  gateway_getTokenInfo: real holder distribution, creator (dev) holdings, and LP shares;
* it sends CORS headers so the wallet app and tachyon-coin.com can call it;
* it rate-limits per client IP and caps request size.
* it caches hot read-only results for ~1.8 s (flushed on new blocks and submits).

It never holds keys. Wallets sign on their own device and send only the signed
transaction bytes.

    python3 ui/gateway.py --rpc http://127.0.0.1:9732 --port 9734
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.request
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wallet import DECIMALS, decode_address, encode_address  # noqa: E402

VERSION = "3"
MAX_REWIND = 200  # deepest reorg handled by rewinding instead of a full rebuild
MAX_STATUS_HASHES = 50
MAX_BODY = 64 * 1024
MAX_TX_HEX = 32768
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
HEXANY = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
ID20_RE = {
    "tcht1": re.compile(r"^tcht1[0-9a-fA-F]{40}$"),
    "tchp1": re.compile(r"^tchp1[0-9a-fA-F]{40}$"),
    "tchv1": re.compile(r"^tchv1[0-9a-fA-F]{40}$"),
}
CHART_INTERVALS_MS = {
    "15m": 15 * 60 * 1000,
    "1h": 60 * 60 * 1000,
    "4h": 4 * 60 * 60 * 1000,
    "1d": 24 * 60 * 60 * 1000,
}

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
    # Read-only TACH.tx.v4 Covenants, Native Tokens, and Built-in DEX methods.
    "tachyoncoin_getCovenant",
    "tachyoncoin_listCovenants",
    "tachyoncoin_getToken",
    "tachyoncoin_listTokens",
    "tachyoncoin_getTokenBalances",
    "tachyoncoin_getDexPool",
    "tachyoncoin_listDexPools",
    "tachyoncoin_quoteDexSwap",
}
LOCAL = {
    "gateway_getHistory",
    "gateway_info",
    "gateway_txStatus",
    "gateway_pendingByAddress",
    "gateway_getTokenChart",
    "gateway_listMarketTokens",
    "gateway_getTokenInfo",
}
HOLDER_INDEX_VERSION = "1"
DEX_MIN_LIQUIDITY = 1000  # kDexMinLiquidity in the node: LP shares locked forever at pool creation
STATS_CACHE_TTL = 8.0
STATS_STALE_TTL = 60.0
DAG_EMISSION_SCALE = 600
STATS_PATHS = ("/api/stats", "/api/stats/")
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


class BinReader:
    def __init__(self, raw: bytes):
        self.raw = raw
        self.i = 0

    def need(self, n: int) -> bytes:
        if self.i + n > len(self.raw):
            raise ValueError("short buffer")
        chunk = self.raw[self.i : self.i + n]
        self.i += n
        return chunk

    def u8(self) -> int:
        return self.need(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.need(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.need(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.need(8), "little")

    def string(self) -> str:
        n = self.u16()
        return self.need(n).decode("utf-8", errors="replace")


def derive_id20(domain: bytes, data: bytes) -> bytes:
    return hashlib.sha256(domain + data).digest()[:20]


def encode_id20(prefix: str, raw: bytes) -> str:
    return prefix + raw.hex()


def parse_block_wire(hex_text: str):
    """Parse header metadata and raw transaction bytes from a serialized block (TACH.block.v2/v3/v4)."""
    try:
        raw = bytes.fromhex(hex_text)
    except ValueError:
        return None
    if len(raw) < 15 or not (
        raw.startswith(b"TACH.block.v2") or raw.startswith(b"TACH.block.v3") or raw.startswith(b"TACH.block.v4")
    ):
        return None
    v4 = raw.startswith(b"TACH.block.v4")  # Phase 4 BlockDAG (GHOSTDAG) multi-parent block
    v3 = raw.startswith(b"TACH.block.v3")
    r = BinReader(raw)
    coinbase_message = ""
    parent_hashes = []
    try:
        r.need(13)
        r.string()  # chain_id
        height = r.u64()
        parent = r.need(32)  # selected parent
        r.u64()     # slot
        timestamp_ms = r.u64()
        r.need(32)  # state_root
        r.need(32)  # tx_root
        r.u32()     # waves
        coinbase = r.u64()
        r.u32()     # bits
        r.u32()     # nonce
        miner = r.need(32)
        ntx = r.u32()
        raw_txs = []
        for _ in range(ntx):
            tx_len = r.u32()
            raw_txs.append(r.need(tx_len))
        # v3/v4 carry a length-prefixed coinbase message after the transactions;
        # v4 then carries the DAG parent list (u32 count, 1..10 x 32-byte hashes).
        if v3 or v4:
            coinbase_message = r.string()
        if v4:
            np_ = r.u32()
            if np_ == 0 or np_ > 10:
                return None
            parent_hashes = [r.need(32).hex() for _ in range(np_)]
    except ValueError:
        return None
    return {
        "height": height,
        "timestamp_ms": timestamp_ms,
        "coinbase": coinbase,
        "miner": encode_address(miner),
        "raw_txs": raw_txs,
        "version": 4 if v4 else (3 if v3 else 2),
        "parent": parent.hex(),
        "coinbase_message": coinbase_message,
        "parent_hashes": parent_hashes,
    }


def parse_header(hex_text: str):
    parsed = parse_block_wire(hex_text)
    if not parsed:
        return None
    return {
        "height": parsed["height"],
        "timestamp_ms": parsed["timestamp_ms"],
        "coinbase": parsed["coinbase"],
        "miner": parsed["miner"],
    }


def parse_defi_tx(raw: bytes):
    """Parse a TACH.tx.v4 transaction's sender, defi_op, defi_data, and canonical tx_hash."""
    if len(raw) < 12 or not raw.startswith(b"TACH.tx.v4"):
        return None
    r = BinReader(raw)
    try:
        r.need(10)
        r.u8()      # sig_scheme
        r.string()  # chain_id
        r.u8()      # kind
        sender = r.need(32)
        r.u64()     # fee
        r.u64()     # nonce
        nlocks = r.u16()
        for _ in range(nlocks):
            r.need(32)
        defi_op = r.u8()
        dlen = r.u16()
        defi_data = r.need(dlen)
        preimage_end = r.i
        tx_hash = hashlib.sha256(raw[:preimage_end]).digest()
    except ValueError:
        return None
    return {
        "sender": encode_address(sender),
        "defi_op": defi_op,
        "defi_data": defi_data,
        "tx_hash": tx_hash,
        "txid": tx_hash.hex(),
    }


def canonical(address: str) -> str:
    """Accept any tch1/ttch1/rtch1/tchq1 form and key the index by the 32-byte account key."""
    return decode_address(address).hex()


def compute_spot_price(reserve_tch: int, reserve_token: int, decimals: int) -> float:
    if reserve_tch <= 0 or reserve_token <= 0:
        return 0.0
    tch_human = reserve_tch / float(DECIMALS)
    tok_human = reserve_token / float(10 ** max(0, min(decimals, 8)))
    if tok_human <= 0:
        return 0.0
    return tch_human / tok_human


class DexStore:
    """Reorg-safe SQLite store for on-chain TACH.tx.v4 token & DEX pool events."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(Path(db_path).expanduser().resolve()), check_same_thread=False)
        else:
            self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.mu = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self.mu:
            cur = self.conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS dex_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dex_blocks (
                    height INTEGER PRIMARY KEY,
                    hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dex_tokens (
                    token_ca TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    decimals INTEGER NOT NULL,
                    total_supply TEXT NOT NULL,
                    max_supply TEXT NOT NULL,
                    mintable INTEGER NOT NULL,
                    creator TEXT NOT NULL,
                    created_height INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dex_pools (
                    token_ca TEXT PRIMARY KEY,
                    pool_id TEXT NOT NULL,
                    reserve_tch TEXT NOT NULL,
                    reserve_token TEXT NOT NULL,
                    total_lp_shares TEXT NOT NULL,
                    created_height INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dex_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    block_height INTEGER NOT NULL,
                    tx_index INTEGER NOT NULL,
                    timestamp_ms INTEGER NOT NULL,
                    txid TEXT NOT NULL,
                    token_ca TEXT NOT NULL,
                    pool_id TEXT NOT NULL,
                    op TEXT NOT NULL,
                    side TEXT NOT NULL,
                    tch_amount TEXT NOT NULL,
                    token_amount TEXT NOT NULL,
                    reserve_tch TEXT NOT NULL,
                    reserve_token TEXT NOT NULL,
                    price_tch REAL NOT NULL,
                    trader TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dex_events_ca_ts ON dex_events(token_ca, timestamp_ms, id);
                CREATE INDEX IF NOT EXISTS idx_dex_events_height ON dex_events(block_height);
                CREATE TABLE IF NOT EXISTS tok_deltas (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    block_height INTEGER NOT NULL,
                    tx_index INTEGER NOT NULL,
                    token_ca TEXT NOT NULL,
                    holder TEXT NOT NULL,
                    delta TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tok_deltas_ca ON tok_deltas(token_ca);
                CREATE INDEX IF NOT EXISTS idx_tok_deltas_height ON tok_deltas(block_height);
                CREATE TABLE IF NOT EXISTS lp_deltas (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    block_height INTEGER NOT NULL,
                    tx_index INTEGER NOT NULL,
                    token_ca TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    delta TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_lp_deltas_ca ON lp_deltas(token_ca);
                CREATE INDEX IF NOT EXISTS idx_lp_deltas_height ON lp_deltas(block_height);
                """
            )
            # Holder index added later: a DB written by an older gateway has DEX rows but no
            # balance deltas, so force one clean re-index from block 0.
            row = cur.execute("SELECT value FROM dex_meta WHERE key = 'holder_index_version'").fetchone()
            if not row or str(row["value"]) != HOLDER_INDEX_VERSION:
                for t in ("dex_events", "dex_pools", "dex_tokens", "dex_blocks", "tok_deltas", "lp_deltas"):
                    cur.execute("DELETE FROM " + t)
                cur.execute("DELETE FROM dex_meta WHERE key = 'indexed_height'")
                cur.execute("INSERT OR REPLACE INTO dex_meta(key, value) VALUES ('holder_index_version', ?)", (HOLDER_INDEX_VERSION,))
            self.conn.commit()

    def get_meta(self) -> tuple[str, int]:
        with self.mu:
            rows = dict(self.conn.execute("SELECT key, value FROM dex_meta").fetchall())
            return rows.get("genesis_hash", ""), int(rows.get("indexed_height", "-1"))

    def get_block_hash(self, height: int) -> str | None:
        with self.mu:
            row = self.conn.execute("SELECT hash FROM dex_blocks WHERE height = ?", (height,)).fetchone()
            return str(row["hash"]) if row else None

    def reset(self, genesis: str) -> None:
        with self.mu:
            cur = self.conn.cursor()
            cur.execute("DELETE FROM dex_events")
            cur.execute("DELETE FROM dex_pools")
            cur.execute("DELETE FROM dex_tokens")
            cur.execute("DELETE FROM dex_blocks")
            cur.execute("DELETE FROM tok_deltas")
            cur.execute("DELETE FROM lp_deltas")
            cur.execute("INSERT OR REPLACE INTO dex_meta(key, value) VALUES ('genesis_hash', ?)", (genesis,))
            cur.execute("INSERT OR REPLACE INTO dex_meta(key, value) VALUES ('indexed_height', '-1')")
            self.conn.commit()

    def rollback_to(self, height: int) -> None:
        """Forget DEX blocks/events above height (short reorg rewind). Pool reserves are
        restored from the last surviving pool event; pools whose liquidity-share history was
        cut are rebuilt from scratch by the caller when shares cannot be restored exactly."""
        with self.mu:
            cur = self.conn.cursor()
            cur.execute("DELETE FROM dex_events WHERE block_height > ?", (height,))
            cur.execute("DELETE FROM dex_blocks WHERE height > ?", (height,))
            cur.execute("DELETE FROM dex_tokens WHERE created_height > ?", (height,))
            cur.execute("DELETE FROM tok_deltas WHERE block_height > ?", (height,))
            cur.execute("DELETE FROM lp_deltas WHERE block_height > ?", (height,))
            cur.execute("DELETE FROM dex_pools WHERE created_height > ?", (height,))
            for row in cur.execute("SELECT token_ca FROM dex_pools").fetchall():
                ca = row["token_ca"]
                last = cur.execute(
                    "SELECT op, reserve_tch, reserve_token FROM dex_events WHERE token_ca = ? AND block_height <= ? ORDER BY block_height DESC, tx_index DESC, id DESC LIMIT 1",
                    (ca, height),
                ).fetchone()
                if last:
                    cur.execute("UPDATE dex_pools SET reserve_tch = ?, reserve_token = ? WHERE token_ca = ?",
                                (last["reserve_tch"], last["reserve_token"], ca))
            cur.execute("INSERT OR REPLACE INTO dex_meta(key, value) VALUES ('indexed_height', ?)", (str(height),))
            self.conn.commit()

    def pools_touched_by_liquidity_after(self, height: int) -> bool:
        with self.mu:
            row = self.conn.execute(
                "SELECT 1 FROM dex_events WHERE block_height > ? AND op IN ('dex_add_liquidity', 'dex_remove_liquidity', 'dex_create_pool') LIMIT 1",
                (height,),
            ).fetchone()
            return row is not None

    @staticmethod
    def _key(address_or_pub) -> str:
        if isinstance(address_or_pub, (bytes, bytearray)):
            return bytes(address_or_pub).hex()
        return canonical(address_or_pub)

    def _tok_delta(self, cur, height, tx_idx, token_ca, holder_key, delta: int) -> None:
        if delta == 0:
            return
        cur.execute("INSERT INTO tok_deltas(block_height, tx_index, token_ca, holder, delta) VALUES (?, ?, ?, ?, ?)",
                    (height, tx_idx, token_ca, holder_key, str(delta)))

    def _lp_delta(self, cur, height, tx_idx, token_ca, provider_key, delta: int) -> None:
        if delta == 0:
            return
        cur.execute("INSERT INTO lp_deltas(block_height, tx_index, token_ca, provider, delta) VALUES (?, ?, ?, ?, ?)",
                    (height, tx_idx, token_ca, provider_key, str(delta)))

    def _get_decimals(self, cur: sqlite3.Cursor, token_ca: str) -> int:
        row = cur.execute("SELECT decimals FROM dex_tokens WHERE token_ca = ?", (token_ca,)).fetchone()
        return int(row["decimals"]) if row else 8

    def ingest_block(self, height: int, block_hash: str, timestamp_ms: int, raw_txs: list[bytes]) -> None:
        with self.mu:
            cur = self.conn.cursor()
            existing = cur.execute("SELECT value FROM dex_meta WHERE key = 'indexed_height'").fetchone()
            cur_h = int(existing["value"]) if existing else -1
            if height <= cur_h:
                return
            cur.execute("INSERT OR REPLACE INTO dex_blocks(height, hash) VALUES (?, ?)", (height, block_hash))
            for tx_idx, raw in enumerate(raw_txs):
                parsed = parse_defi_tx(raw)
                if not parsed:
                    continue
                op = parsed["defi_op"]
                dr = BinReader(parsed["defi_data"])
                trader = parsed["sender"]
                txid = parsed["txid"]
                try:
                    if op == 40:  # TokenCreate
                        name = dr.string()
                        symbol = dr.string()
                        decimals = dr.u8()
                        init_sup = dr.u64()
                        max_sup = dr.u64()
                        mintable = dr.u8()
                        ca_bytes = derive_id20(b"TACH.token.v1", parsed["tx_hash"])
                        token_ca = encode_id20("tcht1", ca_bytes)
                        cur.execute(
                            """INSERT OR REPLACE INTO dex_tokens
                               (token_ca, name, symbol, decimals, total_supply, max_supply, mintable, creator, created_height)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (token_ca, name, symbol, decimals, str(init_sup), str(max_sup), mintable, trader, height),
                        )
                        if init_sup > 0:
                            self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), init_sup)
                    elif op == 41:  # TokenTransfer
                        ca_bytes = dr.need(20)
                        recip = dr.need(32)
                        amount = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        sender_key = self._key(trader)
                        recip_key = recip.hex()
                        if sender_key != recip_key and cur.execute("SELECT 1 FROM dex_tokens WHERE token_ca = ?", (token_ca,)).fetchone():
                            self._tok_delta(cur, height, tx_idx, token_ca, sender_key, -amount)
                            self._tok_delta(cur, height, tx_idx, token_ca, recip_key, amount)
                    elif op == 42:  # TokenMint (creator only, mintable tokens only)
                        ca_bytes = dr.need(20)
                        recip = dr.need(32)
                        amount = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        if cur.execute("SELECT 1 FROM dex_tokens WHERE token_ca = ?", (token_ca,)).fetchone():
                            self._tok_delta(cur, height, tx_idx, token_ca, recip.hex(), amount)
                    elif op == 43:  # TokenBurn (holder burns own tokens)
                        ca_bytes = dr.need(20)
                        amount = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        if cur.execute("SELECT 1 FROM dex_tokens WHERE token_ca = ?", (token_ca,)).fetchone():
                            self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), -amount)
                    elif op == 50:  # DexCreatePool
                        ca_bytes = dr.need(20)
                        tch_amt = dr.u64()
                        tok_amt = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        pool_id = encode_id20("tchp1", derive_id20(b"TACH.pool.v1", ca_bytes))
                        init_lp = math.isqrt(tch_amt * tok_amt)
                        decimals = self._get_decimals(cur, token_ca)
                        price_tch = compute_spot_price(tch_amt, tok_amt, decimals)
                        cur.execute(
                            """INSERT OR REPLACE INTO dex_pools
                               (token_ca, pool_id, reserve_tch, reserve_token, total_lp_shares, created_height)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            (token_ca, pool_id, str(tch_amt), str(tok_amt), str(init_lp), height),
                        )
                        cur.execute(
                            """INSERT INTO dex_events
                               (block_height, tx_index, timestamp_ms, txid, token_ca, pool_id, op, side,
                                tch_amount, token_amount, reserve_tch, reserve_token, price_tch, trader)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (height, tx_idx, timestamp_ms, txid, token_ca, pool_id, "dex_create_pool", "create",
                             str(tch_amt), str(tok_amt), str(tch_amt), str(tok_amt), price_tch, trader),
                        )
                        self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), -tok_amt)
                        self._lp_delta(cur, height, tx_idx, token_ca, self._key(trader), init_lp - DEX_MIN_LIQUIDITY)
                    elif op == 51:  # DexAddLiquidity
                        ca_bytes = dr.need(20)
                        tch_amt = dr.u64()
                        tok_amt = dr.u64()
                        _min_lp = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        prow = cur.execute("SELECT * FROM dex_pools WHERE token_ca = ?", (token_ca,)).fetchone()
                        if not prow:
                            continue
                        r_tch = int(prow["reserve_tch"])
                        r_tok = int(prow["reserve_token"])
                        tot_lp = int(prow["total_lp_shares"])
                        pool_id = str(prow["pool_id"])
                        if r_tch <= 0 or r_tok <= 0 or tot_lp <= 0:
                            continue
                        lp_minted = min((tch_amt * tot_lp) // r_tch, (tok_amt * tot_lp) // r_tok)
                        if lp_minted <= 0:
                            continue
                        tch_used = (lp_minted * r_tch + tot_lp - 1) // tot_lp
                        tok_used = (lp_minted * r_tok + tot_lp - 1) // tot_lp
                        new_tch = r_tch + tch_used
                        new_tok = r_tok + tok_used
                        new_lp = tot_lp + lp_minted
                        decimals = self._get_decimals(cur, token_ca)
                        price_tch = compute_spot_price(new_tch, new_tok, decimals)
                        cur.execute(
                            "UPDATE dex_pools SET reserve_tch = ?, reserve_token = ?, total_lp_shares = ? WHERE token_ca = ?",
                            (str(new_tch), str(new_tok), str(new_lp), token_ca),
                        )
                        cur.execute(
                            """INSERT INTO dex_events
                               (block_height, tx_index, timestamp_ms, txid, token_ca, pool_id, op, side,
                                tch_amount, token_amount, reserve_tch, reserve_token, price_tch, trader)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (height, tx_idx, timestamp_ms, txid, token_ca, pool_id, "dex_add_liquidity", "add",
                             str(tch_used), str(tok_used), str(new_tch), str(new_tok), price_tch, trader),
                        )
                        self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), -tok_used)
                        self._lp_delta(cur, height, tx_idx, token_ca, self._key(trader), lp_minted)
                    elif op == 52:  # DexRemoveLiquidity
                        ca_bytes = dr.need(20)
                        lp_shares = dr.u64()
                        _min_tch = dr.u64()
                        _min_tok = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        prow = cur.execute("SELECT * FROM dex_pools WHERE token_ca = ?", (token_ca,)).fetchone()
                        if not prow:
                            continue
                        r_tch = int(prow["reserve_tch"])
                        r_tok = int(prow["reserve_token"])
                        tot_lp = int(prow["total_lp_shares"])
                        pool_id = str(prow["pool_id"])
                        if tot_lp <= 0:
                            continue
                        tch_out = (lp_shares * r_tch) // tot_lp
                        tok_out = (lp_shares * r_tok) // tot_lp
                        new_tch = max(0, r_tch - tch_out)
                        new_tok = max(0, r_tok - tok_out)
                        new_lp = max(0, tot_lp - lp_shares)
                        decimals = self._get_decimals(cur, token_ca)
                        price_tch = compute_spot_price(new_tch, new_tok, decimals)
                        cur.execute(
                            "UPDATE dex_pools SET reserve_tch = ?, reserve_token = ?, total_lp_shares = ? WHERE token_ca = ?",
                            (str(new_tch), str(new_tok), str(new_lp), token_ca),
                        )
                        cur.execute(
                            """INSERT INTO dex_events
                               (block_height, tx_index, timestamp_ms, txid, token_ca, pool_id, op, side,
                                tch_amount, token_amount, reserve_tch, reserve_token, price_tch, trader)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (height, tx_idx, timestamp_ms, txid, token_ca, pool_id, "dex_remove_liquidity", "remove",
                             str(tch_out), str(tok_out), str(new_tch), str(new_tok), price_tch, trader),
                        )
                        self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), tok_out)
                        self._lp_delta(cur, height, tx_idx, token_ca, self._key(trader), -lp_shares)
                    elif op == 53:  # DexSwap
                        ca_bytes = dr.need(20)
                        direction = dr.u8()
                        amt_in = dr.u64()
                        _min_out = dr.u64()
                        token_ca = encode_id20("tcht1", ca_bytes)
                        prow = cur.execute("SELECT * FROM dex_pools WHERE token_ca = ?", (token_ca,)).fetchone()
                        if not prow:
                            continue
                        r_tch = int(prow["reserve_tch"])
                        r_tok = int(prow["reserve_token"])
                        pool_id = str(prow["pool_id"])
                        if direction == 0:  # TCH -> Token (buy)
                            in_fee = amt_in * 997
                            amt_out = (in_fee * r_tok) // (r_tch * 1000 + in_fee)
                            new_tch = r_tch + amt_in
                            new_tok = r_tok - amt_out
                            side = "buy"
                            tch_amt, tok_amt = amt_in, amt_out
                        else:  # Token -> TCH (sell)
                            in_fee = amt_in * 997
                            amt_out = (in_fee * r_tch) // (r_tok * 1000 + in_fee)
                            new_tok = r_tok + amt_in
                            new_tch = r_tch - amt_out
                            side = "sell"
                            tch_amt, tok_amt = amt_out, amt_in
                        decimals = self._get_decimals(cur, token_ca)
                        price_tch = compute_spot_price(new_tch, new_tok, decimals)
                        cur.execute(
                            "UPDATE dex_pools SET reserve_tch = ?, reserve_token = ? WHERE token_ca = ?",
                            (str(new_tch), str(new_tok), token_ca),
                        )
                        cur.execute(
                            """INSERT INTO dex_events
                               (block_height, tx_index, timestamp_ms, txid, token_ca, pool_id, op, side,
                                tch_amount, token_amount, reserve_tch, reserve_token, price_tch, trader)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (height, tx_idx, timestamp_ms, txid, token_ca, pool_id, "dex_swap", side,
                             str(tch_amt), str(tok_amt), str(new_tch), str(new_tok), price_tch, trader),
                        )
                        if direction == 0:
                            self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), amt_out)
                        else:
                            self._tok_delta(cur, height, tx_idx, token_ca, self._key(trader), -amt_in)
                except ValueError:
                    continue
            cur.execute("INSERT OR REPLACE INTO dex_meta(key, value) VALUES ('indexed_height', ?)", (str(height),))
            self.conn.commit()

    def get_token_chart(self, rpc: str, token_ca: str, interval: str = "1h", limit: int = 200) -> dict:
        token = rpc_call(rpc, "tachyoncoin_getToken", {"ca": token_ca}, timeout=5)
        try:
            pool = rpc_call(rpc, "tachyoncoin_getDexPool", {"ca": token_ca}, timeout=5)
        except RpcError:
            pool = None
        decimals = int(token.get("decimals", 8))
        dec_scale = float(10 ** max(0, min(decimals, 8)))
        bucket_ms = CHART_INTERVALS_MS[interval]
        now_ms = int(time.time() * 1000)
        since_24h = now_ms - 24 * 60 * 60 * 1000

        with self.mu:
            events = self.conn.execute(
                """SELECT block_height, timestamp_ms, txid, pool_id, op, side,
                          tch_amount, token_amount, reserve_tch, reserve_token, price_tch, trader
                   FROM dex_events
                   WHERE token_ca = ?
                   ORDER BY timestamp_ms ASC, id ASC""",
                (token_ca,),
            ).fetchall()

        swaps = [e for e in events if e["op"] == "dex_swap"]
        create_ev = next((e for e in events if e["op"] == "dex_create_pool"), None)

        # Build real OHLCV candles strictly from confirmed swaps (never fabricate candles if 0 swaps).
        candles = []
        prev_close = float(create_ev["price_tch"]) if create_ev and float(create_ev["price_tch"]) > 0 else None
        buckets: dict[int, dict] = {}
        bucket_order: list[int] = []
        for s in swaps:
            ts = int(s["timestamp_ms"])
            b_t = (ts // bucket_ms) * bucket_ms
            p = float(s["price_tch"])
            v_tch = int(s["tch_amount"]) / float(DECIMALS)
            if b_t not in buckets:
                o = prev_close if prev_close is not None else p
                buckets[b_t] = {"t": b_t, "o": o, "h": max(o, p), "l": min(o, p), "c": p, "v_tch": v_tch, "trades": 1}
                bucket_order.append(b_t)
            else:
                b = buckets[b_t]
                if p > b["h"]:
                    b["h"] = p
                if p < b["l"]:
                    b["l"] = p
                b["c"] = p
                b["v_tch"] += v_tch
                b["trades"] += 1
            prev_close = p
        for b_t in bucket_order[-limit:]:
            candles.append(buckets[b_t])

        # Live pool metrics
        if pool:
            r_tch = int(pool.get("tch_reserve", "0"))
            r_tok = int(pool.get("token_reserve", "0"))
            price_tch = compute_spot_price(r_tch, r_tok, decimals)
            liquidity_tch = 2.0 * (r_tch / float(DECIMALS))
        else:
            price_tch = 0.0
            liquidity_tch = 0.0

        total_supply_human = int(token.get("total_supply", "0")) / dec_scale
        market_cap_tch = price_tch * total_supply_human if price_tch > 0 else 0.0

        vol_24h = 0.0
        swaps_24h = 0
        for s in swaps:
            if int(s["timestamp_ms"]) >= since_24h:
                vol_24h += int(s["tch_amount"]) / float(DECIMALS)
                swaps_24h += 1

        # 24h reference price: last event price <= since_24h, else initial pool/first swap price
        ref_price = None
        for e in events:
            if int(e["timestamp_ms"]) <= since_24h and float(e["price_tch"]) > 0:
                ref_price = float(e["price_tch"])
        if ref_price is None and create_ev and float(create_ev["price_tch"]) > 0:
            ref_price = float(create_ev["price_tch"])
        elif ref_price is None and swaps and float(swaps[0]["price_tch"]) > 0:
            ref_price = float(swaps[0]["price_tch"])

        if swaps and price_tch > 0 and ref_price and ref_price > 0:
            change_24h_pct = ((price_tch - ref_price) / ref_price) * 100.0
        else:
            change_24h_pct = 0.0

        recent_swaps = []
        for s in reversed(swaps[-50:]):
            tch_base = int(s["tch_amount"])
            tok_base = int(s["token_amount"])
            recent_swaps.append(
                {
                    "txid": str(s["txid"]),
                    "block_height": int(s["block_height"]),
                    "timestamp_ms": int(s["timestamp_ms"]),
                    "side": str(s["side"]),
                    "tch_amount": str(tch_base),
                    "tch_human": tch_base / float(DECIMALS),
                    "token_amount": str(tok_base),
                    "token_human": tok_base / dec_scale,
                    "price_tch": float(s["price_tch"]),
                    "trader": str(s["trader"]),
                }
            )

        return {
            "token": token,
            "pool": pool,
            "interval": interval,
            "price_tch": price_tch,
            "change_24h_pct": round(change_24h_pct, 4),
            "volume_24h_tch": round(vol_24h, 8),
            "liquidity_tch": round(liquidity_tch, 8),
            "market_cap_tch": round(market_cap_tch, 8),
            "swaps_24h": swaps_24h,
            "total_swaps": len(swaps),
            "candles": candles,
            "recent_swaps": recent_swaps,
        }

    def _holder_snapshot(self, token_ca: str):
        """Return (balances{key:int}, lp{key:int}, indexed_height) replayed from on-chain deltas."""
        with self.mu:
            rows = self.conn.execute(
                "SELECT holder, delta FROM tok_deltas WHERE token_ca = ? ORDER BY block_height, tx_index, id", (token_ca,)
            ).fetchall()
            lrows = self.conn.execute(
                "SELECT provider, delta FROM lp_deltas WHERE token_ca = ? ORDER BY block_height, tx_index, id", (token_ca,)
            ).fetchall()
            ih = self.conn.execute("SELECT value FROM dex_meta WHERE key = 'indexed_height'").fetchone()
        bal: dict[str, int] = {}
        for r in rows:
            bal[r["holder"]] = bal.get(r["holder"], 0) + int(r["delta"])
        lp: dict[str, int] = {}
        for r in lrows:
            lp[r["provider"]] = lp.get(r["provider"], 0) + int(r["delta"])
        return bal, lp, (int(ih["value"]) if ih else -1)

    @staticmethod
    def _pct(part: int, whole: int):
        if whole <= 0:
            return None
        return round(part * 100.0 / whole, 4)

    def token_audit_summary(self, token_ca: str, creator: str, total_supply: int, pool_reserve_token) -> dict:
        bal, _lp, ih = self._holder_snapshot(token_ca)
        holders = {k: v for k, v in bal.items() if v > 0}
        try:
            ckey = canonical(creator)
        except Exception:
            ckey = ""
        dev = holders.get(ckey, 0)
        top = sorted(holders.values(), reverse=True)[:10]
        return {
            "holders_count": len(holders),
            "dev_hold_pct": self._pct(dev, total_supply),
            "top10_holders_pct": self._pct(sum(top), total_supply),
            "pool_supply_pct": self._pct(pool_reserve_token, total_supply) if pool_reserve_token is not None else None,
            "holders_indexed_height": ih,
        }

    def get_token_info(self, rpc: str, token_ca: str, top: int = 10) -> dict:
        token = rpc_call(rpc, "tachyoncoin_getToken", {"ca": token_ca}, timeout=5)
        try:
            pool = rpc_call(rpc, "tachyoncoin_getDexPool", {"ca": token_ca}, timeout=5)
        except RpcError:
            pool = None
        head = rpc_call(rpc, "tachyoncoin_getChainHead", timeout=5)
        decimals = int(token.get("decimals", 8))
        total_supply = int(token.get("total_supply", "0"))
        max_supply = int(token.get("max_supply", "0"))
        mintable = bool(token.get("mintable", False))
        creator = str(token.get("creator", ""))
        try:
            ckey = canonical(creator)
        except Exception:
            ckey = ""

        bal, lp, ih = self._holder_snapshot(token_ca)
        negative = any(v < 0 for v in bal.values()) or any(v < 0 for v in lp.values())
        holders = sorted(((k, v) for k, v in bal.items() if v > 0), key=lambda kv: (-kv[1], kv[0]))
        held_total = sum(v for _k, v in holders)
        pool_tok = int(pool.get("token_reserve", "0")) if pool else None
        accounted = held_total + (pool_tok or 0)
        consistent = (not negative) and accounted == total_supply

        def addr_of(key: str) -> str:
            try:
                return encode_address(bytes.fromhex(key))
            except Exception:
                return key

        dev_balance = bal.get(ckey, 0) if ckey else 0
        top_rows = []
        for rank, (k, v) in enumerate(holders[:top], start=1):
            top_rows.append({
                "rank": rank,
                "address": addr_of(k),
                "balance": str(v),
                "pct": self._pct(v, total_supply),
                "is_dev": bool(ckey) and k == ckey,
            })
        dev_rank = next((i for i, (k, _v) in enumerate(holders, start=1) if k == ckey), None)

        lp_info = None
        if pool:
            total_lp = int(pool.get("total_lp_shares", "0"))
            lp_pos = {k: v for k, v in lp.items() if v > 0}
            lp_sum = sum(lp_pos.values())
            dev_lp = lp_pos.get(ckey, 0)
            lp_info = {
                "pool_id": pool.get("pool_id"),
                "total_lp_shares": str(total_lp),
                "locked_lp_shares": str(DEX_MIN_LIQUIDITY),
                "locked_lp_pct": self._pct(min(DEX_MIN_LIQUIDITY, total_lp), total_lp),
                "dev_lp_shares": str(dev_lp),
                "dev_lp_pct": self._pct(dev_lp, total_lp),
                "lp_providers_count": len(lp_pos),
                "lp_consistent": lp_sum + DEX_MIN_LIQUIDITY == total_lp,
                "reserve_tch": str(pool.get("tch_reserve", "0")),
                "reserve_token": str(pool_tok),
                "pool_supply_pct": self._pct(pool_tok or 0, total_supply),
                "created_height": pool.get("created_height"),
                "top_lp_providers": [
                    {"address": addr_of(k), "lp_shares": str(v), "pct": self._pct(v, total_lp), "is_dev": k == ckey}
                    for k, v in sorted(lp_pos.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
                ],
            }
            with self.mu:
                pc = self.conn.execute(
                    "SELECT trader FROM dex_events WHERE token_ca = ? AND op = 'dex_create_pool' ORDER BY block_height, tx_index, id LIMIT 1",
                    (token_ca,),
                ).fetchone()
            if pc:
                try:
                    lp_info["pool_creator"] = pc["trader"]
                    lp_info["pool_creator_is_token_creator"] = canonical(pc["trader"]) == ckey
                except Exception:
                    pass

        top10_sum = sum(v for _k, v in holders[:10])
        return {
            "token": token,
            "pool": pool,
            "chain_height": int(head.get("height", 0)),
            "holders_indexed_height": ih,
            "holders_synced": ih >= int(token.get("created_height", 0)) and ih >= 0,
            "holders_consistent": consistent,
            "metadata": {
                "ca": token.get("ca"),
                "name": token.get("name"),
                "symbol": token.get("symbol"),
                "decimals": decimals,
                "creator": creator,
                "total_supply": str(total_supply),
                "max_supply": str(max_supply),
                "mintable": mintable,
                "created_height": int(token.get("created_height", 0)),
                "pool_id": pool.get("pool_id") if pool else None,
            },
            "audit": {
                # Derived from the token's on-chain mintable flag and TACH.tx.v4 consensus rules.
                "mintable": mintable,
                "mint_authority": creator if mintable else None,
                "mint_headroom": str(max(0, max_supply - total_supply)) if mintable else "0",
                "can_still_mint": bool(mintable and total_supply < max_supply),
                "freeze_authority": None,
                "clawback": False,
                "balance_admin": None,
                "transfer_tax": False,
                "holder_can_burn_own": True,
            },
            "dev": {
                "address": creator,
                "balance": str(max(0, dev_balance)),
                "hold_pct": self._pct(max(0, dev_balance), total_supply),
                "rank": dev_rank,
            },
            "holders": {
                "count": len(holders),
                "held_by_accounts": str(held_total),
                "top10_holders_pct": self._pct(top10_sum, total_supply),
                "top10_count": min(10, len(holders)),
                "pool_supply_pct": self._pct(pool_tok, total_supply) if pool_tok is not None else None,
                "top": top_rows,
            },
            "lp": lp_info,
        }

    def list_market_tokens(self, rpc: str, limit: int = 100) -> dict:
        head = rpc_call(rpc, "tachyoncoin_getChainHead", timeout=5)
        tok_res = rpc_call(rpc, "tachyoncoin_listTokens", timeout=5)
        pool_res = rpc_call(rpc, "tachyoncoin_listDexPools", timeout=5)
        tokens = tok_res.get("tokens") or []
        pools = {str(p.get("token_ca")): p for p in (pool_res.get("pools") or [])}

        now_ms = int(time.time() * 1000)
        since_24h = now_ms - 24 * 60 * 60 * 1000

        with self.mu:
            rows = self.conn.execute(
                """SELECT token_ca, op, timestamp_ms, tch_amount, price_tch
                   FROM dex_events
                   ORDER BY timestamp_ms ASC, id ASC"""
            ).fetchall()

        by_ca: dict[str, dict] = {}
        for r in rows:
            ca = str(r["token_ca"])
            st = by_ca.setdefault(ca, {"vol_24h": 0.0, "swaps_24h": 0, "total_swaps": 0, "ref_24h": None, "init_price": None})
            ts = int(r["timestamp_ms"])
            p = float(r["price_tch"])
            if p > 0:
                if st["init_price"] is None:
                    st["init_price"] = p
                if ts <= since_24h:
                    st["ref_24h"] = p
            if r["op"] == "dex_swap":
                st["total_swaps"] += 1
                if ts >= since_24h:
                    st["swaps_24h"] += 1
                    st["vol_24h"] += int(r["tch_amount"]) / float(DECIMALS)

        out = []
        for t in tokens:
            ca = str(t.get("ca") or "")
            decimals = int(t.get("decimals", 8))
            dec_scale = float(10 ** max(0, min(decimals, 8)))
            pool = pools.get(ca)
            if pool:
                r_tch = int(pool.get("tch_reserve", "0"))
                r_tok = int(pool.get("token_reserve", "0"))
                price_tch = compute_spot_price(r_tch, r_tok, decimals)
                liquidity_tch = 2.0 * (r_tch / float(DECIMALS))
            else:
                price_tch = 0.0
                liquidity_tch = 0.0
            total_supply_human = int(t.get("total_supply", "0")) / dec_scale
            market_cap_tch = price_tch * total_supply_human if price_tch > 0 else 0.0
            st = by_ca.get(ca, {})
            ref_p = st.get("ref_24h") or st.get("init_price")
            if st.get("total_swaps", 0) > 0 and price_tch > 0 and ref_p and ref_p > 0:
                change_24h = ((price_tch - ref_p) / ref_p) * 100.0
            else:
                change_24h = 0.0
            out.append(
                {
                    "ca": ca,
                    "name": t.get("name", ""),
                    "symbol": t.get("symbol", ""),
                    "decimals": decimals,
                    "creator": t.get("creator", ""),
                    "total_supply": str(t.get("total_supply", "0")),
                    "max_supply": str(t.get("max_supply", "0")),
                    "mintable": bool(t.get("mintable", False)),
                    "created_height": int(t.get("created_height", 0)),
                    "has_pool": pool is not None,
                    "pool_id": pool.get("pool_id") if pool else None,
                    "price_tch": price_tch,
                    "change_24h_pct": round(change_24h, 4),
                    "volume_24h_tch": round(float(st.get("vol_24h", 0.0)), 8),
                    "liquidity_tch": round(liquidity_tch, 8),
                    "market_cap_tch": round(market_cap_tch, 8),
                    "swaps_24h": int(st.get("swaps_24h", 0)),
                    "total_swaps": int(st.get("total_swaps", 0)),
                }
            )
            try:
                out[-1].update(self.token_audit_summary(
                    ca, str(t.get("creator", "")), int(t.get("total_supply", "0")),
                    int(pool.get("token_reserve", "0")) if pool else None))
            except Exception:
                pass

        out.sort(key=lambda x: (x["volume_24h_tch"], x["liquidity_tch"], x["created_height"]), reverse=True)
        return {
            "chain_height": int(head.get("height", 0)),
            "defi_active": bool(head.get("defi_active", False)),
            "defi_activation_height": int(head.get("defi_activation_height", 12300)),
            "count": len(out),
            "tokens": out[:limit],
        }


class Index:
    """Per-address history + SQLite DEX event index, rebuilt by reading blocks from the node."""

    def __init__(self, rpc: str, dex_store: DexStore):
        self.rpc = rpc
        self.dex = dex_store
        self.mu = threading.Lock()
        self.genesis = ""
        self.height = -1
        self.hashes: dict[int, str] = {}
        self.by_key: dict[str, list[dict]] = {}
        self.error: str | None = None
        self.stop = threading.Event()

    def reset(self, genesis: str, reset_dex: bool = True) -> None:
        self.genesis = genesis
        self.height = -1
        self.hashes = {}
        self.by_key = {}
        if reset_dex:
            self.dex.reset(genesis)

    def _add(self, key: str, entry: dict) -> None:
        self.by_key.setdefault(key, []).append(entry)

    def _ingest(self, block: dict) -> None:
        height = int(block.get("height", 0))
        block_hash = str(block.get("hash") or "")
        wire = parse_block_wire(str(block.get("hex") or "")) or {}
        ts = int(block.get("timestamp_ms") or wire.get("timestamp_ms") or 0)
        if wire.get("coinbase") and wire.get("miner"):
            self._add(
                canonical(wire["miner"]),
                {
                    "hash": block_hash,
                    "kind": "reward",
                    "sender": "",
                    "receiver": wire["miner"],
                    "amount": str(wire["coinbase"]),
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
            if tx.get("defi_op"):
                entry["defi_op"] = str(tx["defi_op"])
            keys = set()
            for side in (entry["sender"], entry["receiver"]):
                try:
                    keys.add(canonical(side))
                except Exception:
                    pass
            for key in keys:
                self._add(key, entry)
        self.dex.ingest_block(height, block_hash, ts, wire.get("raw_txs") or [])
        self.hashes[height] = block_hash
        self.height = height

    def _block(self, height: int) -> dict:
        """Fetch one block, retrying once if the busy node is slow to answer."""
        try:
            return rpc_call(self.rpc, "tachyoncoin_getBlockByHeight", {"height": height}, timeout=15)
        except RpcError:
            raise
        except Exception:
            time.sleep(0.5)
            return rpc_call(self.rpc, "tachyoncoin_getBlockByHeight", {"height": height}, timeout=15)

    def _rollback_to(self, height: int) -> None:
        """Forget indexed blocks above height (caller holds self.mu)."""
        for h in [h for h in self.hashes if h > height]:
            del self.hashes[h]
        for key in list(self.by_key):
            kept = [e for e in self.by_key[key] if int(e.get("height", 0)) <= height]
            if kept:
                self.by_key[key] = kept
            else:
                del self.by_key[key]
        self.height = height
        # DEX store: if the cut blocks changed liquidity shares (not stored per event),
        # rebuild the DEX tables fully; otherwise roll them back to the fork height.
        if self.dex.pools_touched_by_liquidity_after(height):
            self.dex.reset(self.genesis)
            for hh in range(0, height + 1):
                blk = self._block(hh)
                wire = parse_block_wire(str(blk.get("hex") or "")) or {}
                ts = int(blk.get("timestamp_ms") or wire.get("timestamp_ms") or 0)
                self.dex.ingest_block(hh, str(blk.get("hash") or ""), ts, wire.get("raw_txs") or [])
        else:
            self.dex.rollback_to(height)

    def _rewind_reorg(self, genesis: str) -> None:
        """A short reorg replaced recent blocks: walk back to the fork instead of
        rebuilding the whole index from block 0. Falls back to a full reset if the
        fork is deeper than MAX_REWIND blocks or cannot be read."""
        with self.mu:
            top = self.height
        floor = max(-1, top - MAX_REWIND)
        h = top
        found = False
        while h > floor:
            h -= 1
            if h < 0:
                h, found = -1, True  # nothing indexed below; start fresh from block 0
                break
            try:
                node_hash = str(self._block(h).get("hash") or "")
            except Exception:
                break
            with self.mu:
                if self.hashes.get(h) == node_hash:
                    found = True
                    break
        with self.mu:
            if not found:
                self.reset(genesis, reset_dex=True)
            else:
                self._rollback_to(h)

    def sync_once(self) -> None:
        head = rpc_call(self.rpc, "tachyoncoin_getChainHead", timeout=10)
        tip = int(head.get("height", 0))
        genesis = str(head.get("genesis_hash") or "")
        with self.mu:
            if genesis != self.genesis:
                dex_gen, dex_h = self.dex.get_meta()
                keep_dex = False
                if dex_gen == genesis and 0 <= dex_h <= tip:
                    try:
                        chk = self._block(dex_h)
                        if str(chk.get("hash") or "") == self.dex.get_block_hash(dex_h):
                            keep_dex = True
                    except Exception:
                        keep_dex = False
                self.reset(genesis, reset_dex=not keep_dex)
        reorg = False
        with self.mu:
            known = self.height
        if known >= 0:
            if known > tip:
                reorg = True
            else:
                check = self._block(known)
                with self.mu:
                    if self.height == known and str(check.get("hash") or "") != self.hashes.get(known):
                        reorg = True
        if reorg:
            self._rewind_reorg(genesis)
        with self.mu:
            start = self.height + 1
        behind = tip - start + 1
        for n, height in enumerate(range(start, tip + 1)):
            if self.stop.is_set():
                return
            block = self._block(height)
            with self.mu:
                if self.height == height - 1:
                    self._ingest(block)
            # When far behind, pace the catch-up so the node keeps answering wallets.
            if behind > 200 and n % 50 == 49:
                time.sleep(0.05)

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
            amount = 0
            try:
                amount = int(entry.get("amount", 0) or 0)
            except (TypeError, ValueError):
                amount = 0
            # Defaults match the node: 6 confirmations, or 16 at 10,000 TCH.
            entry["required_confirmations"] = 16 if amount >= 10000 * DECIMALS else 6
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


class NodeProbe:
    """Asks the node directly whether it answers, with a generous timeout and one retry.
    Cached for a few seconds so health checks do not pile load on the node."""

    def __init__(self, rpc: str):
        self.rpc = rpc
        self.mu = threading.Lock()
        self.at = 0.0
        self.ok = False
        self.err: str | None = "not checked yet"
        self.last_ok = 0.0

    def __call__(self):
        with self.mu:
            if time.monotonic() - self.at < 5:
                return self._result()
            for attempt in range(2):
                try:
                    rpc_call(self.rpc, "tachyoncoin_getChainHead", timeout=10)
                    self.ok, self.err = True, None
                    self.last_ok = time.monotonic()
                    break
                except RpcError:
                    # The node answered, even if with an error: it is online.
                    self.ok, self.err = True, None
                    self.last_ok = time.monotonic()
                    break
                except Exception as exc:
                    self.ok, self.err = False, (str(exc) or exc.__class__.__name__)
                    if attempt == 0:
                        time.sleep(0.3)
            self.at = time.monotonic()
            return self._result()

    def _result(self):
        # A single slow answer while the node is busy is not "offline":
        # keep reporting online if it answered within the last 60 seconds.
        if not self.ok and self.last_ok and time.monotonic() - self.last_ok < 60:
            return True, None
        return self.ok, self.err


class Bucket:
    """Per-client token bucket with bounded memory (LRU eviction), so a flood from many
    source addresses cannot grow it without limit."""

    def __init__(self, rate: float, burst: float, max_entries: int = 10_000):
        self.rate, self.burst = rate, burst
        self.max_entries = max_entries
        self.tokens: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self.mu = threading.Lock()

    def take(self, who: str, cost: float = 1.0) -> tuple[bool, float]:
        """Returns (allowed, seconds_until_allowed)."""
        now = time.monotonic()
        with self.mu:
            tokens, last = self.tokens.get(who, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= cost
            self.tokens[who] = (tokens - cost if ok else tokens, now)
            self.tokens.move_to_end(who)
            while len(self.tokens) > self.max_entries:
                self.tokens.popitem(last=False)
            if ok:
                return True, 0.0
            wait = (cost - tokens) / self.rate if self.rate > 0 else 60.0
            return False, wait


# Hot read-only methods whose successful results are cached for a short time.
CACHEABLE = {
    "gateway_info",
    "gateway_listMarketTokens",
    "gateway_getTokenChart",
    "gateway_getTokenInfo",
    "tachyoncoin_getChainHead",
    "tachyoncoin_getFeeSchedule",
    "tachyoncoin_getsupply",
    "tachyoncoin_getmininginfo",
    "tachyoncoin_listTokens",
    "tachyoncoin_listDexPools",
    "tachyoncoin_getToken",
    "tachyoncoin_getDexPool",
    "tachyoncoin_quoteDexSwap",
}
WRITE_METHODS = {"tachyoncoin_sendTransaction"}


class ReadCache:
    """Thread-safe short-TTL in-memory cache for read-only RPC results.
    Bounded with LRU eviction; flushed when the indexed height changes, after a
    successful transaction submit, or when the TTL runs out. Errors are never stored."""

    def __init__(self, ttl: float = 1.8, max_entries: int = 512):
        self.ttl = ttl
        self.max_entries = max_entries
        self.data: OrderedDict[str, tuple[float, int, object]] = OrderedDict()
        self.mu = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.flushes = 0
        self.height: int | None = None

    @staticmethod
    def key(method: str, params) -> str:
        return method + " " + json.dumps(params or {}, sort_keys=True, separators=(",", ":"), default=str)

    def _sync_height(self, height: int) -> None:
        if self.height is None:
            self.height = height
        elif height != self.height:
            self.data.clear()
            self.flushes += 1
            self.height = height

    def get(self, key: str, height: int):
        if self.ttl <= 0:
            return None
        now = time.monotonic()
        with self.mu:
            self._sync_height(height)
            item = self.data.get(key)
            if item is not None and now - item[0] < self.ttl and item[1] == height:
                self.data.move_to_end(key)
                self.hits += 1
                return copy.deepcopy(item[2])
            if item is not None:
                del self.data[key]
            self.misses += 1
            return None

    def put(self, key: str, value, height: int) -> None:
        if self.ttl <= 0:
            return
        with self.mu:
            if self.height is not None and height != self.height:
                return  # computed against an older index state
            self.data[key] = (time.monotonic(), height, copy.deepcopy(value))
            self.data.move_to_end(key)
            while len(self.data) > self.max_entries:
                self.data.popitem(last=False)

    def invalidate(self) -> None:
        with self.mu:
            if self.data:
                self.flushes += 1
            self.data.clear()

    def stats(self) -> dict:
        with self.mu:
            return {"hits": self.hits, "misses": self.misses, "entries": len(self.data),
                    "ttl_ms": int(round(self.ttl * 1000))}


def _check_id20(value, prefix: str, label: str) -> str:
    if not isinstance(value, str) or not ID20_RE[prefix].match(value.strip()):
        raise RpcError(f"{label} must be a valid {prefix}... identifier", -32602)
    return value.strip().lower()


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
    if method in (
        "tachyoncoin_getAccount",
        "gateway_getHistory",
        "tachyoncoin_getPendingTransactions",
        "gateway_pendingByAddress",
        "tachyoncoin_getTokenBalances",
    ):
        address = params.get("address")
        if not isinstance(address, str) or len(address) > 100:
            raise RpcError("address required", -32602)
        try:
            pub = decode_address(address)
        except Exception:
            raise RpcError("bad address", -32602)
        out = {"address": encode_address(pub)}
        if method == "gateway_getHistory":
            limit = params.get("limit", 50)
            out["limit"] = max(1, min(int(limit) if isinstance(limit, int) else 50, 200))
        if method in ("tachyoncoin_getPendingTransactions", "gateway_pendingByAddress"):
            limit = params.get("limit", 50)
            out["limit"] = max(1, min(int(limit) if isinstance(limit, int) and not isinstance(limit, bool) else 50, 50))
        return out
    if method == "tachyoncoin_getCovenant":
        vid = _check_id20(params.get("id", params.get("vault_id")), "tchv1", "id")
        return {"id": vid}
    if method == "tachyoncoin_listCovenants":
        address = params.get("address")
        if address is None or address == "":
            return {}
        if not isinstance(address, str) or len(address) > 100:
            raise RpcError("bad address", -32602)
        try:
            pub = decode_address(address)
        except Exception:
            raise RpcError("bad address", -32602)
        return {"address": encode_address(pub)}
    if method == "tachyoncoin_getToken":
        ca = _check_id20(params.get("ca", params.get("token_ca")), "tcht1", "token_ca")
        return {"ca": ca}
    if method == "tachyoncoin_getDexPool":
        raw = params.get("ca", params.get("token_ca", params.get("pool_id")))
        if not isinstance(raw, str):
            raise RpcError("token_ca or pool_id required", -32602)
        s = raw.strip().lower()
        if ID20_RE["tcht1"].match(s):
            return {"ca": s}
        if ID20_RE["tchp1"].match(s):
            return {"pool_id": s}
        raise RpcError("must be a valid tcht1... or tchp1... identifier", -32602)
    if method == "tachyoncoin_quoteDexSwap":
        ca = _check_id20(params.get("ca", params.get("token_ca")), "tcht1", "token_ca")
        direction = params.get("direction")
        if direction not in (0, 1, "0", "1", "tch_to_token", "token_to_tch"):
            raise RpcError("invalid swap direction", -32602)
        amt = params.get("amount_in")
        if isinstance(amt, bool) or not isinstance(amt, (int, str)):
            raise RpcError("amount_in required", -32602)
        try:
            amt_i = int(amt)
        except Exception:
            raise RpcError("amount_in must be an integer", -32602)
        if amt_i <= 0:
            raise RpcError("amount_in must be > 0", -32602)
        return {"ca": ca, "direction": direction, "amount_in": str(amt_i)}
    if method == "gateway_getTokenChart":
        ca = _check_id20(params.get("token_ca", params.get("ca")), "tcht1", "token_ca")
        interval = params.get("interval", "1h")
        if interval not in CHART_INTERVALS_MS:
            raise RpcError("interval must be one of 15m, 1h, 4h, 1d", -32602)
        limit = params.get("limit", 200)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise RpcError("limit must be an integer", -32602)
        return {"token_ca": ca, "interval": interval, "limit": max(1, min(limit, 500))}
    if method == "gateway_getTokenInfo":
        ca = _check_id20(params.get("token_ca", params.get("ca")), "tcht1", "token_ca")
        top = params.get("top", 10)
        if isinstance(top, bool) or not isinstance(top, int):
            raise RpcError("top must be an integer", -32602)
        return {"token_ca": ca, "top": max(1, min(top, 50))}
    if method == "gateway_listMarketTokens":
        limit = params.get("limit", 100)
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise RpcError("limit must be an integer", -32602)
        return {"limit": max(1, min(limit, 200))}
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
        if not (magic.startswith(b"TACH.tx.v2") or magic.startswith(b"TACH.tx.v3") or magic.startswith(b"TACH.tx.v4")):
            raise RpcError("only signed TACH.tx.v2, TACH.tx.v3, or TACH.tx.v4 transactions", -32602)
        return {"tx": value}
    return {}


def _as_float(value, default=0.0) -> float:
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def build_public_stats(rpc: str) -> dict:
    """Tracker-friendly chain stats from the local node RPC."""
    net = rpc_call(rpc, "tachyoncoin_getNetworkStats", timeout=5.0) or {}
    supply = rpc_call(rpc, "tachyoncoin_getsupply", timeout=5.0) or {}
    mining = rpc_call(rpc, "tachyoncoin_getmininginfo", timeout=5.0) or {}
    height = int(mining.get("height", net.get("height", 0)) or 0)
    dag_active = bool(mining.get("dag_active"))
    reward = _as_float(supply.get("current_reward_tch"), 0.0)
    if reward <= 0 and supply.get("current_reward") not in (None, ""):
        reward = _as_float(supply.get("current_reward"), 0.0) / float(DECIMALS)
    # Older nodes reported the pre-DAG era subsidy (50 TCH) after BlockDAG activation.
    # Current nodes report the blue-block reward directly (0.08333333 TCH in era 0).
    if dag_active and reward >= 1.0:
        reward = reward / float(DAG_EMISSION_SCALE)
    target_ms = mining.get("target_block_time_ms")
    if target_ms in (None, ""):
        target_block_time = 1.0 if dag_active else _as_float(mining.get("target_spacing_secs"), 600.0)
    else:
        target_block_time = _as_float(target_ms, 1000.0) / 1000.0
    hashrate = net.get("est_hashrate_hps")
    hashrate_f = _as_float(hashrate, 0.0) if hashrate is not None else 0.0
    avg_block = net.get("avg_block_time_secs")
    circulating = _as_float(supply.get("circulating_tch"), 0.0)
    if circulating <= 0 and supply.get("circulating") not in (None, ""):
        circulating = _as_float(supply.get("circulating"), 0.0) / float(DECIMALS)
    max_supply = _as_float(supply.get("max_tch"), 0.0)
    if max_supply <= 0 and supply.get("max") not in (None, ""):
        max_supply = _as_float(supply.get("max"), 0.0) / float(DECIMALS)
    algo = str(mining.get("pow_algorithm") or "randomx")
    algorithm = "RandomX" if algo.lower() == "randomx" else algo
    bits = mining.get("bits") or net.get("bits") or ""
    if isinstance(bits, int):
        bits = "%08x" % bits
    bits = str(bits)
    if bits and not bits.startswith("0x"):
        bits = "0x" + bits
    return {
        "coin": "Tachyon Coin",
        "ticker": "TCH",
        "algorithm": algorithm,
        "height": height,
        "difficulty": _as_float(net.get("difficulty"), 0.0),
        "bits": bits,
        "network_hashrate": hashrate_f,
        "hashrate": hashrate_f,
        "avg_block_time": _as_float(avg_block, 0.0) if avg_block is not None else 0.0,
        "target_block_time": target_block_time,
        "circulating_supply": circulating,
        "supply": circulating,
        "max_supply": max_supply,
        "block_reward": round(reward, 8),
        "peers": int(net.get("peers", 0) or 0),
        "timestamp": int(time.time()),
    }


class PublicStatsCache:
    """In-memory /api/stats cache: 8 s fresh, stale up to 60 s on node errors."""

    def __init__(self, rpc: str, ttl: float = STATS_CACHE_TTL, stale_ttl: float = STATS_STALE_TTL):
        self.rpc = rpc
        self.ttl = ttl
        self.stale_ttl = stale_ttl
        self.mu = threading.Lock()
        self.payload = None
        self.stored_at = 0.0
        self.inflight = None

    def get(self) -> dict:
        now = time.time()
        with self.mu:
            if self.payload is not None and (now - self.stored_at) < self.ttl:
                return copy.deepcopy(self.payload)
            waiter = self.inflight
            if waiter is None:
                waiter = threading.Event()
                self.inflight = waiter
                leader = True
            else:
                leader = False
        if not leader:
            waiter.wait(timeout=10.0)
            with self.mu:
                if self.payload is not None and (time.time() - self.stored_at) < self.stale_ttl:
                    return copy.deepcopy(self.payload)
            raise RpcError("node stats unavailable", -32000)
        try:
            fresh = build_public_stats(self.rpc)
            with self.mu:
                self.payload = fresh
                self.stored_at = time.time()
                self.inflight = None
            waiter.set()
            return copy.deepcopy(fresh)
        except Exception:
            with self.mu:
                stale = None
                if self.payload is not None and (time.time() - self.stored_at) <= self.stale_ttl:
                    stale = copy.deepcopy(self.payload)
                self.inflight = None
            waiter.set()
            if stale is not None:
                return stale
            raise


class Gateway(ThreadingHTTPServer):
    allow_reuse_address = True
    # GB-61: larger accept backlog so bursts beyond the concurrency cap get a 503 instead of a TCP reset.
    request_queue_size = 128
    daemon_threads = True

    def __init__(self, addr, rpc: str, index: Index, rate: float, burst: float, send_rate: float,
                 send_burst: float = 10.0, cache_ttl: float = 1.8, cache_max: int = 512,
                 max_concurrency: int = 64, socket_timeout: float = 10.0):
        self.node_probe = NodeProbe(rpc)
        # GB-61: cap concurrent in-flight requests/connections; excess gets HTTP 503.
        self.max_concurrency = max_concurrency
        self.conn_sem = threading.BoundedSemaphore(max_concurrency) if max_concurrency > 0 else None
        # GB-61: per-connection socket timeout so stalled clients cannot hold a thread forever.
        self.socket_timeout = socket_timeout if socket_timeout and socket_timeout > 0 else None
        super().__init__(addr, Handler)
        self.rpc = rpc
        self.index = index
        self.reads = Bucket(rate, burst)
        self.sends = Bucket(send_rate, send_burst)
        # M-5 global cap: sized as before (200 reads/s, burst 800) and independent of the per-IP rate.
        self.global_bucket = Bucket(200.0, 800.0)
        self.cache = ReadCache(cache_ttl, cache_max)
        self.stats_cache = PublicStatsCache(rpc)


class Handler(BaseHTTPRequestHandler):
    server: Gateway
    server_version = "TachyonGateway/" + VERSION
    sys_version = ""
    # GB-61: socket read/write timeout (seconds). StreamRequestHandler.setup() applies it.
    timeout = 10

    def setup(self):
        super().setup()
        t = getattr(self.server, "socket_timeout", 10)
        if t:
            try:
                self.connection.settimeout(t)
            except OSError:
                pass

    def handle(self):
        # GB-61: concurrency cap. Held for the whole connection (including slow header/body reads);
        # released in finally. When full, answer 503 immediately without doing any work.
        sem = getattr(self.server, "conn_sem", None)
        if sem is not None and not sem.acquire(blocking=False):
            self.close_connection = True
            self.requestline = ""  # request not parsed yet; send_response() logs requestline
            self.request_version = "HTTP/1.1"
            self.command = None
            try:
                self._reject_busy()
            except OSError:
                pass
            return
        try:
            super().handle()
        except (TimeoutError, ConnectionError):
            self.close_connection = True
        finally:
            if sem is not None:
                sem.release()

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (TimeoutError, ConnectionError):
            # stalled or dropped client: close quietly instead of holding the thread
            self.close_connection = True

    def _reject_busy(self) -> None:
        self._json({"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32005, "message": "Server busy, try again shortly"}},
                   503, {"Retry-After": "2", "Connection": "close"})

    def log_message(self, fmt, *args):
        if os.environ.get("TACHYON_GATEWAY_LOG") == "1":
            sys.stderr.write("gateway %s %s\n" % (self.client_address[0], fmt % args))

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, ngrok-skip-browser-warning")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Access-Control-Expose-Headers", "Retry-After")

    def _json(self, payload, status=200, extra_headers=None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self._cors()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        path = self.path.split("?")[0]
        self.send_response(204)
        if path in STATS_PATHS:
            self._stats_headers()
        else:
            self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _stats_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, ngrok-skip-browser-warning")
        self.send_header("Cache-Control", "public, max-age=5")

    def _serve_stats(self):
        try:
            payload = self.server.stats_cache.get()
            body = json.dumps(payload).encode()
            self.send_response(200)
            self._stats_headers()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            body = json.dumps({"error": "node stats unavailable"}).encode()
            self.send_response(503)
            self._stats_headers()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        if path in STATS_PATHS:
            self._serve_stats()
        elif path in ("/", "/health"):
            self._json(self._info())
        else:
            self._json({"error": "not found"}, 404)

    def _info(self):
        idx = self.server.index
        ok, err = self.server.node_probe()
        with idx.mu:
            info = {"service": "tachyoncoin-gateway", "version": VERSION, "indexed_height": idx.height,
                    "genesis_hash": idx.genesis, "node_ok": ok, "node_error": err,
                    "index_error": idx.error,
                    "methods": sorted(FORWARD | LOCAL)}
        info["cache"] = self.server.cache.stats()
        return info

    def _height(self) -> int:
        idx = self.server.index
        with idx.mu:
            return idx.height

    def _rate_limited(self) -> bool:
        # Local processes (wallet, miner UI, health checks) connect from loopback without any
        # forwarding header; they are never rate-limited. Anything that came through the ngrok
        # tunnel also arrives from loopback but carries X-Forwarded-For, so it is limited.
        if self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            if not (self.headers.get("X-Forwarded-For") or "").strip():
                return False
        return True

    def _reject_limited(self, req_id, wait: float) -> None:
        retry = max(1, int(math.ceil(wait)))
        self._json({"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32029, "message": "Rate limit exceeded; retry shortly"}},
                   429, {"Retry-After": str(retry)})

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
        req_id = None
        who = self._client()
        try:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > MAX_BODY:
                raise RpcError("request too large or empty", -32600)
            try:
                raw_body = self.rfile.read(length)
            except (TimeoutError, ConnectionError):
                self.close_connection = True
                return
            if len(raw_body) < length:
                self.close_connection = True
                return
            request = json.loads(raw_body.decode())
            if not isinstance(request, dict):
                raise RpcError("batch requests are not supported", -32600)
            req_id = request.get("id")
            if isinstance(req_id, (dict, list)):
                req_id = None
            method = request.get("method")
            if not isinstance(method, str) or method not in FORWARD | LOCAL:
                raise RpcError("method not allowed", -32601)
            if self._rate_limited():
                bucket = self.server.sends if method in WRITE_METHODS else self.server.reads
                cost = 1.0
                raw_params = request.get("params")
                if method == "tachyoncoin_getTxStatuses" and isinstance(raw_params, dict) and isinstance(raw_params.get("hashes"), list):
                    cost = 1.0 + len(raw_params["hashes"]) / 10.0  # a 50-hash batch costs 6 reads
                ok, wait = bucket.take(who, cost)
                if ok:
                    ok, gwait = self.server.global_bucket.take("*", cost)
                    wait = gwait
                if not ok:
                    self._reject_limited(req_id, wait)
                    return
            params = check_params(method, request.get("params"))
            cache = self.server.cache
            cache_key = None
            if method in CACHEABLE:
                cache_key = cache.key(method, params)
                cached = cache.get(cache_key, self._height())
                if cached is not None:
                    if method == "gateway_info" and isinstance(cached, dict):
                        cached["cache"] = cache.stats()
                    self._json({"jsonrpc": "2.0", "id": req_id, "result": cached})
                    return
            height_before = self._height()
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
            elif method == "gateway_getTokenChart":
                try:
                    result = self.server.index.dex.get_token_chart(
                        self.server.rpc, params["token_ca"], params["interval"], params["limit"]
                    )
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            elif method == "gateway_getTokenInfo":
                try:
                    result = self.server.index.dex.get_token_info(self.server.rpc, params["token_ca"], params["top"])
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            elif method == "gateway_listMarketTokens":
                try:
                    result = self.server.index.dex.list_market_tokens(self.server.rpc, params["limit"])
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            else:
                timeout = 30 if method == "tachyoncoin_sendTransaction" else 5
                try:
                    result = rpc_call(self.server.rpc, method, params, timeout=timeout)
                except RpcError:
                    raise
                except Exception:
                    raise RpcError("node is offline")
            if cache_key is not None:
                cache.put(cache_key, result, height_before)
            elif method in WRITE_METHODS:
                cache.invalidate()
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
    ap = argparse.ArgumentParser(description="Public, read-and-submit-only gateway for TachyonCoin wallets & DEX")
    ap.add_argument("--rpc", default=os.environ.get("TACHYON_RPC", "http://127.0.0.1:9732"))
    # GB-61: loopback-only by default (cloudflared connects locally). Pass --host 0.0.0.0 for LAN use.
    ap.add_argument("--host", default=os.environ.get("TACHYON_GATEWAY_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("TACHYON_GATEWAY_PORT", "9734")))
    ap.add_argument("--db", default=os.environ.get("TACHYON_GATEWAY_DB", str(Path.home() / ".tachyoncoin" / "gateway-dex.sqlite3")))
    ap.add_argument("--rate", type=float, default=3.0, help="read requests per second per IP (3/s = 180/min)")
    ap.add_argument("--burst", type=float, default=40.0)
    ap.add_argument("--send-rate", type=float, default=0.5, help="submitted transactions per second per IP (0.5/s = 30/min)")
    ap.add_argument("--send-burst", type=float, default=10.0)
    ap.add_argument("--cache-ttl", type=float, default=1.8, help="read cache lifetime in seconds (0 disables)")
    ap.add_argument("--max-concurrency", type=int, default=int(os.environ.get("TACHYON_GATEWAY_MAX_CONCURRENCY", "64")),
                    help="maximum concurrent in-flight requests (default 64; 0 disables; excess gets HTTP 503)")
    ap.add_argument("--socket-timeout", type=float, default=float(os.environ.get("TACHYON_GATEWAY_SOCKET_TIMEOUT", "10")),
                    help="per-connection socket timeout in seconds (default 10)")
    args = ap.parse_args()
    host = args.rpc.split("//", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0]
    if host not in ("127.0.0.1", "localhost", "[::1]"):
        print("The gateway only talks to a node RPC on this computer (127.0.0.1).", file=sys.stderr)
        sys.exit(2)
    dex_store = DexStore(args.db)
    index = Index(args.rpc, dex_store)
    threading.Thread(target=index.run, daemon=True).start()
    server = Gateway((args.host, args.port), args.rpc, index, args.rate, args.burst, args.send_rate,
                     args.send_burst, args.cache_ttl, max_concurrency=args.max_concurrency,
                     socket_timeout=args.socket_timeout)
    print(f"Wallet gateway http://{lan_address()}:{args.port}  (node {args.rpc}; read and submit only; db {args.db})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        index.stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
