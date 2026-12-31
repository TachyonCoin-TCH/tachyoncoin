#!/usr/bin/env python3
"""
TachyonCoin RandomX / SHA-256d Stratum Pool Server.
Zero external Python dependencies (stdlib + sqlite3 + ctypes to libtachyon_pow.so).
"""

import argparse
import asyncio
import ctypes
import hashlib
import json
import logging
import os
import re
import signal
import sqlite3
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import unquote

LOG = logging.getLogger("tachyon_pool")
TCH_DECIMALS = 100_000_000
MAX_TARGET_256 = (1 << 256) - 1
# Mainnet payout addresses: tchq1 (ML-DSA-44) before tch1 (Ed25519), then 32-byte
# account hex plus a 4-byte SHA-256d checksum. Longest prefix first so tchq1 is
# not parsed as tch1.
ADDRESS_PREFIXES = ("tchq1", "tch1")
ADDR_RE = re.compile(r"^(?:tchq1|tch1)[0-9a-f]{72}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _ed25519_on_curve(raw: bytes) -> bool:
    if len(raw) != 32:
        return False
    p = (1 << 255) - 19
    d = 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3
    sign_bit = (raw[31] >> 7) & 1
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= p:
        return False
    y2 = (y * y) % p
    u = (y2 - 1) % p
    if u == 0:
        return sign_bit == 0
    v = (d * y2 + 1) % p
    w = (u * pow(v, p - 2, p)) % p
    return pow(w, (p - 1) // 2, p) == 1


def normalize_miner_address(text: str) -> Optional[str]:
    """Return a canonical mainnet tch1/tchq1 address, or None if invalid.

    Accepts mixed-case hex, surrounding whitespace, and both legacy Ed25519
    (tch1) and post-quantum ML-DSA-44 (tchq1) wallets. Checksum and account
    type must match the repo address conventions.
    """
    if not isinstance(text, str):
        return None
    raw = "".join(text.split()).lower()
    prefix = next((item for item in ADDRESS_PREFIXES if raw.startswith(item)), None)
    if prefix is None:
        return None
    body = raw[len(prefix) :]
    if len(body) != 72 or not _HEX_RE.fullmatch(body):
        return None
    try:
        account = bytes.fromhex(body[:64])
        given = bytes.fromhex(body[64:])
    except ValueError:
        return None
    if _sha256d(account)[:4] != given:
        return None
    if prefix == "tchq1":
        if _ed25519_on_curve(account):
            return None
    elif not _ed25519_on_curve(account):
        return None
    canonical = prefix + body
    if not ADDR_RE.fullmatch(canonical):
        return None
    return canonical
# Chain reconciliation of unresolved 'in_flight' payouts. A row younger than this is left
# alone so a wallet_bin that is still running (or was orphaned by a pool restart) can finish.
# wallet_bin is killed after 30 s, and each of its RPC calls times out after 30 s.
PAYOUT_RECONCILE_GRACE_SEC = 180
# Selected-chain blocks inspected per reconcile pass when looking for the tx that used a nonce.
PAYOUT_SCAN_BLOCKS_PER_PASS = 400
# Refresh the template timestamp on a long heartbeat. Same-tip jobs stay valid so a
# miner that is still hashing earlier work can submit a network-target share.
JOB_HEARTBEAT_SEC = 300.0
# Keep a bounded same-tip job history so a heartbeat rotation cannot drop in-flight
# work, and so seen_nonces cannot grow without limit across tip changes.
MAX_LIVE_JOBS = 32
MAX_STRATUM_CLIENTS = 512
DEFAULT_MAX_CONN_PER_IP = 32
STATS_CACHE_TTL_SEC = 5.0
SHARE_FLUSH_SEC = 1.5
SHARE_FLUSH_COUNT = 32
MAX_STRATUM_LINE = 8192
STRATUM_IDLE_SEC = 900.0
MAX_HTTP_HEADER_LINES = 64
MAX_HTTP_LINE = 8192
# Per-connection submit flood guard. RandomX verification is serialized in
# libtachyon_pow.so, so one noisy miner must not enqueue unbounded hashes.
CLIENT_SUBMIT_BURST = 32
VARDIFF_TARGET_SEC = 8.0
VARDIFF_RETARGET_SHARES = 12
WORKER_ACTIVE_SEC = 600.0
SHARE_PRUNE_SEC = 2 * 24 * 3600
# RandomX mainnet floor is 0x200fffff (~16 expected hashes). Never advertise a
# share target easier than that floor unless the network itself is easier.
DEFAULT_MIN_SHARE_DIFF = 16.0
BROADCAST_TIMEOUT_SEC = 5.0
# Pending (immature) balance estimates for the public pool page.
PENDING_CACHE_TTL_SEC = 5.0
# Re-estimate a pending block's PPLNS split at most this often (late-flushed shares).
PENDING_SPLIT_RECHECK_SEC = 60.0
HEIGHT_SAMPLE_WINDOW_SEC = 600.0
HEIGHT_SAMPLE_MIN_SPAN_SEC = 20.0
DEFAULT_BLOCK_INTERVAL_SEC = 3.0
MAX_BLOCK_INTERVAL_SEC = 600.0


def split_pplns_reward(rows, net_reward: int, finder: str) -> Dict[str, int]:
    """Split a block reward (after the pool fee) across PPLNS share weights.

    rows are share rows with "address" and "weight" from the PPLNS window that
    ends at the found block. With no shares the finder gets the whole amount.
    The last address in sorted order receives the rounding remainder, so the
    credits always add up to net_reward. Used both when a matured block is
    credited and when the pending (immature) balance is estimated.
    """
    if not rows:
        rows = [{"address": finder, "weight": 1.0}]
    total_w = sum(float(r["weight"]) for r in rows)
    credits: Dict[str, int] = {}
    if total_w > 0 and net_reward > 0:
        per_addr: Dict[str, float] = {}
        for r in rows:
            per_addr[r["address"]] = per_addr.get(r["address"], 0.0) + float(r["weight"])
        distributed = 0
        addrs = sorted(per_addr.keys())
        for i, addr in enumerate(addrs):
            if i == len(addrs) - 1:
                credit = max(0, net_reward - distributed)
            else:
                credit = int(net_reward * (per_addr[addr] / total_w))
                distributed += credit
            if credit > 0:
                credits[addr] = credit
    return credits


def format_tch(base: int) -> str:
    sign = "-" if base < 0 else ""
    v = abs(int(base))
    whole = v // TCH_DECIMALS
    frac = v % TCH_DECIMALS
    s = f"{frac:08d}".rstrip("0") or "0"
    return f"{sign}{whole}.{s}"


def parse_tch(val: float) -> int:
    return int(round(val * TCH_DECIMALS))


def clamp_target(target_int: int) -> bytes:
    if target_int < 1:
        target_int = 1
    if target_int > MAX_TARGET_256:
        target_int = MAX_TARGET_256
    return target_int.to_bytes(32, "big")


def xmrig_target_hex(target_bytes: bytes) -> str:
    """Encode a 32-byte big-endian target as an 8-byte little-endian XMRig target hex string.

    XMRig compares the top 64 bits of the 32-byte RandomX hash (bytes 24..31,
    interpreted as little-endian uint64) against this 64-bit target, matching
    Tachyon Coin's hash_meets_target() on the most significant 64 bits.
    """
    if len(target_bytes) < 8:
        raise ValueError("target_bytes must be at least 8 bytes")
    top8_le = target_bytes[:8][::-1]
    if top8_le == b"\x00" * 8:
        top8_le = b"\x01" + b"\x00" * 7
    return top8_le.hex()


def target_difficulty(target_bytes: bytes) -> float:
    t = int.from_bytes(target_bytes, "big")
    if t <= 0:
        return 0.0
    # Expected hashes per share/block = 2^256 / (target + 1)
    return float(1 << 256) / float(t + 1)


def difficulty_to_target(diff: float) -> bytes:
    if diff <= 0:
        return clamp_target(MAX_TARGET_256)
    target_int = int(float(1 << 256) / float(diff)) - 1
    return clamp_target(target_int)


def share_target_from_network(
    network_target: bytes,
    share_diff_mult: float,
    min_share_diff: float = DEFAULT_MIN_SHARE_DIFF,
    desired_diff: Optional[float] = None,
) -> bytes:
    """Return a share target for Stratum vardiff.

    `share_diff_mult` is the easiest allowed share difficulty relative to the
    network (default 4 => shares are 4x easier than blocks). `min_share_diff`
    raises that floor when the network is easy. Per-worker `desired_diff` may
    rise above the live network difficulty so a fast rig is not stuck at the
    16-hash floor and flooded with `"submit rate exceeded"`.

    Higher difficulty means a smaller target. Every accepted share is still
    checked against the network block target, and the official pool miner
    submits any hash that meets either the share target or the network target,
    so raising vardiff above network difficulty cannot hide a solved block.
    Share credit uses the share difficulty weight.
    """
    net_int = int.from_bytes(network_target, "big")
    if net_int < 1:
        net_int = 1
    net_diff = float(1 << 256) / float(net_int + 1)
    mult = float(share_diff_mult) if share_diff_mult and share_diff_mult > 0 else 1.0
    easiest_diff = net_diff / mult
    diff = easiest_diff
    if min_share_diff and min_share_diff > 0:
        diff = max(diff, float(min_share_diff))
    want_harder_than_network = bool(desired_diff and float(desired_diff) > net_diff)
    if desired_diff and desired_diff > 0:
        diff = max(float(desired_diff), easiest_diff)
        if min_share_diff and min_share_diff > 0:
            diff = max(diff, float(min_share_diff))
    else:
        # Without a per-worker vardiff request, keep shares no harder than the
        # network so a default client still submits every block candidate.
        diff = min(diff, net_diff)
        diff = max(diff, easiest_diff)
    if want_harder_than_network:
        return clamp_target(int.from_bytes(difficulty_to_target(diff), "big"))
    if diff >= net_diff * 0.999:
        return clamp_target(net_int)
    share_int = int.from_bytes(difficulty_to_target(diff), "big")
    if share_int < net_int:
        share_int = net_int
    return clamp_target(share_int)


# Errors that prove the transfer was never broadcast: local wallet/argument errors,
# failures while reading account/fee/head (before signing), or an explicit rejection
# by the node / mempool. Anything else (timeouts, resets, unknown errors) is ambiguous.
# Node strings below are the exact sendTransaction / wallet / mempool rejections from src/.
_PRE_BROADCAST_MARKERS = (
    "cannot read",
    "could not open",
    "no such file",
    "is required",
    "bad amount",
    "empty amount",
    "amount overflow",
    "at most 8 decimal places",
    "invalid address",
    "bad address",
    "invalid public key",
    "invalid post-quantum address",
    "insufficient",
    "not enough",
    "fee too low",
    "fee is too low",
    "fee below minimum",
    "rejected",
    "nonce too",
    "nonce is too far ahead",
    "already pending",
    "nonce is already pending",
    "bad nonce",
    "invalid signature",
    "bad signature",
    "duplicate",
    "mempool full",
    "mempool is full",
    "connection refused",
    "failed to connect",
    "couldn't connect",
    "unknown method",
    "wrong chain",
    "system key is not an account",
    "lock set size",
    "locks must be strictly sorted",
    "declared locks are missing",
    "transfer carries settlement-chain fields",
    "unknown tx kind",
    "malformed bytes",
    "malformed pq transaction witness",
    "post-quantum transactions are not active yet",
    "admin method requires the local rpc token",
    "admin rpc methods are disabled",
)

# Same-hash Known results mean this exact transfer is already on the node.
# Refunding those would risk a double-pay, so they stay ambiguous / in_flight.
_ALREADY_ACCEPTED_MARKERS = (
    "already in the mempool",
    "already in a block",
)


def _definite_pre_broadcast_failure(returncode: int, stderr: str, stdout: str) -> bool:
    if returncode == 0:
        return False
    if returncode == 2:  # wallet CLI usage error: nothing was sent
        return True
    text = (stderr + "\n" + stdout).lower()
    if "timed out" in text or "timeout" in text or "reset by peer" in text or "broken pipe" in text:
        return False
    if any(m in text for m in _ALREADY_ACCEPTED_MARKERS):
        return False
    return any(m in text for m in _PRE_BROADCAST_MARKERS)


class PowVerifier:
    """In-process C++ PoW verifier backed by libtachyon_pow.so."""

    def __init__(self, lib_path: str):
        self.lib = ctypes.CDLL(lib_path)
        self.lib.tachyon_pow_hash.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self.lib.tachyon_pow_hash.restype = ctypes.c_int

        self.lib.tachyon_pow_meets_target.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self.lib.tachyon_pow_meets_target.restype = ctypes.c_int

        self.lib.tachyon_compact_to_target.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
        self.lib.tachyon_compact_to_target.restype = None

    def compute_hash(self, header: bytes, is_randomx: bool, rx_seed: Optional[bytes]) -> bytes:
        out = ctypes.create_string_buffer(32)
        seed_arg = rx_seed if (is_randomx and rx_seed and len(rx_seed) == 32) else None
        rc = self.lib.tachyon_pow_hash(header, len(header), 1 if is_randomx else 0, seed_arg, out)
        if rc != 0:
            raise RuntimeError(f"tachyon_pow_hash failed with code {rc}")
        return out.raw

    def meets_target(self, hash32: bytes, target32: bytes) -> bool:
        return bool(self.lib.tachyon_pow_meets_target(hash32, target32))


class NodeRpc:
    def __init__(self, url: str, token: str = ""):
        self.url = url
        self.token = token

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 15.0) -> dict:
        p = dict(params or {})
        if self.token and "token" not in p:
            p["token"] = self.token
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": p}).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if "error" in data and data["error"] is not None:
            raise RuntimeError(f"RPC {method} error: {data['error']}")
        return data.get("result", {})


class PoolLedger:
    """SQLite ledger for miners, PPLNS shares, found blocks, balances, and payouts."""

    def __init__(self, db_path: str):
        self.conn = sqlite3.connect(db_path, check_same_thread=False, timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self._lock = threading.Lock()
        self._pending_valid: List[tuple] = []
        self._pending_invalid: List[tuple] = []
        self._last_flush = time.time()
        self._init_schema()

    def pending_share_count(self) -> int:
        with self._lock:
            return len(self._pending_valid) + len(self._pending_invalid)

    def flush(self, force: bool = False) -> None:
        with self._lock:
            pending = len(self._pending_valid) + len(self._pending_invalid)
            if pending == 0:
                return
            if not force and pending < SHARE_FLUSH_COUNT and (time.time() - self._last_flush) < SHARE_FLUSH_SEC:
                return
            valid = self._pending_valid
            invalid = self._pending_invalid
            self._pending_valid = []
            self._pending_invalid = []
            self._last_flush = time.time()
            for ts, address, worker, job_id, height, weight, is_block in valid:
                self.conn.execute(
                    """
                    INSERT INTO miners(address, first_seen, last_seen, valid_shares, invalid_shares)
                    VALUES(?, ?, ?, 1, 0)
                    ON CONFLICT(address) DO UPDATE SET
                        last_seen=excluded.last_seen,
                        valid_shares=miners.valid_shares + 1
                    """,
                    (address, ts, ts),
                )
                self.conn.execute(
                    "INSERT OR IGNORE INTO balances(address, pending_base, paid_base) VALUES(?, 0, 0)",
                    (address,),
                )
                self.conn.execute(
                    """
                    INSERT INTO shares(ts, address, worker, job_id, height, weight, is_block)
                    VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, address, worker, job_id, height, weight, 1 if is_block else 0),
                )
            for ts, address in invalid:
                self.conn.execute(
                    """
                    INSERT INTO miners(address, first_seen, last_seen, valid_shares, invalid_shares)
                    VALUES(?, ?, ?, 0, 1)
                    ON CONFLICT(address) DO UPDATE SET
                        last_seen=excluded.last_seen,
                        invalid_shares=miners.invalid_shares + 1
                    """,
                    (address, ts, ts),
                )
            self.conn.commit()

    def _init_schema(self):
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS miners (
                address TEXT PRIMARY KEY,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                valid_shares INTEGER NOT NULL DEFAULT 0,
                invalid_shares INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                address TEXT NOT NULL,
                worker TEXT NOT NULL,
                job_id TEXT NOT NULL,
                height INTEGER NOT NULL,
                weight REAL NOT NULL,
                is_block INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_shares_ts ON shares(ts);
            CREATE INDEX IF NOT EXISTS idx_shares_addr_ts ON shares(address, ts);
            CREATE TABLE IF NOT EXISTS blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                height INTEGER NOT NULL,
                block_hash TEXT NOT NULL UNIQUE,
                reward_base INTEGER NOT NULL,
                finder TEXT NOT NULL,
                worker TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_ts INTEGER NOT NULL,
                confirmed_ts INTEGER
            );
            CREATE TABLE IF NOT EXISTS balances (
                address TEXT PRIMARY KEY,
                pending_base INTEGER NOT NULL DEFAULT 0,
                paid_base INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS payouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                address TEXT NOT NULL,
                amount_base INTEGER NOT NULL,
                tx_hash TEXT NOT NULL,
                status TEXT NOT NULL
            );
            """
        )
        # Payout ledger extensions (audit Medium #14): each payout row records the full
        # amount debited from pending_base, the network fee withheld, and when it was last
        # updated. status is one of 'in_flight', 'sent', 'failed'.
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(payouts)")}
        if "debit_base" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN debit_base INTEGER")
        if "fee_base" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN fee_base INTEGER NOT NULL DEFAULT 0")
        if "updated_ts" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN updated_ts INTEGER")
        if "note" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN note TEXT NOT NULL DEFAULT ''")
        # Chain reconciliation: pool-wallet nonce the transfer was signed with (confirmed nonce
        # read just before wallet_bin ran), the chain height at that moment, and the scan cursor.
        if "wallet_nonce" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN wallet_nonce INTEGER")
        if "start_height" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN start_height INTEGER")
        if "scan_height" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN scan_height INTEGER")
        self.conn.commit()

    def touch_miner(self, address: str, ts: int):
        self.conn.execute(
            """
            INSERT INTO miners(address, first_seen, last_seen, valid_shares, invalid_shares)
            VALUES(?, ?, ?, 0, 0)
            ON CONFLICT(address) DO UPDATE SET last_seen=excluded.last_seen
            """,
            (address, ts, ts),
        )
        self.conn.execute(
            "INSERT OR IGNORE INTO balances(address, pending_base, paid_base) VALUES(?, 0, 0)",
            (address,),
        )
        self.conn.commit()

    def record_valid_share(
        self, ts: int, address: str, worker: str, job_id: str, height: int, weight: float, is_block: bool
    ):
        with self._lock:
            self._pending_valid.append((ts, address, worker, job_id, height, weight, is_block))
            pending = len(self._pending_valid) + len(self._pending_invalid)
        if pending >= SHARE_FLUSH_COUNT:
            self.flush(force=True)

    def record_invalid_share(self, ts: int, address: str):
        with self._lock:
            self._pending_invalid.append((ts, address))
            pending = len(self._pending_valid) + len(self._pending_invalid)
        if pending >= SHARE_FLUSH_COUNT:
            self.flush(force=True)

    def record_block(self, height: int, block_hash: str, reward_base: int, finder: str, worker: str, ts: int):
        self.flush(force=True)
        self.conn.execute(
            """
            INSERT OR IGNORE INTO blocks(height, block_hash, reward_base, finder, worker, status, created_ts)
            VALUES(?, ?, ?, ?, ?, 'pending', ?)
            """,
            (height, block_hash, reward_base, finder, worker, ts),
        )
        self.conn.commit()

    def pending_blocks(self) -> List[sqlite3.Row]:
        self.flush(force=True)
        return list(self.conn.execute("SELECT * FROM blocks WHERE status='pending' ORDER BY height ASC"))

    def credit_block_pplns(self, block_id: int, block_created_ts: int, reward_base: int, fee_pct: float, pplns_window: int, now_ts: int):
        self.flush(force=True)
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            blk = conn.execute("SELECT id, finder, status FROM blocks WHERE id=?", (block_id,)).fetchone()
            if blk is None or blk["status"] != "pending":
                conn.execute("ROLLBACK")
                return False
            net_reward = int(reward_base * (100.0 - fee_pct) / 100.0)
            rows = list(
                conn.execute(
                    "SELECT address, weight FROM shares WHERE ts <= ? ORDER BY id DESC LIMIT ?",
                    (block_created_ts + 2, pplns_window),
                )
            )
            # Fallback inside split_pplns_reward: credit finder if shares table was somehow empty
            for addr, credit in split_pplns_reward(rows, net_reward, blk["finder"]).items():
                if credit > 0:
                    conn.execute(
                        """
                        INSERT INTO balances(address, pending_base, paid_base)
                        VALUES(?, ?, 0)
                        ON CONFLICT(address) DO UPDATE SET pending_base=balances.pending_base + excluded.pending_base
                        """,
                        (addr, credit),
                    )
            conn.execute(
                "UPDATE blocks SET status='confirmed', confirmed_ts=? WHERE id=? AND status='pending'",
                (now_ts, block_id),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def estimate_block_pplns(self, block_created_ts: int, reward_base: int, fee_pct: float, pplns_window: int, finder: str) -> Dict[str, int]:
        """Estimate the PPLNS credits a not-yet-matured block will pay, without writing anything.

        Uses the same share window and split as credit_block_pplns, so the estimate
        matches what is credited once the block matures (unless later shares land
        with a timestamp at or before the block, which only happens within seconds).
        """
        self.flush(force=True)
        net_reward = int(reward_base * (100.0 - fee_pct) / 100.0)
        rows = list(
            self.conn.execute(
                "SELECT address, weight FROM shares WHERE ts <= ? ORDER BY id DESC LIMIT ?",
                (block_created_ts + 2, pplns_window),
            )
        )
        return split_pplns_reward(rows, net_reward, finder)

    def recent_block_interval(self, limit: int = 60) -> Optional[float]:
        """Average seconds per block from recent pool-found blocks, or None."""
        rows = self.conn.execute(
            "SELECT height, created_ts FROM blocks ORDER BY id DESC LIMIT ?", (int(limit),)
        ).fetchall()
        if len(rows) < 2:
            return None
        heights = [int(r["height"]) for r in rows]
        times = [int(r["created_ts"]) for r in rows]
        dh = max(heights) - min(heights)
        dt = max(times) - min(times)
        if dh <= 0 or dt <= 0:
            return None
        return dt / dh

    def mark_block_orphaned(self, block_id: int, now_ts: int):
        self.conn.execute(
            "UPDATE blocks SET status='orphaned', confirmed_ts=? WHERE id=?",
            (now_ts, block_id),
        )
        self.conn.commit()

    def mark_block_merged(self, block_id: int, now_ts: int):
        self.conn.execute(
            "UPDATE blocks SET status='merged', confirmed_ts=? WHERE id=?",
            (now_ts, block_id),
        )
        self.conn.commit()

    def payable_balances(self, min_payout_base: int) -> List[sqlite3.Row]:
        # Never start a second payout for an address that still has an unresolved
        # in-flight payout (crash/timeout); that row must be reconciled first.
        return list(
            self.conn.execute(
                """
                SELECT address, pending_base, paid_base FROM balances
                WHERE pending_base >= ?
                  AND address NOT IN (SELECT address FROM payouts WHERE status = 'in_flight')
                """,
                (min_payout_base,),
            )
        )

    def begin_payout(self, ts: int, address: str, debit_base: int, fee_base: int) -> Optional[int]:
        """Atomically debit pending_base and record an 'in_flight' payout in ONE transaction.

        Returns the payout row id, or None if nothing was reserved (balance too small,
        or an in-flight payout already exists for this address).
        """
        send_base = debit_base - fee_base
        if debit_base <= 0 or send_base <= 0:
            return None
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            busy = conn.execute(
                "SELECT 1 FROM payouts WHERE address = ? AND status = 'in_flight' LIMIT 1", (address,)
            ).fetchone()
            row = conn.execute("SELECT pending_base FROM balances WHERE address = ?", (address,)).fetchone()
            if busy or row is None or int(row["pending_base"]) < debit_base:
                conn.execute("ROLLBACK")
                return None
            conn.execute(
                "UPDATE balances SET pending_base = pending_base - ? WHERE address = ?",
                (debit_base, address),
            )
            cur = conn.execute(
                """
                INSERT INTO payouts(ts, address, amount_base, tx_hash, status, debit_base, fee_base, updated_ts, note)
                VALUES(?, ?, ?, '', 'in_flight', ?, ?, ?, '')
                """,
                (ts, address, send_base, debit_base, fee_base, ts),
            )
            pid = int(cur.lastrowid)
            conn.execute("COMMIT")
            return pid
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def finish_payout_sent(self, payout_id: int, tx_hash: str, ts: int):
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT address, debit_base, amount_base, status FROM payouts WHERE id = ?", (payout_id,)
            ).fetchone()
            if row is None or row["status"] != "in_flight":
                conn.execute("ROLLBACK")
                return
            debit = int(row["debit_base"] if row["debit_base"] is not None else row["amount_base"])
            conn.execute(
                "UPDATE payouts SET status = 'sent', tx_hash = ?, updated_ts = ? WHERE id = ?",
                (tx_hash, ts, payout_id),
            )
            conn.execute(
                "UPDATE balances SET paid_base = paid_base + ? WHERE address = ?",
                (debit, row["address"]),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def fail_payout_refund(self, payout_id: int, ts: int, note: str):
        """Refund ONLY for a definite pre-broadcast failure."""
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT address, debit_base, amount_base, status FROM payouts WHERE id = ?", (payout_id,)
            ).fetchone()
            if row is None or row["status"] != "in_flight":
                conn.execute("ROLLBACK")
                return
            debit = int(row["debit_base"] if row["debit_base"] is not None else row["amount_base"])
            conn.execute(
                "UPDATE payouts SET status = 'failed', updated_ts = ?, note = ? WHERE id = ?",
                (ts, note[:300], payout_id),
            )
            conn.execute(
                "UPDATE balances SET pending_base = pending_base + ? WHERE address = ?",
                (debit, row["address"]),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def note_payout_unresolved(self, payout_id: int, ts: int, note: str):
        """Leave the payout 'in_flight' (never auto-refund) and record why."""
        self.conn.execute(
            "UPDATE payouts SET updated_ts = ?, note = ? WHERE id = ? AND status = 'in_flight'",
            (ts, note[:300], payout_id),
        )
        self.conn.commit()

    def in_flight_payouts(self) -> List[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM payouts WHERE status = 'in_flight' ORDER BY id ASC"))

    def set_payout_chain_anchor(self, payout_id: int, wallet_nonce: int, start_height: int):
        self.conn.execute(
            "UPDATE payouts SET wallet_nonce = ?, start_height = ? WHERE id = ? AND status = 'in_flight'",
            (int(wallet_nonce), int(start_height), payout_id),
        )
        self.conn.commit()

    def set_payout_scan_height(self, payout_id: int, scan_height: int):
        self.conn.execute(
            "UPDATE payouts SET scan_height = ? WHERE id = ? AND status = 'in_flight'",
            (int(scan_height), payout_id),
        )
        self.conn.commit()

    def sent_payout_before(self, payout_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM payouts WHERE status = 'sent' AND id < ? ORDER BY id DESC LIMIT 1", (payout_id,)
        ).fetchone()

    def last_sent_payout(self) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM payouts WHERE status = 'sent' ORDER BY id DESC LIMIT 1"
        ).fetchone()

    def record_payout(self, ts: int, address: str, amount_base: int, tx_hash: str, status: str):
        self.conn.execute(
            "INSERT INTO payouts(ts, address, amount_base, tx_hash, status) VALUES(?, ?, ?, ?, ?)",
            (ts, address, amount_base, tx_hash, status),
        )
        if status == "sent":
            self.conn.execute(
                "UPDATE balances SET pending_base = MAX(0, pending_base - ?), paid_base = paid_base + ? WHERE address = ?",
                (amount_base, amount_base, address),
            )
        self.conn.commit()

    def estimate_hashrate(self, window_sec: int = 300, address: Optional[str] = None) -> float:
        self.flush(force=True)
        now = int(time.time())
        since = now - window_sec
        if address:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(weight), 0) AS w, MIN(ts) AS first_ts FROM shares WHERE ts >= ? AND address = ?",
                (since, address),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(weight), 0) AS w, MIN(ts) AS first_ts FROM shares WHERE ts >= ?",
                (since,),
            ).fetchone()
        total_hashes = float(row["w"] or 0.0)
        if total_hashes <= 0:
            return 0.0
        first_ts = int(row["first_ts"] or now)
        elapsed = max(1, now - first_ts + 1)
        # Use the configured window once it has filled. For a young window, divide
        # by elapsed time so a miner that just connected is not under-reported by
        # a 10-second floor, while still avoiding a 1-second spike from one share.
        span = float(window_sec) if elapsed >= window_sec else float(max(elapsed, 15))
        return total_hashes / span

    def recent_blocks(self, limit: int = 50) -> List[dict]:
        rows = self.conn.execute(
            "SELECT * FROM blocks ORDER BY height DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [
            {
                "height": r["height"],
                "hash": r["block_hash"],
                "reward_base": str(r["reward_base"]),
                "reward_tch": format_tch(r["reward_base"]),
                "finder": r["finder"],
                "worker": r["worker"],
                "status": r["status"],
                "timestamp": r["created_ts"],
                "confirmed_at": r["confirmed_ts"],
            }
            for r in rows
        ]

    def recent_payouts(self, limit: int = 50, address: Optional[str] = None) -> List[dict]:
        if address:
            rows = self.conn.execute(
                "SELECT * FROM payouts WHERE address = ? ORDER BY id DESC LIMIT ?", (address, limit)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM payouts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [
            {
                "id": r["id"],
                "timestamp": r["ts"],
                "address": r["address"],
                "amount_base": str(r["amount_base"]),
                "amount_tch": format_tch(r["amount_base"]),
                "fee_base": str(r["fee_base"] or 0),
                "tx_hash": r["tx_hash"],
                "status": r["status"],
            }
            for r in rows
        ]

    def miner_stats(self, address: str) -> dict:
        self.flush(force=True)
        m = self.conn.execute("SELECT * FROM miners WHERE address = ?", (address,)).fetchone()
        b = self.conn.execute("SELECT * FROM balances WHERE address = ?", (address,)).fetchone()
        since = int(time.time()) - 600
        workers = [
            {"worker": r["worker"], "shares_10m": r["cnt"], "last_seen": r["last_ts"]}
            for r in self.conn.execute(
                "SELECT worker, COUNT(*) AS cnt, MAX(ts) AS last_ts FROM shares WHERE address = ? AND ts >= ? GROUP BY worker",
                (address, since),
            ).fetchall()
        ]
        pending_base = int(b["pending_base"]) if b else 0
        paid_base = int(b["paid_base"]) if b else 0
        return {
            "address": address,
            "found": m is not None,
            "hashrate_hps": round(self.estimate_hashrate(300, address), 2),
            "valid_shares": int(m["valid_shares"]) if m else 0,
            "invalid_shares": int(m["invalid_shares"]) if m else 0,
            "unpaid_base": str(pending_base),
            "unpaid_tch": format_tch(pending_base),
            "paid_base": str(paid_base),
            "paid_tch": format_tch(paid_base),
            "last_seen": int(m["last_seen"]) if m else None,
            "workers": workers,
            "recent_payouts": self.recent_payouts(20, address),
        }

    def block_counts(self) -> dict:
        self.flush(force=True)
        rows = self.conn.execute("SELECT status, COUNT(*) AS c FROM blocks GROUP BY status").fetchall()
        out = {"pending": 0, "confirmed": 0, "merged": 0, "orphaned": 0, "total": 0}
        for r in rows:
            out[r["status"]] = int(r["c"])
            out["total"] += int(r["c"])
        return out

    def last_block(self) -> Optional[dict]:
        self.flush(force=True)
        row = self.conn.execute(
            "SELECT height, block_hash, created_ts, status FROM blocks ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return {
            "height": int(row["height"]),
            "hash": row["block_hash"],
            "timestamp": int(row["created_ts"]),
            "status": row["status"],
        }

    def prune_old_shares(self, now_ts: int, keep_sec: int = SHARE_PRUNE_SEC, keep_recent: int = 5000):
        self.flush(force=True)
        cutoff = int(now_ts) - int(keep_sec)
        self.conn.execute(
            """
            DELETE FROM shares WHERE ts < ? AND id NOT IN (
                SELECT id FROM shares ORDER BY id DESC LIMIT ?
            )
            """,
            (cutoff, int(keep_recent)),
        )
        self.conn.commit()


@dataclass
class ActiveJob:
    job_id: str
    template_id: str
    height: int
    prev_hash: str
    chain_tip_hash: str
    bits: int
    pow_algorithm: str
    rx_seed_hex: str
    rx_seed_bytes: Optional[bytes]
    header_bytes: bytes
    nonce_offset: int
    network_target: bytes
    share_target: bytes
    reward_base: int
    tx_count: int
    created_ts: float
    seen_nonces: Set[int] = field(default_factory=set)


@dataclass(eq=False)
class StratumClient:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    peer: str
    subscribed: bool = False
    authorized: bool = False
    address: str = ""
    worker: str = "default"
    protocol: str = "stratum"
    session_id: str = ""
    share_mult_override: Optional[float] = None
    share_diff: float = 0.0
    share_target: bytes = b""
    prev_share_target: bytes = b""
    shares_since_retarget: int = 0
    vardiff_hashes: float = 0.0
    vardiff_started: float = 0.0
    submit_times: deque = field(default_factory=lambda: deque(maxlen=64))
    last_activity: float = field(default_factory=time.time)
    last_share_ts: float = 0.0

    async def send_json(self, obj: dict):
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.writer.write(data)
        await self.writer.drain()


class TachyonPoolServer:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.pow = PowVerifier(args.pow_lib)
        self.rpc = NodeRpc(args.rpc_url, args.rpc_token)
        self.ledger = PoolLedger(args.db)
        self.clients: Set[StratumClient] = set()
        self.jobs: Dict[str, ActiveJob] = {}
        self.job_order: deque = deque()
        self.current_job: Optional[ActiveJob] = None
        self.job_seq = 0
        self.network_height = 0
        self.network_bits = 0
        self.network_algo = "randomx"
        self.stop_event = asyncio.Event()
        self._template_lock = asyncio.Lock()
        self._refresh_seq = 0
        self._stats_cache: Optional[dict] = None
        self._stats_cache_ts = 0.0
        self._stats_lock = threading.Lock()
        self._ip_conns: Dict[str, int] = {}
        # Recent (time, height) samples of the chain tip, used to estimate the block interval
        # for the pending-balance countdown.
        self._height_samples: deque = deque()
        self._pending_split_cache: Dict[int, Tuple[tuple, Dict[str, int]]] = {}
        self._pending_cache: Optional[dict] = None
        self._pending_cache_ts = 0.0
        self._pending_lock = threading.Lock()

    def _build_job_from_template(self, tpl: dict) -> ActiveJob:
        self.job_seq += 1
        job_id = f"{self.job_seq:08x}"
        net_target = bytes.fromhex(tpl["target_hex"])
        share_target = share_target_from_network(
            net_target,
            float(getattr(self.args, "share_diff_mult", 4.0) or 4.0),
            float(getattr(self.args, "min_share_diff", DEFAULT_MIN_SHARE_DIFF) or 0.0),
        )
        rx_hex = tpl.get("randomx_seed_hex", "") or ""
        rx_bytes = bytes.fromhex(rx_hex) if len(rx_hex) == 64 else None
        prev_hash = str(tpl["prev_hash"])
        chain_tip_hash = str(tpl.get("chain_tip_hash") or tpl.get("tip_hash") or prev_hash)
        return ActiveJob(
            job_id=job_id,
            template_id=tpl["template_id"],
            height=int(tpl["height"]),
            prev_hash=prev_hash,
            chain_tip_hash=chain_tip_hash,
            bits=int(tpl["bits"]),
            pow_algorithm=tpl["pow_algorithm"],
            rx_seed_hex=rx_hex,
            rx_seed_bytes=rx_bytes,
            header_bytes=bytes.fromhex(tpl["header_hex"]),
            nonce_offset=int(tpl["nonce_offset"]),
            network_target=net_target,
            share_target=share_target,
            reward_base=int(tpl["reward_base"]),
            tx_count=int(tpl.get("tx_count", 0)),
            created_ts=time.time(),
        )

    def _job_tip_hash(self, job: ActiveJob) -> str:
        return job.chain_tip_hash or job.prev_hash

    def _job_matches_live_tip(self, job: ActiveJob, tip_hash: str, tip_height: Optional[int] = None) -> bool:
        if not tip_hash or self._job_tip_hash(job) != tip_hash:
            return False
        if tip_height is None:
            return True
        live_height = int(tip_height)
        # Linear chains and older nodes extend the virtual tip, so the next block is tip+1.
        # After DAG activation a template's selected parent can sit above the virtual tip
        # when blue_work ranking disagrees with blue_work + own-work ranking. In that case
        # the job is still live while the chain tip hash is unchanged and the job height
        # remains ahead of the virtual tip.
        if job.chain_tip_hash and job.prev_hash and job.chain_tip_hash != job.prev_hash:
            return job.height > live_height
        return job.height == live_height + 1

    async def refresh_template(self, force_broadcast: bool = False):
        # Serialize refreshes so a slow getBlockTemplate response cannot overwrite a newer job.
        async with self._template_lock:
            self._refresh_seq += 1
            seq = self._refresh_seq
            try:
                params = {}
                if self.args.pool_address:
                    params["miner"] = self.args.pool_address
                tpl = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getBlockTemplate", params)
            except Exception as exc:
                LOG.warning("getBlockTemplate failed: %s", exc)
                return

            if seq != self._refresh_seq:
                LOG.info("Dropping stale getBlockTemplate response seq=%d current=%d", seq, self._refresh_seq)
                return

            self.network_height = max(0, int(tpl["height"]) - 1)
            self._note_network_height(self.network_height)
            self.network_bits = int(tpl["bits"])
            self.network_algo = tpl["pow_algorithm"]

            tpl_tip_hash = str(tpl.get("chain_tip_hash") or tpl.get("tip_hash") or tpl["prev_hash"])
            job_age = 0.0 if self.current_job is None else (time.time() - self.current_job.created_ts)
            need_new = (
                force_broadcast
                or self.current_job is None
                or self.current_job.height != int(tpl["height"])
                or self.current_job.prev_hash != tpl["prev_hash"]
                or self._job_tip_hash(self.current_job) != tpl_tip_hash
                or self.current_job.bits != int(tpl["bits"])
                or self.current_job.tx_count != int(tpl.get("tx_count", 0))
                or job_age >= JOB_HEARTBEAT_SEC
            )
            if not need_new:
                return

            job = self._build_job_from_template(tpl)
            self.jobs[job.job_id] = job
            self.job_order.append(job.job_id)
            self.current_job = job
            self._evict_inactive_jobs()

            LOG.info(
                "New job %s | height=%d | algo=%s | bits=0x%08x | clients=%d",
                job.job_id,
                job.height,
                job.pow_algorithm,
                job.bits,
                len(self.clients),
            )
            await self.broadcast_job(job)

    def _job_is_live(self, job: ActiveJob) -> bool:
        current = self.current_job
        if current is None or job.job_id not in self.jobs:
            return False
        if job.height != current.height or job.prev_hash != current.prev_hash:
            return False
        return self._job_tip_hash(job) == self._job_tip_hash(current)

    def _evict_inactive_jobs(self):
        live_ids = []
        for job_id in list(self.job_order):
            job = self.jobs.get(job_id)
            if job is None:
                continue
            if self.current_job is not None and not (
                job.height == self.current_job.height
                and job.prev_hash == self.current_job.prev_hash
                and self._job_tip_hash(job) == self._job_tip_hash(self.current_job)
            ):
                self.jobs.pop(job_id, None)
                continue
            live_ids.append(job_id)
        while len(live_ids) > MAX_LIVE_JOBS:
            old_id = live_ids.pop(0)
            self.jobs.pop(old_id, None)
        self.job_order = deque(live_ids)

    def _client_share_target(self, client: StratumClient, job: ActiveJob) -> bytes:
        desired = client.share_diff if client.share_diff > 0 else None
        return share_target_from_network(
            job.network_target,
            float(getattr(self.args, "share_diff_mult", 4.0) or 4.0),
            float(getattr(self.args, "min_share_diff", DEFAULT_MIN_SHARE_DIFF) or 0.0),
            desired,
        )

    def _assign_client_share_target(self, client: StratumClient, job: ActiveJob) -> bytes:
        new_target = self._client_share_target(client, job)
        if client.share_target and client.share_target != new_target:
            client.prev_share_target = client.share_target
        client.share_target = new_target
        client.share_diff = target_difficulty(new_target)
        return new_target

    def _maybe_retarget_client(self, client: StratumClient, job: ActiveJob, weight: float) -> bool:
        now = time.time()
        if client.vardiff_started <= 0:
            client.vardiff_started = now
        client.vardiff_hashes += max(0.0, float(weight))
        client.shares_since_retarget += 1
        if client.shares_since_retarget < VARDIFF_RETARGET_SHARES:
            return False
        elapsed = max(1.0, now - client.vardiff_started)
        hps = client.vardiff_hashes / elapsed
        desired = max(1.0, hps * VARDIFF_TARGET_SEC)
        new_target = share_target_from_network(
            job.network_target,
            float(getattr(self.args, "share_diff_mult", 4.0) or 4.0),
            float(getattr(self.args, "min_share_diff", DEFAULT_MIN_SHARE_DIFF) or 0.0),
            desired,
        )
        client.shares_since_retarget = 0
        client.vardiff_hashes = 0.0
        client.vardiff_started = now
        if new_target == client.share_target:
            return False
        old_diff = target_difficulty(client.share_target) if client.share_target else 0.0
        new_diff = target_difficulty(new_target)
        # Ignore tiny vardiff noise so miners are not spammed with notifies.
        if old_diff > 0 and abs(new_diff - old_diff) / old_diff < 0.20:
            return False
        client.prev_share_target = client.share_target
        client.share_target = new_target
        client.share_diff = new_diff
        return True

    def _client_allows_submit(self, client: StratumClient) -> bool:
        now = time.time()
        while client.submit_times and (now - client.submit_times[0]) > 1.0:
            client.submit_times.popleft()
        if len(client.submit_times) >= CLIENT_SUBMIT_BURST:
            return False
        client.submit_times.append(now)
        return True

    def _notify_payload(self, job: ActiveJob, share_target: Optional[bytes] = None) -> dict:
        target = share_target if share_target else job.share_target
        return {
            "id": None,
            "method": "mining.notify",
            "params": [
                job.job_id,
                job.header_bytes.hex(),
                job.nonce_offset,
                job.pow_algorithm,
                job.rx_seed_hex,
                target.hex(),
                job.network_target.hex(),
                job.height,
                True,
            ],
        }

    def _xmrig_job_payload(self, job: ActiveJob, share_target: Optional[bytes] = None) -> dict:
        target = share_target if share_target else job.share_target
        payload = {
            "blob": job.header_bytes.hex(),
            "job_id": job.job_id,
            "target": xmrig_target_hex(target),
            "height": job.height,
            "algo": "rx/tachyon" if job.pow_algorithm == "randomx" else job.pow_algorithm,
            "nonce_offset": job.nonce_offset,
        }
        if job.pow_algorithm == "randomx" and job.rx_seed_hex:
            payload["seed_hash"] = job.rx_seed_hex
        return payload

    def _client_job_message(self, client: StratumClient, job: ActiveJob, share_target: Optional[bytes] = None) -> dict:
        if client.protocol == "xmrig":
            return {"jsonrpc": "2.0", "method": "job", "params": self._xmrig_job_payload(job, share_target)}
        return self._notify_payload(job, share_target)

    async def broadcast_job(self, job: ActiveJob):
        dead = []
        for c in list(self.clients):
            if not c.authorized:
                continue
            try:
                target = self._assign_client_share_target(c, job)
                await asyncio.wait_for(c.send_json(self._client_job_message(c, job, target)), timeout=BROADCAST_TIMEOUT_SEC)
            except Exception:
                dead.append(c)
        for c in dead:
            self.clients.discard(c)

    def _peer_ip(self, peer_info) -> str:
        if not peer_info:
            return "unknown"
        ip = str(peer_info[0])
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip

    def _ip_is_loopback(self, ip: str) -> bool:
        return ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("127.")

    def _admit_stratum_ip(self, ip: str) -> bool:
        cap = int(getattr(self.args, "max_connections_per_ip", DEFAULT_MAX_CONN_PER_IP) or 0)
        if cap <= 0:
            return True
        limit_loopback = bool(getattr(self.args, "limit_loopback_connections", False))
        if self._ip_is_loopback(ip) and not limit_loopback:
            return True
        current = self._ip_conns.get(ip, 0)
        if current >= cap:
            return False
        self._ip_conns[ip] = current + 1
        return True

    def _release_stratum_ip(self, ip: str) -> None:
        cap = int(getattr(self.args, "max_connections_per_ip", DEFAULT_MAX_CONN_PER_IP) or 0)
        limit_loopback = bool(getattr(self.args, "limit_loopback_connections", False))
        if cap <= 0:
            return
        if self._ip_is_loopback(ip) and not limit_loopback:
            return
        current = self._ip_conns.get(ip, 0) - 1
        if current <= 0:
            self._ip_conns.pop(ip, None)
        else:
            self._ip_conns[ip] = current

    async def handle_stratum_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer_info = writer.get_extra_info("peername")
        peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
        peer_ip = self._peer_ip(peer_info)
        if len(self.clients) >= MAX_STRATUM_CLIENTS:
            LOG.warning("Rejecting stratum client %s: connection limit reached", peer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return
        if not self._admit_stratum_ip(peer_ip):
            LOG.warning("Rejecting stratum client %s: per-IP connection limit reached", peer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            return
        client = StratumClient(reader=reader, writer=writer, peer=peer)
        self.clients.add(client)
        LOG.info("Stratum client connected: %s", peer)
        try:
            while not self.stop_event.is_set():
                try:
                    line = await asyncio.wait_for(reader.readline(), timeout=STRATUM_IDLE_SEC)
                except asyncio.TimeoutError:
                    LOG.info("Stratum client %s idle timeout", peer)
                    break
                except (asyncio.LimitOverrunError, ValueError):
                    LOG.info("Stratum client %s sent an oversized line", peer)
                    break
                if not line:
                    break
                if len(line) > MAX_STRATUM_LINE:
                    await client.send_json({"id": None, "result": None, "error": [-32700, "request too large"]})
                    break
                client.last_activity = time.time()
                try:
                    msg = json.loads(line.decode("utf-8").strip())
                except Exception:
                    await client.send_json({"id": None, "result": None, "error": [-32700, "invalid json"]})
                    continue

                req_id = msg.get("id")
                method = msg.get("method", "")
                params = msg.get("params")
                if params is None:
                    params = []

                if method == "login" and isinstance(params, dict):
                    raw_login = str(params.get("login") or "").strip()
                    raw_pass = str(params.get("pass") or "").strip()
                    if "." in raw_login:
                        addr_part, worker = raw_login.split(".", 1)
                    else:
                        addr_part = raw_login
                        worker = raw_pass if (raw_pass and raw_pass.lower() != "x") else "default"
                    worker = re.sub(r"[^a-zA-Z0-9_-]", "", worker)[:32] or "default"
                    addr = normalize_miner_address(addr_part)
                    if not addr:
                        await client.send_json({
                            "id": req_id,
                            "jsonrpc": "2.0",
                            "error": {"code": -1, "message": "invalid tch1 or tchq1 address"},
                            "result": None,
                        })
                        continue
                    client.protocol = "xmrig"
                    client.subscribed = True
                    client.authorized = True
                    client.address = addr
                    client.worker = worker
                    client.session_id = f"xmrig-{id(client):x}"
                    self.ledger.touch_miner(addr, int(time.time()))
                    res_obj = {"id": client.session_id, "status": "OK"}
                    if self.current_job:
                        target = self._assign_client_share_target(client, self.current_job)
                        res_obj["job"] = self._xmrig_job_payload(self.current_job, target)
                    await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": None, "result": res_obj})

                elif method == "keepalived":
                    await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": None, "result": {"status": "KEEPALIVED"}})

                elif method == "submit" and isinstance(params, dict):
                    if not client.authorized or client.protocol != "xmrig":
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "unauthorized"}, "result": None})
                        continue
                    job_id = str(params.get("job_id") or "")
                    nonce_hex = str(params.get("nonce") or "").strip().lower()
                    result_hex = str(params.get("result") or "").strip().lower()
                    try:
                        if len(nonce_hex) != 8 or not _HEX_RE.fullmatch(nonce_hex):
                            raise ValueError("nonce must be 8 hex chars")
                        nonce = int.from_bytes(bytes.fromhex(nonce_hex), "little")
                    except Exception:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "invalid nonce"}, "result": None})
                        continue

                    job = self.jobs.get(job_id)
                    if job is None or not self._job_is_live(job):
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "stale or unknown job"}, "result": None})
                        continue
                    if not self._client_allows_submit(client):
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "submit rate exceeded"}, "result": None})
                        continue
                    if nonce in job.seen_nonces:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "duplicate share"}, "result": None})
                        continue
                    job.seen_nonces.add(nonce)

                    share_target = client.share_target or job.share_target
                    prev_share_target = client.prev_share_target
                    hdr = bytearray(job.header_bytes)
                    struct.pack_into("<I", hdr, job.nonce_offset, nonce)
                    is_rx = job.pow_algorithm == "randomx"
                    try:
                        h = await asyncio.to_thread(self.pow.compute_hash, bytes(hdr), is_rx, job.rx_seed_bytes)
                    except Exception:
                        job.seen_nonces.discard(nonce)
                        raise

                    if result_hex and result_hex != h.hex():
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "result hash mismatch"}, "result": None})
                        continue

                    meets_share = self.pow.meets_target(h, share_target)
                    if not meets_share and prev_share_target:
                        meets_share = self.pow.meets_target(h, prev_share_target)
                        if meets_share:
                            share_target = prev_share_target
                    if not meets_share:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": {"code": -1, "message": "low difficulty share"}, "result": None})
                        continue

                    now_ts = int(time.time())
                    client.last_share_ts = time.time()
                    weight = target_difficulty(share_target)
                    is_block = self.pow.meets_target(h, job.network_target)
                    accepted_block = False
                    if is_block:
                        accepted_block = await self._submit_network_block(job, nonce, client, now_ts)

                    self.ledger.record_valid_share(
                        now_ts, client.address, client.worker, job.job_id, job.height, weight, accepted_block
                    )
                    await client.send_json({"id": req_id, "jsonrpc": "2.0", "error": None, "result": {"status": "OK"}})

                    if accepted_block:
                        await self.refresh_template(force_broadcast=True)
                    elif self.current_job is not None and self._maybe_retarget_client(client, self.current_job, weight):
                        await client.send_json(self._client_job_message(client, self.current_job, client.share_target))

                elif method == "mining.subscribe":
                    client.subscribed = True
                    await client.send_json({"id": req_id, "result": [["mining.notify", "tachyon-stratum-1"], "00000000", 4], "error": None})

                elif method == "mining.authorize":
                    if not params or not isinstance(params[0], str):
                        await client.send_json({"id": req_id, "result": False, "error": [-32602, "missing login"]})
                        continue
                    login = params[0].strip()
                    if "." in login:
                        addr, worker = login.split(".", 1)
                    else:
                        addr, worker = login, "default"
                    worker = re.sub(r"[^a-zA-Z0-9_-]", "", worker)[:32] or "default"
                    addr = normalize_miner_address(addr)
                    if not addr:
                        await client.send_json({"id": req_id, "result": False, "error": [-32004, "invalid tch1 or tchq1 address"]})
                        continue
                    client.authorized = True
                    client.address = addr
                    client.worker = worker
                    self.ledger.touch_miner(addr, int(time.time()))
                    await client.send_json({"id": req_id, "result": True, "error": None})
                    if self.current_job:
                        target = self._assign_client_share_target(client, self.current_job)
                        await client.send_json(self._notify_payload(self.current_job, target))

                elif method == "mining.submit":
                    if not client.authorized:
                        await client.send_json({"id": req_id, "result": False, "error": [-32000, "unauthorized"]})
                        continue
                    if len(params) < 3:
                        await client.send_json({"id": req_id, "result": False, "error": [-32602, "expected [login, job_id, nonce]"]})
                        continue
                    job_id = str(params[1])
                    raw_nonce = params[2]
                    try:
                        if isinstance(raw_nonce, int):
                            nonce = raw_nonce
                        elif isinstance(raw_nonce, str):
                            nonce = int(raw_nonce, 16) if raw_nonce.lower().startswith("0x") else int(raw_nonce, 10)
                        else:
                            raise ValueError("bad nonce type")
                        if nonce < 0 or nonce > 0xFFFFFFFF:
                            raise ValueError("nonce out of u32 range")
                    except Exception:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32602, "invalid nonce"]})
                        continue

                    job = self.jobs.get(job_id)
                    if job is None or not self._job_is_live(job):
                        # Reject stale work before RandomX hashing. After a tip change the
                        # TCP backlog is almost entirely previous-job shares; hashing them
                        # is what made block intervals grow without bound.
                        await client.send_json({"id": req_id, "result": False, "error": [-32001, "stale or unknown job"]})
                        continue

                    if not self._client_allows_submit(client):
                        await client.send_json({"id": req_id, "result": False, "error": [-32005, "submit rate exceeded"]})
                        continue

                    # Audit High #5: check AND reserve the nonce synchronously (no await in
                    # between) so concurrent submissions of the same (job_id, nonce) from
                    # several connections cannot all pass the duplicate check.
                    if nonce in job.seen_nonces:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32002, "duplicate share"]})
                        continue
                    job.seen_nonces.add(nonce)

                    share_target = client.share_target or job.share_target
                    prev_share_target = client.prev_share_target

                    # Patch 4-byte LE nonce at nonce_offset and verify real PoW via libtachyon_pow.so
                    hdr = bytearray(job.header_bytes)
                    struct.pack_into("<I", hdr, job.nonce_offset, nonce)
                    is_rx = job.pow_algorithm == "randomx"
                    try:
                        h = await asyncio.to_thread(self.pow.compute_hash, bytes(hdr), is_rx, job.rx_seed_bytes)
                    except Exception:
                        # Verification itself failed (not the miner's fault): release the reservation.
                        job.seen_nonces.discard(nonce)
                        raise

                    meets_share = self.pow.meets_target(h, share_target)
                    if not meets_share and prev_share_target:
                        meets_share = self.pow.meets_target(h, prev_share_target)
                        if meets_share:
                            share_target = prev_share_target
                    if not meets_share:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32003, "low difficulty share"]})
                        continue

                    now_ts = int(time.time())
                    client.last_share_ts = time.time()
                    weight = target_difficulty(share_target)
                    is_block = self.pow.meets_target(h, job.network_target)
                    accepted_block = False

                    if is_block:
                        accepted_block = await self._submit_network_block(job, nonce, client, now_ts)

                    self.ledger.record_valid_share(
                        now_ts, client.address, client.worker, job.job_id, job.height, weight, accepted_block
                    )
                    await client.send_json({"id": req_id, "result": True, "error": None})

                    if accepted_block:
                        await self.refresh_template(force_broadcast=True)
                    elif self.current_job is not None and self._maybe_retarget_client(client, self.current_job, weight):
                        await client.send_json(self._notify_payload(self.current_job, client.share_target))
                else:
                    await client.send_json({"id": req_id, "result": None, "error": [-32601, f"unknown method {method}"]})
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            LOG.debug("Stratum client %s closed: %s", peer, exc)
        finally:
            self.clients.discard(client)
            self._release_stratum_ip(peer_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOG.info("Stratum client disconnected: %s", peer)

    async def _submit_network_block(self, job: ActiveJob, nonce: int, client: StratumClient, now_ts: int) -> bool:
        current = self.current_job
        # A periodic refresh may rotate job_id/template_id while the chain tip is unchanged.
        # Keep submitting any still-cached job for that same tip; reject only when the
        # job's height or parent no longer matches the live work (PR #20 / PR #21).
        if job.job_id not in self.jobs:
            LOG.info("Ignoring network-target share for unknown job %s height=%d", job.job_id, job.height)
            return False
        if current is not None and not self._job_is_live(job):
            LOG.info(
                "Ignoring network-target share for stale job %s (current=%s height=%d)",
                job.job_id,
                current.job_id,
                job.height,
            )
            return False

        try:
            head = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getChainHead", {})
            tip_hash = str(head.get("block_hash", ""))
            tip_height = int(head.get("height", 0))
        except Exception as exc:
            LOG.warning("getChainHead failed before submitBlock: %s", exc)
            return False
        if not self._job_matches_live_tip(job, tip_hash, tip_height):
            LOG.info(
                "Ignoring network-target share for job %s: chain tip %s/%s is not job tip %s height %d",
                job.job_id,
                tip_hash[:16],
                tip_height,
                self._job_tip_hash(job)[:16],
                job.height,
            )
            await self.refresh_template(force_broadcast=True)
            return False

        try:
            res = await asyncio.to_thread(
                self.rpc.call,
                "tachyoncoin_submitBlock",
                {"template_id": job.template_id, "nonce": nonce},
            )
        except Exception as exc:
            LOG.warning("submitBlock rejected (likely stale): %s", exc)
            await self.refresh_template(force_broadcast=True)
            return False

        if not res.get("accepted"):
            LOG.warning("submitBlock did not accept job %s nonce=%s", job.job_id, nonce)
            await self.refresh_template(force_broadcast=True)
            return False

        bhash = res["block_hash"]
        bheight = int(res["height"])
        reward = int(res["coinbase"])
        self.ledger.record_block(bheight, bhash, reward, client.address, client.worker, now_ts)
        extended = bool(res.get("extended", True))
        if extended:
            LOG.info(
                "BLOCK FOUND! height=%d hash=%s reward=%s TCH finder=%s.%s",
                bheight,
                bhash[:16],
                format_tch(reward),
                client.address,
                client.worker,
            )
        else:
            LOG.info(
                "DAG SIDE BLOCK accepted height=%d hash=%s extended=false finder=%s.%s",
                bheight,
                bhash[:16],
                client.address,
                client.worker,
            )
        return True

    async def template_poll_loop(self):
        last_tip_hash = ""
        last_tpl_ts = 0.0
        while not self.stop_event.is_set():
            try:
                head = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getChainHead", {})
                tip_hash = str(head.get("block_hash", ""))
                now = time.time()
                if self.current_job is None or tip_hash != last_tip_hash or (now - last_tpl_ts) >= 25.0:
                    await self.refresh_template(force_broadcast=(tip_hash != last_tip_hash and last_tip_hash != ""))
                    last_tip_hash = tip_hash
                    last_tpl_ts = time.time()
            except Exception as exc:
                LOG.warning("head poll failed: %s", exc)
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=self.args.poll_interval)
            except asyncio.TimeoutError:
                pass

    async def payout_loop(self):
        min_payout_base = parse_tch(self.args.min_payout)
        while not self.stop_event.is_set():
            try:
                self.ledger.flush(force=True)
                await self._run_confirmations_and_payouts(min_payout_base)
            except Exception as exc:
                LOG.warning("payout_loop error: %s", exc)
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=self.args.payout_interval)
            except asyncio.TimeoutError:
                pass

    async def _run_confirmations_and_payouts(self, min_payout_base: int):
        head = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getChainHead", {})
        tip_h = int(head.get("height", 0))
        self.network_height = tip_h
        self._note_network_height(tip_h)
        now_ts = int(time.time())

        min_confirm_age = float(getattr(self.args, "min_confirm_age", 0.0) or 0.0)

        # 1. Confirm or orphan pending blocks
        for blk in self.ledger.pending_blocks():
            if tip_h < int(blk["height"]) + self.args.confirmations:
                continue
            if min_confirm_age > 0 and (now_ts - int(blk["created_ts"])) < min_confirm_age:
                continue
            try:
                onchain = await asyncio.to_thread(
                    self.rpc.call, "tachyoncoin_getBlockByHeight", {"height": int(blk["height"])}
                )
                if onchain.get("hash") == blk["block_hash"]:
                    credited = self.ledger.credit_block_pplns(
                        int(blk["id"]),
                        int(blk["created_ts"]),
                        int(blk["reward_base"]),
                        self.args.fee_pct,
                        self.args.pplns_window,
                        now_ts,
                    )
                    if credited:
                        LOG.info("Confirmed block %d (%s) and credited PPLNS shares", blk["height"], blk["block_hash"][:16])
                    continue

                dag_member = await self._block_in_dag(str(blk["block_hash"]))
                if dag_member is None:
                    LOG.warning(
                        "Leaving block %d (%s) pending: DAG membership RPC failed",
                        blk["height"],
                        blk["block_hash"][:16],
                    )
                    continue
                if dag_member:
                    credited = self.ledger.credit_block_pplns(
                        int(blk["id"]),
                        int(blk["created_ts"]),
                        int(blk["reward_base"]),
                        self.args.fee_pct,
                        self.args.pplns_window,
                        now_ts,
                    )
                    if credited:
                        self.ledger.mark_block_merged(int(blk["id"]), now_ts)
                        LOG.info(
                            "Merged DAG side block %d (%s); credited PPLNS and not counted as orphaned",
                            blk["height"],
                            blk["block_hash"][:16],
                        )
                else:
                    self.ledger.mark_block_orphaned(int(blk["id"]), now_ts)
                    LOG.info("Orphaned block %d (%s)", blk["height"], blk["block_hash"][:16])
            except Exception as exc:
                LOG.warning("Error verifying block %d: %s", blk["height"], exc)

        try:
            self.ledger.prune_old_shares(now_ts, keep_recent=max(5000, int(self.args.pplns_window) * 4))
        except Exception as exc:
            LOG.warning("share prune failed: %s", exc)

        # 2. Pay out balances >= min_payout_base
        if not self.args.pool_wallet or not os.path.exists(self.args.pool_wallet):
            return
        self._auto_reconcile_definite_pre_broadcast_inflight()
        await self._reconcile_in_flight_payouts()
        self._warn_in_flight_payouts()
        if self.args.dry_run_payouts:
            for row in self.ledger.payable_balances(min_payout_base):
                addr = row["address"]
                amt_base = int(row["pending_base"])
                if amt_base < min_payout_base:
                    continue
                LOG.info("[DRY-RUN PAYOUT] Would pay %s TCH to %s", format_tch(amt_base), addr)
            return
        # The wallet CLI signs with the confirmed account nonce. A still-pending
        # outgoing pool tx would make the next transfer reuse that nonce and fail
        # with "that nonce is already pending". Defer the whole cycle instead of
        # creating in_flight/failed rows, and send at most one payout per cycle.
        if await self._prior_pool_payout_pending():
            now = time.time()
            if now - getattr(self, "_last_payout_defer_log", 0.0) >= 60.0:
                self._last_payout_defer_log = now
                LOG.info(
                    "Deferring payouts: pool wallet still has an unconfirmed outgoing transaction"
                )
            return
        for row in self.ledger.payable_balances(min_payout_base):
            addr = row["address"]
            amt_base = int(row["pending_base"])
            if amt_base < min_payout_base:
                continue
            attempted = await self._pay_one(addr, amt_base, now_ts)
            if attempted:
                break

    def _auto_reconcile_definite_pre_broadcast_inflight(self):
        """Refund stuck in_flight rows only when the note is a definite pre-broadcast rejection."""
        now_ts = int(time.time())
        for row in self.ledger.in_flight_payouts():
            tx_hash = str(row["tx_hash"] or "").strip()
            note = str(row["note"] or "").strip()
            if tx_hash or not note:
                continue
            if not _definite_pre_broadcast_failure(1, note, ""):
                continue
            self.ledger.fail_payout_refund(
                int(row["id"]),
                now_ts,
                f"auto-reconciled pre-broadcast failure: {note}",
            )
            LOG.warning(
                "AUTO-RECONCILED: payout #%s to %s (%s TCH) refunded; recorded note is a definite "
                "pre-broadcast rejection: %s",
                row["id"],
                row["address"],
                format_tch(int(row["amount_base"])),
                note,
            )


    async def _reconcile_in_flight_payouts(self):
        """Settle unresolved 'in_flight' payouts from chain state instead of error strings.

        For each old enough in_flight row with a known signing nonce N:
          * pool wallet confirmed nonce <= N and no pending/conflict tx from it:
              nonce N was never used, so the transfer is not on chain and not waiting -> refund.
          * pool wallet confirmed nonce > N:
              find the tx that used nonce N. If it pays this row's address and amount, the
              payout landed -> mark sent. If a different tx used nonce N, this transfer can
              never be included (its nonce is spent) -> refund. If not found yet, keep scanning.
          * anything pending from the pool wallet, or any RPC error: leave it and retry later.
        Rows from before nonce anchoring (wallet_nonce NULL, e.g. payout #274) infer N from the
        previous sent payout's on-chain nonce + 1.
        """
        rows = self.ledger.in_flight_payouts()
        if not rows:
            return
        pool_addr = self._read_pool_wallet_address()
        if not pool_addr:
            return
        now = int(time.time())
        for row in rows:
            try:
                await self._reconcile_one_in_flight(row, pool_addr, now)
            except Exception as exc:
                LOG.warning("Reconcile of payout #%s deferred (will retry): %s", row["id"], exc)

    async def _reconcile_one_in_flight(self, row: sqlite3.Row, pool_addr: str, now: int):
        pid = int(row["id"])
        last_touch = max(int(row["ts"] or 0), int(row["updated_ts"] or 0))
        if now - last_touch < PAYOUT_RECONCILE_GRACE_SEC:
            return
        keys = row.keys()
        nonce = row["wallet_nonce"] if "wallet_nonce" in keys else None
        start_height = row["start_height"] if "start_height" in keys else None
        if nonce is None:
            inferred = await self._infer_legacy_anchor(row, pool_addr)
            if inferred is None:
                return
            nonce, start_height = inferred
        nonce = int(nonce)

        # Read pending BEFORE the account nonce: a tx that confirms between the two reads then
        # shows up as an advanced nonce (-> scan) instead of as "nonce unused, nothing pending".
        pending = await asyncio.to_thread(
            self.rpc.call, "tachyoncoin_getPendingTransactions", {"address": pool_addr, "limit": 50}
        )
        acct = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getAccount", {"address": pool_addr})
        confirmed = int(acct["nonce"])
        outgoing = [t for t in (pending or {}).get("txs") or [] if str(t.get("sender") or "") == pool_addr]
        if outgoing:
            # Something from the pool wallet is still waiting (possibly this transfer, possibly
            # while no blocks are being produced). Decide only once it is included or dropped.
            return

        if confirmed <= nonce:
            self.ledger.fail_payout_refund(
                pid, now,
                f"chain-reconciled: pool wallet nonce {confirmed} never passed {nonce}, nothing pending; refunded",
            )
            LOG.warning(
                "AUTO-RECONCILED: payout #%d to %s (%s TCH) refunded; pool wallet nonce is %d, transfer nonce %d "
                "was never included and nothing is pending",
                pid, row["address"], format_tch(int(row["amount_base"])), confirmed, nonce,
            )
            return

        found = await self._find_pool_tx_with_nonce(row, pool_addr, nonce, int(start_height or 0))
        if found is None:
            return  # scan incomplete; continue next pass
        tx, height = found
        if tx is False:
            LOG.warning(
                "RECONCILE NEEDED: payout #%d: pool wallet nonce passed %d but the tx using it was not found "
                "on the selected chain; left 'in_flight'", pid, nonce,
            )
            return
        same = (
            str(tx.get("receiver") or "") == str(row["address"])
            and str(tx.get("amount") or "") == str(int(row["amount_base"]))
        )
        if same:
            self.ledger.finish_payout_sent(pid, str(tx.get("hash") or "reconciled"), now)
            LOG.warning(
                "AUTO-RECONCILED: payout #%d to %s (%s TCH) was included in block %d (tx=%s); marked sent",
                pid, row["address"], format_tch(int(row["amount_base"])), height, str(tx.get("hash") or "")[:16],
            )
        else:
            self.ledger.fail_payout_refund(
                pid, now,
                f"chain-reconciled: nonce {nonce} was used by a different tx {str(tx.get('hash') or '')[:16]} in block {height}; refunded",
            )
            LOG.warning(
                "AUTO-RECONCILED: payout #%d to %s (%s TCH) refunded; nonce %d was spent by a different "
                "transaction, so this transfer can never confirm",
                pid, row["address"], format_tch(int(row["amount_base"])), nonce,
            )

    async def _infer_legacy_anchor(self, row: sqlite3.Row, pool_addr: str) -> Optional[Tuple[int, int]]:
        prev = self.ledger.sent_payout_before(int(row["id"]))
        if prev is None:
            return None
        txh = str(prev["tx_hash"] or "").strip().lower()
        if len(txh) != 64:
            return None
        st = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getTxStatus", {"hash": txh})
        if str((st or {}).get("state") or "") != "confirmed" or st.get("block_height") is None:
            return None
        bh = int(st["block_height"])
        blk = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getBlockByHeight", {"height": bh})
        for tx in (blk or {}).get("txs") or []:
            if str(tx.get("hash") or "").lower() == txh and str(tx.get("sender") or "") == pool_addr:
                return int(tx["nonce"]) + 1, bh
        return None

    async def _find_pool_tx_with_nonce(self, row: sqlite3.Row, pool_addr: str, nonce: int, start_height: int):
        """Scan selected-chain blocks forward. Returns (tx, height), (False, 0) if scanned to tip
        without finding it, or None if the per-pass budget ran out."""
        keys = row.keys()
        cursor = row["scan_height"] if "scan_height" in keys else None
        h = int(cursor) if cursor else max(0, int(start_height))
        tip = int(self.network_height or 0)
        budget = PAYOUT_SCAN_BLOCKS_PER_PASS
        while h <= tip and budget > 0:
            blk = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getBlockByHeight", {"height": h})
            for tx in (blk or {}).get("txs") or []:
                if str(tx.get("sender") or "") == pool_addr and int(tx.get("nonce", -1)) == nonce:
                    return tx, h
            h += 1
            budget -= 1
        if h > tip:
            # Re-check the account nonce is still past N is unnecessary; report not found.
            return False, 0
        self.ledger.set_payout_scan_height(int(row["id"]), h)
        return None

    def _read_pool_wallet_address(self) -> str:
        cached = str(getattr(self, "_pool_wallet_addr", "") or "")
        if cached:
            return cached
        try:
            with open(self.args.pool_wallet, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            addr = str(data.get("address") or "").strip()
        except Exception as exc:
            LOG.warning("cannot read pool wallet address from %s: %s", self.args.pool_wallet, exc)
            return ""
        if not addr:
            addr = str(getattr(self.args, "pool_address", "") or "").strip()
        if addr:
            self._pool_wallet_addr = addr
        return addr

    async def _prior_pool_payout_pending(self) -> bool:
        # Unresolved in_flight rows may already have been broadcast, so the next
        # transfer could collide on the same confirmed nonce.
        if self.ledger.in_flight_payouts():
            return True
        addr = self._read_pool_wallet_address()
        if not addr:
            LOG.warning("Deferring payouts: pool wallet address unavailable")
            return True
        last = self.ledger.last_sent_payout()
        if last is not None:
            txh = str(last["tx_hash"] or "").strip().lower()
            if len(txh) == 64 and all(c in "0123456789abcdef" for c in txh):
                try:
                    status = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getTxStatus", {"hash": txh})
                except Exception as exc:
                    LOG.warning("Deferring payouts: getTxStatus failed for %s: %s", txh[:16], exc)
                    return True
                state = str((status or {}).get("state") or "")
                if state in ("mempool", "conflicted"):
                    return True
        try:
            pending = await asyncio.to_thread(
                self.rpc.call,
                "tachyoncoin_getPendingTransactions",
                {"address": addr, "limit": 50},
            )
        except Exception as exc:
            LOG.warning("Deferring payouts: getPendingTransactions failed: %s", exc)
            return True
        for tx in (pending or {}).get("txs") or []:
            sender = str(tx.get("sender") or "")
            if sender == addr:
                return True
        return False

    def _warn_in_flight_payouts(self):
        rows = self.ledger.in_flight_payouts()
        if not rows:
            return
        now = time.time()
        if now - getattr(self, "_last_inflight_warn", 0.0) < 300.0:
            return
        self._last_inflight_warn = now
        for r in rows:
            LOG.warning(
                "RECONCILE NEEDED: payout #%s to %s (%s TCH) is still 'in_flight' since ts=%s%s. "
                "It is NOT retried and NOT refunded automatically; check the chain for the transfer, "
                "then mark it 'sent' or refund it manually.",
                r["id"], r["address"], format_tch(int(r["amount_base"])), r["ts"],
                (" note=" + r["note"]) if r["note"] else "",
            )

    async def _block_in_dag(self, block_hash: str) -> Optional[bool]:
        # getBlockByHash only returns the selected chain. getBlockGhostdag is an existing
        # node RPC that succeeds for any stored DAG block, including merged side blocks.
        # Return None on transport/RPC failure so a timeout cannot permanently orphan a
        # block that is still on the DAG.
        try:
            gd = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getBlockGhostdag", {"hash": block_hash})
        except Exception as exc:
            text = str(exc).lower()
            if "unknown block" in text:
                return False
            LOG.warning("getBlockGhostdag failed for %s: %s", block_hash[:16], exc)
            return None
        return str(gd.get("hash", "")) == block_hash

    async def _network_min_fee(self) -> Optional[int]:
        try:
            fees = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getFeeSchedule", {})
            fee = int(str(fees["min_fee"]))
            return fee if fee >= 0 else None
        except Exception as exc:
            LOG.warning("getFeeSchedule failed, skipping payouts this cycle: %s", exc)
            return None

    async def _pay_one(self, addr: str, amt_base: int, now_ts: int) -> bool:
        # The wallet CLI pays the network min_fee on top of --amount, out of the pool wallet.
        # Withhold that fee from the miner's payout so the pool wallet is debited exactly the
        # amount removed from pending_base (ledger stays in sync with the pool wallet).
        # Returns True if wallet_bin was invoked (success, refund, or unresolved).
        if await self._prior_pool_payout_pending():
            LOG.info("Skipping payout to %s: prior pool wallet transaction still pending", addr)
            return False
        fee_base = await self._network_min_fee()
        if fee_base is None:
            return False
        send_base = amt_base - fee_base
        if send_base <= 0:
            LOG.warning("Payout to %s skipped: %s TCH does not cover the network fee", addr, format_tch(amt_base))
            return False
        # Audit Medium #14: reserve funds BEFORE invoking wallet_bin, atomically.
        payout_id = self.ledger.begin_payout(now_ts, addr, amt_base, fee_base)
        if payout_id is None:
            return False
        # Record the confirmed pool-wallet nonce and height BEFORE wallet_bin runs. The wallet
        # signs with exactly this confirmed nonce, so afterwards the chain itself tells us
        # whether this transfer was included, replaced, or never made it, whatever went wrong.
        try:
            pool_addr = self._read_pool_wallet_address()
            if not pool_addr:
                raise RuntimeError("pool wallet address unavailable")
            acct = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getAccount", {"address": pool_addr})
            anchor_nonce = int(acct["nonce"])
            anchor_height = int(self.network_height or 0)
            self.ledger.set_payout_chain_anchor(payout_id, anchor_nonce, anchor_height)
        except Exception as exc:
            # Nothing has been signed or broadcast yet. Release the reservation and try next cycle.
            self.ledger.fail_payout_refund(payout_id, int(time.time()), f"nonce anchor unavailable before send: {exc}")
            LOG.warning("Payout #%d to %s not sent (refunded): cannot read pool wallet nonce: %s", payout_id, addr, exc)
            return False
        amt_tch = format_tch(send_base)
        cmd = [
            self.args.wallet_bin,
            "transfer",
            "--wallet",
            self.args.pool_wallet,
            "--rpc",
            self.args.rpc_url,
            "--to",
            addr,
            "--amount",
            amt_tch,
        ]
        try:
            proc = await asyncio.to_thread(
                subprocess.run, cmd, capture_output=True, text=True, timeout=30
            )
        except subprocess.TimeoutExpired:
            self.ledger.note_payout_unresolved(payout_id, int(time.time()), "wallet_bin timeout")
            LOG.warning(
                "RECONCILE NEEDED: payout #%d to %s (%s TCH) timed out; left 'in_flight' (not refunded, not retried)",
                payout_id, addr, amt_tch,
            )
            return True
        except OSError as exc:
            # The wallet binary could not be started, so nothing was broadcast.
            self.ledger.fail_payout_refund(payout_id, int(time.time()), f"wallet_bin not started: {exc}")
            LOG.warning("Payout #%d to %s failed before broadcast (refunded): %s", payout_id, addr, exc)
            return True
        except Exception as exc:
            self.ledger.note_payout_unresolved(payout_id, int(time.time()), f"unexpected error: {exc}")
            LOG.warning("RECONCILE NEEDED: payout #%d to %s errored (%s); left 'in_flight'", payout_id, addr, exc)
            return True

        if proc.returncode == 0:
            tx_hash = ""
            try:
                out = json.loads(proc.stdout)
                tx_hash = out.get("tx_hash", "") or out.get("hash", "")
            except Exception:
                tx_hash = proc.stdout.strip()[:64]
            self.ledger.finish_payout_sent(payout_id, tx_hash or "submitted", int(time.time()))
            LOG.info("PAID %s TCH to %s (tx=%s, fee withheld=%s TCH)", amt_tch, addr, tx_hash, format_tch(fee_base))
            await self.refresh_template(force_broadcast=True)
            return True

        err = (proc.stderr or "").strip()
        if _definite_pre_broadcast_failure(proc.returncode, err, proc.stdout or ""):
            self.ledger.fail_payout_refund(payout_id, int(time.time()), f"exit {proc.returncode}: {err}")
            LOG.warning("Payout #%d to %s (%s TCH) rejected before broadcast (refunded): %s", payout_id, addr, amt_tch, err)
        else:
            self.ledger.note_payout_unresolved(payout_id, int(time.time()), f"exit {proc.returncode}: {err}")
            LOG.warning(
                "RECONCILE NEEDED: payout #%d to %s (%s TCH) failed ambiguously (exit %d: %s); left 'in_flight'",
                payout_id, addr, amt_tch, proc.returncode, err,
            )
        return True

    def _note_network_height(self, height: int, now: Optional[float] = None) -> None:
        now = time.time() if now is None else float(now)
        height = int(height)
        samples = self._height_samples
        if samples and height < samples[-1][1]:
            samples.clear()
        if samples and height == samples[-1][1]:
            return
        samples.append((now, height))
        cutoff = now - HEIGHT_SAMPLE_WINDOW_SEC
        while len(samples) > 2 and samples[0][0] < cutoff:
            samples.popleft()

    def observed_block_interval(self) -> float:
        """Seconds per block observed recently (tip samples first, then pool-found blocks)."""
        samples = self._height_samples
        if len(samples) >= 2:
            dt = samples[-1][0] - samples[0][0]
            dh = samples[-1][1] - samples[0][1]
            if dt >= HEIGHT_SAMPLE_MIN_SPAN_SEC and dh > 0:
                return min(MAX_BLOCK_INTERVAL_SEC, max(0.05, dt / dh))
        est = self.ledger.recent_block_interval()
        if est:
            return min(MAX_BLOCK_INTERVAL_SEC, max(0.05, est))
        return DEFAULT_BLOCK_INTERVAL_SEC

    def _pending_splits(self, blocks: List[sqlite3.Row]) -> Dict[int, Dict[str, int]]:
        out: Dict[int, Dict[str, int]] = {}
        live_ids = set()
        for blk in blocks:
            bid = int(blk["id"])
            live_ids.add(bid)
            key = (
                int(blk["created_ts"]),
                int(blk["reward_base"]),
                float(self.args.fee_pct),
                int(self.args.pplns_window),
            )
            cached = self._pending_split_cache.get(bid)
            if cached is not None and cached[0] == key and (time.time() - cached[2]) < PENDING_SPLIT_RECHECK_SEC:
                out[bid] = cached[1]
                continue
            credits = self.ledger.estimate_block_pplns(
                int(blk["created_ts"]),
                int(blk["reward_base"]),
                float(self.args.fee_pct),
                int(self.args.pplns_window),
                str(blk["finder"]),
            )
            self._pending_split_cache[bid] = (key, credits, time.time())
            out[bid] = credits
        for bid in list(self._pending_split_cache.keys()):
            if bid not in live_ids:
                del self._pending_split_cache[bid]
        return out

    def pending_snapshot(self) -> dict:
        """Pending (immature) blocks with per-miner estimated PPLNS credits and countdowns."""
        now = time.time()
        with self._pending_lock:
            if self._pending_cache is not None and (now - self._pending_cache_ts) < PENDING_CACHE_TTL_SEC:
                return self._pending_cache
            blocks = self.ledger.pending_blocks()
            splits = self._pending_splits(blocks)
            tip = int(self.network_height or 0)
            required = max(0, int(self.args.confirmations))
            min_age = float(getattr(self.args, "min_confirm_age", 0.0) or 0.0)
            interval = self.observed_block_interval()
            items = []
            total = 0
            for blk in blocks:
                credits = splits.get(int(blk["id"]), {})
                height = int(blk["height"])
                created = int(blk["created_ts"])
                confs = max(0, tip - height) if tip > 0 else 0
                confs_left = max(0, required - confs)
                age = max(0.0, now - created)
                age_left = max(0.0, min_age - age)
                conf_left_sec = confs_left * interval
                remaining = max(age_left, conf_left_sec)
                net = sum(credits.values())
                total += net
                items.append(
                    {
                        "id": int(blk["id"]),
                        "height": height,
                        "hash": blk["block_hash"],
                        "found_at": created,
                        "confirmations": min(confs, required) if required else confs,
                        "confirmations_required": required,
                        "confirmations_remaining": confs_left,
                        "age_seconds": int(age),
                        "age_remaining_seconds": int(round(age_left)),
                        "seconds_remaining": int(round(remaining)),
                        "matures_at": int(round(now + remaining)),
                        "net_reward_base": net,
                        "credits": credits,
                    }
                )
            snap = {
                "timestamp": int(now),
                "network_height": tip,
                "confirmations_required": required,
                "min_confirm_age": min_age,
                "block_interval_sec": round(interval, 3),
                "blocks": items,
                "total_base": total,
            }
            self._pending_cache = snap
            self._pending_cache_ts = time.time()
            return snap

    @staticmethod
    def _public_pending_block(item: dict, amount: Optional[int] = None) -> dict:
        out = {
            "height": item["height"],
            "hash": item["hash"],
            "found_at": item["found_at"],
            "confirmations": item["confirmations"],
            "confirmations_required": item["confirmations_required"],
            "confirmations_remaining": item["confirmations_remaining"],
            "age_seconds": item["age_seconds"],
            "age_remaining_seconds": item["age_remaining_seconds"],
            "seconds_remaining": item["seconds_remaining"],
            "matures_at": item["matures_at"],
        }
        if amount is None:
            out["amount_base"] = str(item["net_reward_base"])
            out["amount_tch"] = format_tch(item["net_reward_base"])
        else:
            out["amount_base"] = str(amount)
            out["amount_tch"] = format_tch(amount)
        return out

    def pool_pending_payload(self) -> dict:
        snap = self.pending_snapshot()
        blocks = [self._public_pending_block(b) for b in snap["blocks"]]
        nxt = min(blocks, key=lambda b: b["seconds_remaining"]) if blocks else None
        return {
            "timestamp": snap["timestamp"],
            "network_height": snap["network_height"],
            "confirmations_required": snap["confirmations_required"],
            "min_confirm_age": snap["min_confirm_age"],
            "block_interval_sec": snap["block_interval_sec"],
            "pending_blocks": len(blocks),
            "pending_total_base": str(snap["total_base"]),
            "pending_total_tch": format_tch(snap["total_base"]),
            "next_maturity_seconds": nxt["seconds_remaining"] if nxt else None,
            "blocks": blocks,
        }

    def miner_pending_payload(self, address: str) -> dict:
        snap = self.pending_snapshot()
        blocks = []
        total = 0
        for item in snap["blocks"]:
            amt = int(item["credits"].get(address, 0))
            if amt <= 0:
                continue
            total += amt
            blocks.append(self._public_pending_block(item, amt))
        nxt = min(blocks, key=lambda b: b["seconds_remaining"]) if blocks else None
        last = max(blocks, key=lambda b: b["seconds_remaining"]) if blocks else None
        return {
            "timestamp": snap["timestamp"],
            "network_height": snap["network_height"],
            "confirmations_required": snap["confirmations_required"],
            "min_confirm_age": snap["min_confirm_age"],
            "block_interval_sec": snap["block_interval_sec"],
            "immature_base": str(total),
            "immature_tch": format_tch(total),
            "immature_blocks": len(blocks),
            "next_maturity_seconds": nxt["seconds_remaining"] if nxt else None,
            "all_mature_seconds": last["seconds_remaining"] if last else None,
            "pending": blocks,
        }

    def cached_stats_payload(self) -> dict:
        now = time.time()
        with self._stats_lock:
            if self._stats_cache is not None and (now - self._stats_cache_ts) < STATS_CACHE_TTL_SEC:
                return dict(self._stats_cache)
            payload = self.stats_payload()
            self._stats_cache = payload
            self._stats_cache_ts = time.time()
            return dict(payload)

    def stats_payload(self) -> dict:
        now = time.time()
        live_clients = [
            c
            for c in self.clients
            if c.authorized and (now - max(c.last_share_ts, c.last_activity)) <= WORKER_ACTIVE_SEC
        ]
        active_addrs = {c.address for c in live_clients}
        active_workers = len(live_clients)
        bcounts = self.ledger.block_counts()
        hashrate = round(self.ledger.estimate_hashrate(300), 2)
        last = self.ledger.last_block()
        host, _, port_s = str(self.args.public_stratum).partition(":")
        try:
            stratum_port = int(port_s) if port_s else int(self.args.stratum_port)
        except ValueError:
            stratum_port = int(self.args.stratum_port)
        payload = {
            "pool_name": "TachyonCoin Official Pool",
            "stratum_endpoint": self.args.public_stratum,
            "pow_algorithm": self.network_algo,
            "pool_hashrate_hps": hashrate,
            "active_miners": len(active_addrs),
            "active_workers": active_workers,
            "network_height": self.network_height,
            "network_bits": f"0x{self.network_bits:08x}" if self.network_bits else "0x00000000",
            "blocks_found": bcounts["total"],
            "blocks_confirmed": bcounts["confirmed"],
            "blocks_merged": bcounts.get("merged", 0),
            "blocks_pending": bcounts["pending"],
            "blocks_orphaned": bcounts["orphaned"],
            "fee_pct": self.args.fee_pct,
            "min_payout_tch": self.args.min_payout,
            "confirmations": self.args.confirmations,
            "min_confirm_age": float(getattr(self.args, "min_confirm_age", 0.0) or 0.0),
            "payout_scheme": "PPLNS",
            "timestamp": int(now),
            # MiningPoolStats / tracker aliases. Existing website keys above stay unchanged.
            "coin": "TCH",
            "algo": self.network_algo,
            "hashrate": hashrate,
            "workers": active_workers,
            "miners": len(active_addrs),
            "fee": self.args.fee_pct,
            "min_pay": self.args.min_payout,
            "height": self.network_height,
            "stratum_host": host or self.args.public_stratum,
            "stratum_port": stratum_port,
            "last_block": last["height"] if last else None,
            "last_block_time": last["timestamp"] if last else None,
        }
        try:
            pend = self.pool_pending_payload()
            payload["pending_total_base"] = pend["pending_total_base"]
            payload["pending_total_tch"] = pend["pending_total_tch"]
            payload["pending_next_maturity_seconds"] = pend["next_maturity_seconds"]
            payload["block_interval_sec"] = pend["block_interval_sec"]
        except Exception as exc:
            LOG.warning("pending summary failed: %s", exc)
        return payload

    async def handle_http_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not req_line:
                return
            if len(req_line) > MAX_HTTP_LINE:
                return
            parts = req_line.decode("utf-8", errors="replace").strip().split(" ")
            if len(parts) < 2:
                return
            method, raw_path = parts[0], parts[1]
            # Drain headers
            header_lines = 0
            while True:
                h = await asyncio.wait_for(reader.readline(), timeout=5.0)
                header_lines += 1
                if header_lines > MAX_HTTP_HEADER_LINES or (h and len(h) > MAX_HTTP_LINE):
                    return
                if not h or h in (b"\r\n", b"\n"):
                    break

            path = raw_path.split("?", 1)[0]
            if method == "OPTIONS":
                await self._send_http(writer, 204, b"", "text/plain")
                return
            if method != "GET":
                await self._send_http(writer, 405, b'{"error":"method not allowed"}', "application/json")
                return

            if path == "/api/pool/stats":
                body = json.dumps(self.cached_stats_payload()).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path == "/api/pool/blocks":
                body = json.dumps({"blocks": self.ledger.recent_blocks(50)}).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path == "/api/pool/pending":
                body = json.dumps(self.pool_pending_payload()).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path == "/api/pool/payouts":
                body = json.dumps({"payouts": self.ledger.recent_payouts(50)}).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path.startswith("/api/pool/miner/"):
                raw_addr = unquote(path[len("/api/pool/miner/") :].strip("/"))
                addr = normalize_miner_address(raw_addr)
                if not addr:
                    await self._send_http(writer, 400, b'{"error":"invalid tch1 or tchq1 address"}', "application/json")
                    return
                payload = self.ledger.miner_stats(addr)
                try:
                    payload.update(self.miner_pending_payload(addr))
                except Exception as exc:
                    LOG.warning("pending balance estimate failed: %s", exc)
                body = json.dumps(payload).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif self.args.static_dir:
                await self._serve_static(writer, path)
            else:
                await self._send_http(writer, 404, b'{"error":"not found"}', "application/json")
        except Exception as exc:
            LOG.debug("HTTP error: %s", exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_static(self, writer: asyncio.StreamWriter, path: str):
        root = Path(self.args.static_dir).resolve()
        rel = path.lstrip("/")
        if rel == "" or rel == "pool" or rel == "pool/":
            rel = "index.html"
        elif rel.startswith("pool/"):
            rel = rel[len("pool/") :]
        target = (root / rel).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            # Also check parent assets dir if provided
            if self.args.site_assets_dir and rel.startswith("assets/"):
                aroot = Path(self.args.site_assets_dir).resolve()
                atarget = (aroot / rel[len("assets/") :]).resolve()
                if atarget.is_relative_to(aroot) and atarget.is_file():
                    target = atarget
                else:
                    await self._send_http(writer, 404, b"Not found", "text/plain")
                    return
            else:
                await self._send_http(writer, 404, b"Not found", "text/plain")
                return
        ctype = "application/octet-stream"
        ext = target.suffix.lower()
        if ext == ".html":
            ctype = "text/html; charset=utf-8"
        elif ext == ".css":
            ctype = "text/css; charset=utf-8"
        elif ext == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif ext == ".png":
            ctype = "image/png"
        elif ext == ".jpg":
            ctype = "image/jpeg"
        elif ext == ".woff":
            ctype = "font/woff"
        elif ext == ".ico":
            ctype = "image/x-icon"
        await self._send_http(writer, 200, target.read_bytes(), ctype)

    async def _send_http(self, writer: asyncio.StreamWriter, status: int, body: bytes, content_type: str):
        reason = HTTPStatus(status).phrase
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Access-Control-Allow-Origin: *\r\n"
            f"Access-Control-Allow-Methods: GET, OPTIONS\r\n"
            f"Cache-Control: no-store\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")
        writer.write(headers + body)
        await writer.drain()

    async def run(self):
        stratum_srv = await asyncio.start_server(
            self.handle_stratum_client,
            self.args.stratum_host,
            self.args.stratum_port,
            limit=MAX_STRATUM_LINE,
        )
        http_srv = await asyncio.start_server(
            self.handle_http_client, self.args.api_host, self.args.api_port, limit=MAX_HTTP_LINE
        )
        LOG.info(
            "TachyonCoin Pool live | Stratum=%s:%d | API=http://%s:%d | RPC=%s",
            self.args.stratum_host,
            self.args.stratum_port,
            self.args.api_host,
            self.args.api_port,
            self.args.rpc_url,
        )
        self._auto_reconcile_definite_pre_broadcast_inflight()
        await self.refresh_template(force_broadcast=False)
        poll_task = asyncio.create_task(self.template_poll_loop())
        payout_task = asyncio.create_task(self.payout_loop())
        flush_task = asyncio.create_task(self.share_flush_loop())

        await self.stop_event.wait()
        poll_task.cancel()
        payout_task.cancel()
        flush_task.cancel()
        self.ledger.flush(force=True)
        stratum_srv.close()
        http_srv.close()
        await stratum_srv.wait_closed()
        await http_srv.wait_closed()

    async def share_flush_loop(self):
        while not self.stop_event.is_set():
            try:
                self.ledger.flush(force=False)
            except Exception as exc:
                LOG.warning("share flush failed: %s", exc)
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=SHARE_FLUSH_SEC)
            except asyncio.TimeoutError:
                pass


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="TachyonCoin RandomX/SHA-256d Stratum Pool Server")
    p.add_argument("--rpc-url", default="http://127.0.0.1:9732", help="Node JSON-RPC URL")
    p.add_argument("--rpc-token", default="", help="Optional node rpc_token")
    p.add_argument("--pool-address", default="", help="Pool coinbase tchq1... (or legacy tch1...) address")
    p.add_argument("--pool-wallet", default="", help="Path to pool wallet JSON for auto-payouts")
    p.add_argument("--wallet-bin", default="tachyoncoin-wallet")
    p.add_argument("--pow-lib", default="/usr/local/lib/libtachyon_pow.so")
    p.add_argument("--db", default="pool.sqlite3")
    p.add_argument("--stratum-host", default="0.0.0.0")
    p.add_argument("--stratum-port", type=int, default=3333)
    p.add_argument("--public-stratum", default="pool.tachyon-coin.com:3333")
    p.add_argument("--api-host", default="127.0.0.1")
    p.add_argument("--api-port", type=int, default=8090)
    p.add_argument("--share-diff-mult", type=float, default=4.0, help="Easiest share difficulty = network_diff / mult")
    p.add_argument(
        "--min-share-diff",
        type=float,
        default=DEFAULT_MIN_SHARE_DIFF,
        help="Minimum share difficulty. Default vardiff may rise above the live network difficulty.",
    )
    p.add_argument("--fee-pct", type=float, default=1.0)
    p.add_argument("--min-payout", type=float, default=1.0)
    p.add_argument(
        "--confirmations",
        type=int,
        default=600,
        help="Pool payout maturity in blocks. Separate from merchant payment confirmation guidance.",
    )
    p.add_argument(
        "--min-confirm-age",
        type=float,
        default=1800.0,
        help="Minimum seconds after a found block before confirmation/payout credit (DAG blocks are about 1s)",
    )
    p.add_argument("--pplns-window", type=int, default=1000)
    p.add_argument("--poll-interval", type=float, default=1.5)
    p.add_argument("--payout-interval", type=float, default=10.0)
    p.add_argument("--dry-run-payouts", action="store_true")
    p.add_argument("--static-dir", default="", help="Optional dashboard static dir to serve on API port")
    p.add_argument("--site-assets-dir", default="", help="Optional tachyon-coin.com assets dir for local preview")
    p.add_argument(
        "--max-connections-per-ip",
        type=int,
        default=DEFAULT_MAX_CONN_PER_IP,
        help="Maximum concurrent Stratum connections from one IP (0 disables; default 32)",
    )
    p.add_argument(
        "--limit-loopback-connections",
        action="store_true",
        help="Apply --max-connections-per-ip to loopback clients (off by default)",
    )
    return p.parse_args()


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    args = parse_args()
    srv = TachyonPoolServer(args)

    async def runner():
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, srv.stop_event.set)
        await srv.run()

    asyncio.run(runner())


if __name__ == "__main__":
    main()
