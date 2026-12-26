#!/usr/bin/env python3
"""
TachyonCoin RandomX / SHA-256d Stratum Pool Server.
Zero external Python dependencies (stdlib + sqlite3 + ctypes to libtachyon_pow.so).
"""

import argparse
import asyncio
import ctypes
import json
import logging
import os
import re
import signal
import sqlite3
import struct
import subprocess
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

LOG = logging.getLogger("tachyon_pool")
TCH_DECIMALS = 100_000_000
MAX_TARGET_256 = (1 << 256) - 1
ADDR_RE = re.compile(r"^tch1[a-z0-9]{20,90}$")
# Refresh the template timestamp on a long heartbeat. Same-tip jobs stay valid so a
# miner that is still hashing earlier work can submit a network-target share.
JOB_HEARTBEAT_SEC = 300.0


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


def target_difficulty(target_bytes: bytes) -> float:
    t = int.from_bytes(target_bytes, "big")
    if t <= 0:
        return 0.0
    # Expected hashes per share/block = 2^256 / (target + 1)
    return float(1 << 256) / float(t + 1)


# Errors that prove the transfer was never broadcast: local wallet/argument errors,
# failures while reading account/fee/head (before signing), or an explicit rejection
# by the node / mempool. Anything else (timeouts, resets, unknown errors) is ambiguous.
_PRE_BROADCAST_MARKERS = (
    "cannot read",
    "could not open",
    "no such file",
    "is required",
    "bad amount",
    "invalid address",
    "insufficient",
    "not enough",
    "fee too low",
    "fee is too low",
    "rejected",
    "nonce too",
    "bad nonce",
    "invalid signature",
    "duplicate",
    "already in",
    "mempool full",
    "connection refused",
    "unknown method",
)


def _definite_pre_broadcast_failure(returncode: int, stderr: str, stdout: str) -> bool:
    if returncode == 0:
        return False
    if returncode == 2:  # wallet CLI usage error: nothing was sent
        return True
    text = (stderr + "\n" + stdout).lower()
    if "timed out" in text or "timeout" in text or "reset by peer" in text or "broken pipe" in text:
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
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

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
        self.conn.commit()

    def record_invalid_share(self, ts: int, address: str):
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

    def record_block(self, height: int, block_hash: str, reward_base: int, finder: str, worker: str, ts: int):
        self.conn.execute(
            """
            INSERT OR IGNORE INTO blocks(height, block_hash, reward_base, finder, worker, status, created_ts)
            VALUES(?, ?, ?, ?, ?, 'pending', ?)
            """,
            (height, block_hash, reward_base, finder, worker, ts),
        )
        self.conn.commit()

    def pending_blocks(self) -> List[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM blocks WHERE status='pending' ORDER BY height ASC"))

    def credit_block_pplns(self, block_id: int, block_created_ts: int, reward_base: int, fee_pct: float, pplns_window: int, now_ts: int):
        net_reward = int(reward_base * (100.0 - fee_pct) / 100.0)
        rows = list(
            self.conn.execute(
                "SELECT address, weight FROM shares WHERE ts <= ? ORDER BY id DESC LIMIT ?",
                (block_created_ts + 2, pplns_window),
            )
        )
        if not rows:
            # Fallback: credit finder if shares table was somehow empty
            blk = self.conn.execute("SELECT finder FROM blocks WHERE id=?", (block_id,)).fetchone()
            if blk:
                rows = [{"address": blk["finder"], "weight": 1.0}]
        total_w = sum(float(r["weight"]) for r in rows)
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
                    self.conn.execute(
                        """
                        INSERT INTO balances(address, pending_base, paid_base)
                        VALUES(?, ?, 0)
                        ON CONFLICT(address) DO UPDATE SET pending_base=balances.pending_base + excluded.pending_base
                        """,
                        (addr, credit),
                    )
        self.conn.execute(
            "UPDATE blocks SET status='confirmed', confirmed_ts=? WHERE id=?",
            (now_ts, block_id),
        )
        self.conn.commit()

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
        span = max(10, min(window_sec, now - first_ts + 1))
        return total_hashes / float(span)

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
        rows = self.conn.execute("SELECT status, COUNT(*) AS c FROM blocks GROUP BY status").fetchall()
        out = {"pending": 0, "confirmed": 0, "merged": 0, "orphaned": 0, "total": 0}
        for r in rows:
            out[r["status"]] = int(r["c"])
            out["total"] += int(r["c"])
        return out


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
    share_mult_override: Optional[float] = None
    last_activity: float = field(default_factory=time.time)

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

    def _build_job_from_template(self, tpl: dict) -> ActiveJob:
        self.job_seq += 1
        job_id = f"{self.job_seq:08x}"
        net_target = bytes.fromhex(tpl["target_hex"])
        net_int = int.from_bytes(net_target, "big")
        share_int = int(net_int * self.args.share_diff_mult)
        share_target = clamp_target(share_int)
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
            while len(self.job_order) > 32:
                old_id = self.job_order.popleft()
                self.jobs.pop(old_id, None)
            self.current_job = job

            LOG.info(
                "New job %s | height=%d | algo=%s | bits=0x%08x | clients=%d",
                job.job_id,
                job.height,
                job.pow_algorithm,
                job.bits,
                len(self.clients),
            )
            await self.broadcast_job(job)

    def _notify_payload(self, job: ActiveJob) -> dict:
        return {
            "id": None,
            "method": "mining.notify",
            "params": [
                job.job_id,
                job.header_bytes.hex(),
                job.nonce_offset,
                job.pow_algorithm,
                job.rx_seed_hex,
                job.share_target.hex(),
                job.network_target.hex(),
                job.height,
                True,
            ],
        }

    async def broadcast_job(self, job: ActiveJob):
        payload = self._notify_payload(job)
        dead = []
        for c in list(self.clients):
            if not c.authorized:
                continue
            try:
                await c.send_json(payload)
            except Exception:
                dead.append(c)
        for c in dead:
            self.clients.discard(c)

    async def handle_stratum_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer_info = writer.get_extra_info("peername")
        peer = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
        client = StratumClient(reader=reader, writer=writer, peer=peer)
        self.clients.add(client)
        LOG.info("Stratum client connected: %s", peer)
        try:
            while not self.stop_event.is_set():
                line = await reader.readline()
                if not line:
                    break
                client.last_activity = time.time()
                try:
                    msg = json.loads(line.decode("utf-8").strip())
                except Exception:
                    await client.send_json({"id": None, "result": None, "error": [-32700, "invalid json"]})
                    continue

                req_id = msg.get("id")
                method = msg.get("method", "")
                params = msg.get("params") or []

                if method == "mining.subscribe":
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
                    if not ADDR_RE.match(addr):
                        await client.send_json({"id": req_id, "result": False, "error": [-32004, "invalid tch1 address"]})
                        continue
                    client.authorized = True
                    client.address = addr
                    client.worker = worker
                    self.ledger.touch_miner(addr, int(time.time()))
                    await client.send_json({"id": req_id, "result": True, "error": None})
                    if self.current_job:
                        await client.send_json(self._notify_payload(self.current_job))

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
                    if job is None:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32001, "stale or unknown job"]})
                        continue

                    # Audit High #5: check AND reserve the nonce synchronously (no await in
                    # between) so concurrent submissions of the same (job_id, nonce) from
                    # several connections cannot all pass the duplicate check.
                    if nonce in job.seen_nonces:
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32002, "duplicate share"]})
                        continue
                    job.seen_nonces.add(nonce)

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

                    if not self.pow.meets_target(h, job.share_target):
                        self.ledger.record_invalid_share(int(time.time()), client.address)
                        await client.send_json({"id": req_id, "result": False, "error": [-32003, "low difficulty share"]})
                        continue

                    job.seen_nonces.add(nonce)
                    now_ts = int(time.time())
                    weight = target_difficulty(job.share_target)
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
                else:
                    await client.send_json({"id": req_id, "result": None, "error": [-32601, f"unknown method {method}"]})
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            LOG.debug("Stratum client %s closed: %s", peer, exc)
        finally:
            self.clients.discard(client)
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
        if current is not None and (job.prev_hash != current.prev_hash or job.height != current.height):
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
        now_ts = int(time.time())

        # 1. Confirm or orphan pending blocks
        for blk in self.ledger.pending_blocks():
            if tip_h < int(blk["height"]) + self.args.confirmations:
                continue
            try:
                onchain = await asyncio.to_thread(
                    self.rpc.call, "tachyoncoin_getBlockByHeight", {"height": int(blk["height"])}
                )
                if onchain.get("hash") == blk["block_hash"]:
                    self.ledger.credit_block_pplns(
                        int(blk["id"]),
                        int(blk["created_ts"]),
                        int(blk["reward_base"]),
                        self.args.fee_pct,
                        self.args.pplns_window,
                        now_ts,
                    )
                    LOG.info("Confirmed block %d (%s) and credited PPLNS shares", blk["height"], blk["block_hash"][:16])
                    continue

                dag_member = await self._block_in_dag(str(blk["block_hash"]))
                if dag_member:
                    self.ledger.credit_block_pplns(
                        int(blk["id"]),
                        int(blk["created_ts"]),
                        int(blk["reward_base"]),
                        self.args.fee_pct,
                        self.args.pplns_window,
                        now_ts,
                    )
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

        # 2. Pay out balances >= min_payout_base
        if not self.args.pool_wallet or not os.path.exists(self.args.pool_wallet):
            return
        self._warn_in_flight_payouts()
        for row in self.ledger.payable_balances(min_payout_base):
            addr = row["address"]
            amt_base = int(row["pending_base"])
            if amt_base < min_payout_base:
                continue
            if self.args.dry_run_payouts:
                LOG.info("[DRY-RUN PAYOUT] Would pay %s TCH to %s", format_tch(amt_base), addr)
                continue
            await self._pay_one(addr, amt_base, now_ts)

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

    async def _block_in_dag(self, block_hash: str) -> bool:
        # getBlockByHash only returns the selected chain. getBlockGhostdag is an existing
        # node RPC that succeeds for any stored DAG block, including merged side blocks.
        try:
            gd = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getBlockGhostdag", {"hash": block_hash})
        except Exception:
            return False
        return str(gd.get("hash", "")) == block_hash

    async def _network_min_fee(self) -> Optional[int]:
        try:
            fees = await asyncio.to_thread(self.rpc.call, "tachyoncoin_getFeeSchedule", {})
            fee = int(str(fees["min_fee"]))
            return fee if fee >= 0 else None
        except Exception as exc:
            LOG.warning("getFeeSchedule failed, skipping payouts this cycle: %s", exc)
            return None

    async def _pay_one(self, addr: str, amt_base: int, now_ts: int):
        # The wallet CLI pays the network min_fee on top of --amount, out of the pool wallet.
        # Withhold that fee from the miner's payout so the pool wallet is debited exactly the
        # amount removed from pending_base (ledger stays in sync with the pool wallet).
        fee_base = await self._network_min_fee()
        if fee_base is None:
            return
        send_base = amt_base - fee_base
        if send_base <= 0:
            LOG.warning("Payout to %s skipped: %s TCH does not cover the network fee", addr, format_tch(amt_base))
            return
        # Audit Medium #14: reserve funds BEFORE invoking wallet_bin, atomically.
        payout_id = self.ledger.begin_payout(now_ts, addr, amt_base, fee_base)
        if payout_id is None:
            return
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
            return
        except OSError as exc:
            # The wallet binary could not be started, so nothing was broadcast.
            self.ledger.fail_payout_refund(payout_id, int(time.time()), f"wallet_bin not started: {exc}")
            LOG.warning("Payout #%d to %s failed before broadcast (refunded): %s", payout_id, addr, exc)
            return
        except Exception as exc:
            self.ledger.note_payout_unresolved(payout_id, int(time.time()), f"unexpected error: {exc}")
            LOG.warning("RECONCILE NEEDED: payout #%d to %s errored (%s); left 'in_flight'", payout_id, addr, exc)
            return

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
            return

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

    def stats_payload(self) -> dict:
        active_addrs = {c.address for c in self.clients if c.authorized}
        active_workers = sum(1 for c in self.clients if c.authorized)
        bcounts = self.ledger.block_counts()
        return {
            "pool_name": "TachyonCoin Official Pool",
            "stratum_endpoint": self.args.public_stratum,
            "pow_algorithm": self.network_algo,
            "pool_hashrate_hps": round(self.ledger.estimate_hashrate(300), 2),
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
            "payout_scheme": "PPLNS",
            "timestamp": int(time.time()),
        }

    async def handle_http_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not req_line:
                return
            parts = req_line.decode("utf-8", errors="replace").strip().split(" ")
            if len(parts) < 2:
                return
            method, raw_path = parts[0], parts[1]
            # Drain headers
            while True:
                h = await asyncio.wait_for(reader.readline(), timeout=5.0)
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
                body = json.dumps(self.stats_payload()).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path == "/api/pool/blocks":
                body = json.dumps({"blocks": self.ledger.recent_blocks(50)}).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path == "/api/pool/payouts":
                body = json.dumps({"payouts": self.ledger.recent_payouts(50)}).encode("utf-8")
                await self._send_http(writer, 200, body, "application/json")
            elif path.startswith("/api/pool/miner/"):
                addr = path[len("/api/pool/miner/") :].strip("/")
                if not ADDR_RE.match(addr):
                    await self._send_http(writer, 400, b'{"error":"invalid tch1 address"}', "application/json")
                    return
                body = json.dumps(self.ledger.miner_stats(addr)).encode("utf-8")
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
            self.handle_stratum_client, self.args.stratum_host, self.args.stratum_port
        )
        http_srv = await asyncio.start_server(
            self.handle_http_client, self.args.api_host, self.args.api_port
        )
        LOG.info(
            "TachyonCoin Pool live | Stratum=%s:%d | API=http://%s:%d | RPC=%s",
            self.args.stratum_host,
            self.args.stratum_port,
            self.args.api_host,
            self.args.api_port,
            self.args.rpc_url,
        )
        await self.refresh_template(force_broadcast=False)
        poll_task = asyncio.create_task(self.template_poll_loop())
        payout_task = asyncio.create_task(self.payout_loop())

        await self.stop_event.wait()
        poll_task.cancel()
        payout_task.cancel()
        stratum_srv.close()
        http_srv.close()
        await stratum_srv.wait_closed()
        await http_srv.wait_closed()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="TachyonCoin RandomX/SHA-256d Stratum Pool Server")
    p.add_argument("--rpc-url", default="http://127.0.0.1:9732", help="Node JSON-RPC URL")
    p.add_argument("--rpc-token", default="", help="Optional node rpc_token")
    p.add_argument("--pool-address", default="", help="Pool coinbase tch1... address")
    p.add_argument("--pool-wallet", default="", help="Path to pool wallet JSON for auto-payouts")
    p.add_argument("--wallet-bin", default="tachyoncoin-wallet")
    p.add_argument("--pow-lib", default="/usr/local/lib/libtachyon_pow.so")
    p.add_argument("--db", default="pool.sqlite3")
    p.add_argument("--stratum-host", default="0.0.0.0")
    p.add_argument("--stratum-port", type=int, default=3333)
    p.add_argument("--public-stratum", default="pool.tachyon-coin.com:3333")
    p.add_argument("--api-host", default="127.0.0.1")
    p.add_argument("--api-port", type=int, default=8090)
    p.add_argument("--share-diff-mult", type=float, default=4.0, help="Share target = network_target * mult (clamped)")
    p.add_argument("--fee-pct", type=float, default=1.0)
    p.add_argument("--min-payout", type=float, default=1.0)
    p.add_argument("--confirmations", type=int, default=6)
    p.add_argument("--pplns-window", type=int, default=1000)
    p.add_argument("--poll-interval", type=float, default=1.5)
    p.add_argument("--payout-interval", type=float, default=10.0)
    p.add_argument("--dry-run-payouts", action="store_true")
    p.add_argument("--static-dir", default="", help="Optional dashboard static dir to serve on API port")
    p.add_argument("--site-assets-dir", default="", help="Optional tachyon-coin.com assets dir for local preview")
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
