#!/usr/bin/env python3
"""Targeted pool tests for stale jobs, serialized template refresh, and DAG accounting."""

import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Optional
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tachyon_pool  # noqa: E402

EXAMPLE_TCH1 = "tch139704244c161bdb256beba1b9ddebb79b571538f74c3fb89967cbb520b46b22d82f599e1"
EXAMPLE_TCHQ1 = "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6"


def _classic_address(seed: bytes) -> str:
    raw = hashlib.sha256(seed).digest()
    while not tachyon_pool._ed25519_on_curve(raw):
        raw = hashlib.sha256(raw).digest()
    checksum = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    return "tch1" + raw.hex() + checksum.hex()


def _pq_address(seed: bytes) -> str:
    raw = hashlib.sha256(seed).digest()
    while tachyon_pool._ed25519_on_curve(raw):
        raw = hashlib.sha256(raw).digest()
    checksum = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    return "tchq1" + raw.hex() + checksum.hex()


MINER = _classic_address(b"miner-a")
MINER_B = _classic_address(b"miner-b")
POOL_ADDR = _classic_address(b"pool-addr")
PQ_MINER = _pq_address(b"pq-miner")
PAYOUT_TX = "ab" * 32
PARENT_A = "aa" * 32
PARENT_B = "bb" * 32
TIP_A = "11" * 32
TIP_B = "22" * 32
SIDE_HASH = "33" * 32
SELECTED_HASH = "44" * 32
ORPHAN_HASH = "55" * 32


def _template(
    height: int,
    prev_hash: str,
    template_id: str,
    tx_count: int = 0,
    chain_tip_hash: Optional[str] = None,
) -> dict:
    tpl = {
        "template_id": template_id,
        "height": height,
        "prev_hash": prev_hash,
        "bits": 0x207FFFFF,
        "target_hex": "ff" * 32,
        "pow_algorithm": "sha256d",
        "randomx_seed_hex": "",
        "header_hex": "00" * 184,
        "nonce_offset": 180,
        "reward_base": "5000000000",
        "tx_count": tx_count,
    }
    if chain_tip_hash is not None:
        tpl["chain_tip_hash"] = chain_tip_hash
        tpl["tip_hash"] = chain_tip_hash
    return tpl


class FakePow:
    def __init__(self, lib_path: str = ""):
        self.lib_path = lib_path
        self.hash_calls = 0
        self.hash_delay = 0.0

    def compute_hash(self, header: bytes, is_randomx: bool, rx_seed: Optional[bytes]) -> bytes:
        self.hash_calls += 1
        if self.hash_delay:
            time.sleep(self.hash_delay)
        return b"\x00" * 32

    def meets_target(self, hash32: bytes, target32: bytes) -> bool:
        return True


class FakeRpc:
    def __init__(self):
        self.calls = []
        self.templates = []
        self.template_delay = {}
        self.heads = {"block_hash": PARENT_A, "height": 10, "dag_active": True}
        self.by_height = {}
        self.ghostdag = {}
        self.fee_schedule = {"min_fee": "1000"}
        self.tx_status = {}
        self.pending_txs = []
        self.account_nonce = 0
        self.submit_result = {
            "accepted": True,
            "extended": True,
            "block_hash": TIP_B,
            "height": 11,
            "coinbase": "5000000000",
        }

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 15.0) -> dict:
        params = dict(params or {})
        self.calls.append((method, params))
        if method == "tachyoncoin_getBlockTemplate":
            if not self.templates:
                raise RuntimeError("no template queued")
            tpl = self.templates.pop(0)
            delay = self.template_delay.get(tpl["template_id"], 0.0)
            if delay:
                time.sleep(delay)
            return dict(tpl)
        if method == "tachyoncoin_getChainHead":
            return dict(self.heads)
        if method == "tachyoncoin_submitBlock":
            return dict(self.submit_result)
        if method == "tachyoncoin_getBlockByHeight":
            height = int(params["height"])
            if height not in self.by_height:
                raise RuntimeError("no block at height")
            return dict(self.by_height[height])
        if method == "tachyoncoin_getBlockGhostdag":
            h = params.get("hash", "")
            if h not in self.ghostdag:
                raise RuntimeError("unknown block")
            return dict(self.ghostdag[h])
        if method == "tachyoncoin_getFeeSchedule":
            return dict(self.fee_schedule)
        if method == "tachyoncoin_getTxStatus":
            h = str(params.get("hash", "")).lower()
            if h in self.tx_status:
                return dict(self.tx_status[h])
            return {"hash": h, "state": "unknown"}
        if method == "tachyoncoin_getAccount":
            return {"address": params.get("address", ""), "nonce": self.account_nonce, "balance": "0"}
        if method == "tachyoncoin_getPendingTransactions":
            addr = params.get("address", "")
            txs = [dict(tx) for tx in self.pending_txs if tx.get("sender") == addr or tx.get("receiver") == addr]
            return {"address": addr, "count": len(txs), "txs": txs, "tip_height": 10}
        raise RuntimeError(f"unexpected method {method}")

    def methods(self):
        return [m for m, _ in self.calls]


class FakeClient:
    def __init__(self):
        self.authorized = True
        self.address = MINER
        self.worker = "rig1"
        self.sent = []

    async def send_json(self, obj: dict):
        self.sent.append(obj)


def _args(db_path: str) -> argparse.Namespace:
    return argparse.Namespace(
        rpc_url="http://127.0.0.1:9",
        rpc_token="",
        pool_address="",
        pool_wallet="",
        wallet_bin="tachyoncoin-wallet",
        pow_lib="/unused/libtachyon_pow.so",
        db=db_path,
        stratum_host="127.0.0.1",
        stratum_port=0,
        public_stratum="pool.test:3333",
        api_host="127.0.0.1",
        api_port=0,
        share_diff_mult=4.0,
        min_share_diff=16.0,
        fee_pct=1.0,
        min_payout=1.0,
        confirmations=1,
        min_confirm_age=0.0,
        pplns_window=1000,
        poll_interval=1.5,
        payout_interval=10.0,
        dry_run_payouts=True,
        static_dir="",
        site_assets_dir="",
        max_connections_per_ip=32,
        limit_loopback_connections=False,
    )


class PoolTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "pool.sqlite3")
        self.pow_patch = patch.object(tachyon_pool, "PowVerifier", FakePow)
        self.pow_patch.start()
        self.server = tachyon_pool.TachyonPoolServer(_args(self.db))
        self.rpc = FakeRpc()
        self.server.rpc = self.rpc

    def tearDown(self):
        self.pow_patch.stop()
        self.server.ledger.conn.close()
        self.tmp.cleanup()

    def _install_job(
        self,
        job_id: str,
        template_id: str,
        height: int,
        prev_hash: str,
        chain_tip_hash: Optional[str] = None,
    ) -> tachyon_pool.ActiveJob:
        job = self.server._build_job_from_template(
            _template(height, prev_hash, template_id, chain_tip_hash=chain_tip_hash)
        )
        job.job_id = job_id
        self.server.jobs[job_id] = job
        self.server.job_order.append(job_id)
        return job


class StaleJobSubmitTests(PoolTestCase):
    async def test_stale_job_network_share_does_not_call_submit_block(self):
        stale = self._install_job("00000001", "tpl-old", 11, PARENT_A)
        current = self._install_job("00000002", "tpl-new", 12, PARENT_B)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": PARENT_B, "height": 11, "dag_active": True}

        accepted = await self.server._submit_network_block(stale, 7, FakeClient(), int(time.time()))
        self.assertFalse(accepted)
        self.assertNotIn("tachyoncoin_submitBlock", self.rpc.methods())

    async def test_current_job_matching_live_tip_submits_block(self):
        current = self._install_job("00000002", "tpl-new", 11, PARENT_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": PARENT_A, "height": 10, "dag_active": True}

        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        self.assertIn("tachyoncoin_submitBlock", self.rpc.methods())
        pending = self.server.ledger.pending_blocks()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["block_hash"], TIP_B)

    async def test_current_job_with_stale_parent_does_not_submit(self):
        current = self._install_job("00000002", "tpl-new", 11, PARENT_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": PARENT_B, "height": 11, "dag_active": True}
        self.rpc.templates = [_template(12, PARENT_B, "tpl-refresh")]

        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertFalse(accepted)
        self.assertNotIn("tachyoncoin_submitBlock", self.rpc.methods())

    async def test_dag_job_submits_when_prev_hash_differs_from_chain_tip(self):
        current = self._install_job("00000002", "tpl-dag", 11, PARENT_A, chain_tip_hash=TIP_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": TIP_A, "height": 10, "dag_active": True}

        self.assertNotEqual(current.prev_hash, current.chain_tip_hash)
        self.assertEqual(self.rpc.heads["block_hash"], current.chain_tip_hash)
        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        self.assertIn("tachyoncoin_submitBlock", self.rpc.methods())
        pending = self.server.ledger.pending_blocks()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["block_hash"], TIP_B)

    async def test_dag_job_submits_when_template_height_is_ahead_of_virtual_tip(self):
        # Selected parent can be taller than the virtual tip, so the template height is
        # not always getChainHead.height + 1.
        current = self._install_job("00000002", "tpl-dag-tall", 13, PARENT_A, chain_tip_hash=TIP_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": TIP_A, "height": 10, "dag_active": True}

        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        self.assertIn("tachyoncoin_submitBlock", self.rpc.methods())

    async def test_dag_job_rejects_after_chain_tip_advances(self):
        current = self._install_job("00000002", "tpl-dag", 11, PARENT_A, chain_tip_hash=TIP_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": TIP_B, "height": 11, "dag_active": True}
        self.rpc.templates = [_template(12, PARENT_B, "tpl-refresh", chain_tip_hash=TIP_B)]

        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertFalse(accepted)
        self.assertNotIn("tachyoncoin_submitBlock", self.rpc.methods())
        self.assertEqual(self.rpc.methods().count("tachyoncoin_getBlockTemplate"), 1)

    async def test_older_node_without_chain_tip_hash_falls_back_to_prev_hash(self):
        current = self._install_job("00000002", "tpl-legacy", 11, PARENT_A)
        self.server.current_job = current
        self.assertEqual(current.chain_tip_hash, PARENT_A)
        self.rpc.heads = {"block_hash": PARENT_A, "height": 10, "dag_active": False}

        accepted = await self.server._submit_network_block(current, 9, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        self.assertIn("tachyoncoin_submitBlock", self.rpc.methods())

    async def test_same_tip_earlier_job_submits_with_its_own_template(self):
        earlier = self._install_job("000000fe", "tpl-earlier", 11, PARENT_A, chain_tip_hash=TIP_A)
        current = self._install_job("0000011d", "tpl-current", 11, PARENT_A, chain_tip_hash=TIP_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": TIP_A, "height": 10, "dag_active": True}

        accepted = await self.server._submit_network_block(earlier, 9, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        submit_calls = [params for method, params in self.rpc.calls if method == "tachyoncoin_submitBlock"]
        self.assertEqual(len(submit_calls), 1)
        self.assertEqual(submit_calls[0]["template_id"], "tpl-earlier")
        self.assertEqual(submit_calls[0]["nonce"], 9)

    async def test_same_tip_earlier_job_rejected_after_chain_tip_advances(self):
        earlier = self._install_job("000000fe", "tpl-earlier", 11, PARENT_A, chain_tip_hash=TIP_A)
        current = self._install_job("0000011d", "tpl-current", 12, PARENT_B, chain_tip_hash=TIP_B)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": TIP_B, "height": 11, "dag_active": True}

        accepted = await self.server._submit_network_block(earlier, 9, FakeClient(), int(time.time()))
        self.assertFalse(accepted)
        self.assertNotIn("tachyoncoin_submitBlock", self.rpc.methods())


class RefreshSerializationTests(PoolTestCase):
    async def test_slow_older_template_cannot_overwrite_newer_job(self):
        old_tpl = _template(11, PARENT_A, "tpl-old")
        new_tpl = _template(12, PARENT_B, "tpl-new")
        self.rpc.templates = [old_tpl, new_tpl]
        self.rpc.template_delay["tpl-old"] = 0.25

        first = asyncio.create_task(self.server.refresh_template(force_broadcast=True))
        await asyncio.sleep(0.05)
        second = asyncio.create_task(self.server.refresh_template(force_broadcast=True))
        await asyncio.gather(first, second)

        self.assertIsNotNone(self.server.current_job)
        self.assertEqual(self.server.current_job.template_id, "tpl-new")
        self.assertEqual(self.server.current_job.height, 12)
        self.assertEqual(self.server.current_job.prev_hash, PARENT_B)

    async def test_unchanged_tip_does_not_rotate_job_after_20_seconds(self):
        first = _template(11, PARENT_A, "tpl-live", chain_tip_hash=TIP_A)
        self.rpc.templates = [first]
        await self.server.refresh_template(force_broadcast=True)
        self.assertIsNotNone(self.server.current_job)
        job_id = self.server.current_job.job_id
        template_id = self.server.current_job.template_id
        self.server.current_job.created_ts = time.time() - 21.0

        self.rpc.templates = [_template(11, PARENT_A, "tpl-live-again", chain_tip_hash=TIP_A)]
        await self.server.refresh_template(force_broadcast=False)

        self.assertEqual(self.server.current_job.job_id, job_id)
        self.assertEqual(self.server.current_job.template_id, template_id)
        self.assertEqual(self.server.current_job.height, 11)
        self.assertEqual(len(self.server.jobs), 1)

    async def test_heartbeat_refresh_keeps_earlier_same_tip_job_submittable(self):
        self.rpc.templates = [_template(11, PARENT_A, "tpl-old", chain_tip_hash=TIP_A)]
        await self.server.refresh_template(force_broadcast=True)
        earlier = self.server.current_job
        earlier.created_ts = time.time() - (tachyon_pool.JOB_HEARTBEAT_SEC + 1.0)

        self.rpc.templates = [_template(11, PARENT_A, "tpl-fresh", chain_tip_hash=TIP_A)]
        await self.server.refresh_template(force_broadcast=False)
        self.assertNotEqual(self.server.current_job.job_id, earlier.job_id)
        self.assertEqual(self.server.current_job.template_id, "tpl-fresh")
        self.assertIn(earlier.job_id, self.server.jobs)

        self.rpc.heads = {"block_hash": TIP_A, "height": 10, "dag_active": True}
        accepted = await self.server._submit_network_block(earlier, 11, FakeClient(), int(time.time()))
        self.assertTrue(accepted)
        submit_calls = [params for method, params in self.rpc.calls if method == "tachyoncoin_submitBlock"]
        self.assertEqual(submit_calls[-1]["template_id"], "tpl-old")


class OrphanAccountingTests(PoolTestCase):
    async def test_merged_dag_side_block_is_not_orphaned(self):
        self.server.ledger.record_block(10, SIDE_HASH, 5000000000, MINER, "rig1", int(time.time()) - 30)
        self.rpc.heads = {"block_hash": TIP_B, "height": 12, "dag_active": True}
        self.rpc.by_height[10] = {"hash": SELECTED_HASH, "height": 10}
        self.rpc.ghostdag[SIDE_HASH] = {"hash": SIDE_HASH, "selected_parent": PARENT_A}

        await self.server._run_confirmations_and_payouts(10**18)
        counts = self.server.ledger.block_counts()
        self.assertEqual(counts["orphaned"], 0)
        self.assertEqual(counts["merged"], 1)
        self.assertEqual(counts["confirmed"], 0)
        row = self.server.ledger.conn.execute("SELECT status FROM blocks WHERE block_hash=?", (SIDE_HASH,)).fetchone()
        self.assertEqual(row["status"], "merged")
        self.assertIn("tachyoncoin_getBlockGhostdag", self.rpc.methods())

    async def test_missing_block_is_orphaned(self):
        self.server.ledger.record_block(10, ORPHAN_HASH, 5000000000, MINER, "rig1", int(time.time()) - 30)
        self.rpc.heads = {"block_hash": TIP_B, "height": 12, "dag_active": True}
        self.rpc.by_height[10] = {"hash": SELECTED_HASH, "height": 10}

        await self.server._run_confirmations_and_payouts(10**18)
        counts = self.server.ledger.block_counts()
        self.assertEqual(counts["orphaned"], 1)
        self.assertEqual(counts["merged"], 0)
        row = self.server.ledger.conn.execute("SELECT status FROM blocks WHERE block_hash=?", (ORPHAN_HASH,)).fetchone()
        self.assertEqual(row["status"], "orphaned")

    async def test_selected_chain_block_is_confirmed(self):
        self.server.ledger.record_block(10, SELECTED_HASH, 5000000000, MINER, "rig1", int(time.time()) - 30)
        self.rpc.heads = {"block_hash": TIP_B, "height": 12, "dag_active": True}
        self.rpc.by_height[10] = {"hash": SELECTED_HASH, "height": 10}

        await self.server._run_confirmations_and_payouts(10**18)
        counts = self.server.ledger.block_counts()
        self.assertEqual(counts["confirmed"], 1)
        self.assertEqual(counts["orphaned"], 0)
        self.assertEqual(counts["merged"], 0)


class ShareTargetClampTests(unittest.TestCase):
    def test_easy_network_does_not_advertise_easier_share_target(self):
        # 0x200fffff floor: ~16 expected hashes. Multiplying the target by 4 would
        # make ~1 in 4 hashes a share and flood the verifier.
        floor_target = bytes.fromhex("0fffff" + ("00" * 29))
        share = tachyon_pool.share_target_from_network(floor_target, 4.0, 16.0)
        self.assertEqual(share, tachyon_pool.clamp_target(int.from_bytes(floor_target, "big")))
        self.assertGreaterEqual(int.from_bytes(share, "big"), int.from_bytes(floor_target, "big"))
        self.assertGreaterEqual(tachyon_pool.target_difficulty(share), 15.0)
        easier = tachyon_pool.clamp_target(int.from_bytes(floor_target, "big") * 4)
        self.assertNotEqual(share, easier)

    def test_hard_network_keeps_configured_share_multiplier(self):
        net = (1 << 240).to_bytes(32, "big")
        share = tachyon_pool.share_target_from_network(net, 4.0, 16.0)
        net_diff = tachyon_pool.target_difficulty(net)
        share_diff = tachyon_pool.target_difficulty(share)
        self.assertAlmostEqual(share_diff, net_diff / 4.0, delta=net_diff / 40.0)
        self.assertGreater(int.from_bytes(share, "big"), int.from_bytes(net, "big"))

    def test_vardiff_can_make_shares_harder_than_network(self):
        floor_target = bytes.fromhex("0fffff" + ("00" * 29))
        net_diff = tachyon_pool.target_difficulty(floor_target)
        share = tachyon_pool.share_target_from_network(floor_target, 4.0, 16.0, desired_diff=4096.0)
        share_diff = tachyon_pool.target_difficulty(share)
        self.assertGreater(share_diff, net_diff)
        self.assertLess(int.from_bytes(share, "big"), int.from_bytes(floor_target, "big"))
        # A hash that meets the harder share target also meets the network target.
        self.assertLessEqual(int.from_bytes(share, "big"), int.from_bytes(floor_target, "big"))

    def test_default_share_target_still_not_harder_than_network_without_vardiff(self):
        net = (1 << 240).to_bytes(32, "big")
        share = tachyon_pool.share_target_from_network(net, 4.0, 16.0)
        self.assertGreaterEqual(int.from_bytes(share, "big"), int.from_bytes(net, "big"))


class StaleShareBacklogTests(PoolTestCase):
    async def _start_stratum(self):
        self.server.pow = FakePow()
        srv = await asyncio.start_server(
            self.server.handle_stratum_client, "127.0.0.1", 0, limit=tachyon_pool.MAX_STRATUM_LINE
        )
        port = srv.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        return srv, reader, writer

    async def _rpc(self, reader, writer, payload):
        writer.write((json_dumps(payload) + "\n").encode("utf-8"))
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=2.0)
        return json_loads(line)

    async def _authorize(self, reader, writer):
        await self._rpc(reader, writer, {"id": 1, "method": "mining.subscribe", "params": []})
        auth = await self._rpc(reader, writer, {"id": 2, "method": "mining.authorize", "params": [MINER + ".rig1"]})
        self.assertTrue(auth["result"])
        notify = json_loads(await asyncio.wait_for(reader.readline(), timeout=2.0))
        self.assertEqual(notify["method"], "mining.notify")
        return notify

    async def test_stale_tip_shares_are_rejected_before_pow_hash(self):
        stale = self._install_job("00000032", "tpl-old", 11, PARENT_A, chain_tip_hash=TIP_A)
        current = self._install_job("00000039", "tpl-new", 12, PARENT_B, chain_tip_hash=TIP_B)
        self.server.current_job = current
        srv, reader, writer = await self._start_stratum()
        try:
            await self._authorize(reader, writer)
            for nonce in range(20):
                resp = await self._rpc(
                    reader,
                    writer,
                    {"id": 100 + nonce, "method": "mining.submit", "params": [MINER + ".rig1", stale.job_id, nonce]},
                )
                self.assertFalse(resp["result"])
                self.assertEqual(resp["error"][0], -32001)
            self.assertEqual(self.server.pow.hash_calls, 0)
            live = await self._rpc(
                reader,
                writer,
                {"id": 200, "method": "mining.submit", "params": [MINER + ".rig1", current.job_id, 7]},
            )
            self.assertTrue(live["result"])
            self.assertEqual(self.server.pow.hash_calls, 1)
        finally:
            writer.close()
            await writer.wait_closed()
            srv.close()
            await srv.wait_closed()

    async def test_current_job_share_is_not_blocked_by_stale_backlog(self):
        stale = self._install_job("00000032", "tpl-old", 11, PARENT_A, chain_tip_hash=TIP_A)
        current = self._install_job("00000039", "tpl-new", 12, PARENT_B, chain_tip_hash=TIP_B)
        self.server.current_job = current
        srv, reader, writer = await self._start_stratum()
        self.server.pow.hash_delay = 0.05
        try:
            await self._authorize(reader, writer)
            started = time.time()
            for nonce in range(30):
                writer.write(
                    (
                        json_dumps(
                            {
                                "id": 300 + nonce,
                                "method": "mining.submit",
                                "params": [MINER + ".rig1", stale.job_id, nonce],
                            }
                        )
                        + "\n"
                    ).encode("utf-8")
                )
            writer.write(
                (
                    json_dumps(
                        {"id": 400, "method": "mining.submit", "params": [MINER + ".rig1", current.job_id, 9]}
                    )
                    + "\n"
                ).encode("utf-8")
            )
            await writer.drain()
            accepted_live = False
            for _ in range(31):
                resp = json_loads(await asyncio.wait_for(reader.readline(), timeout=2.0))
                if resp.get("id") == 400:
                    accepted_live = bool(resp.get("result"))
                    break
            elapsed = time.time() - started
            self.assertTrue(accepted_live)
            self.assertLess(elapsed, 0.8)
            self.assertEqual(self.server.pow.hash_calls, 1)
        finally:
            writer.close()
            await writer.wait_closed()
            srv.close()
            await srv.wait_closed()

    async def test_tip_change_evicts_previous_jobs(self):
        self.rpc.templates = [_template(11, PARENT_A, "tpl-a", chain_tip_hash=TIP_A)]
        await self.server.refresh_template(force_broadcast=True)
        old_id = self.server.current_job.job_id
        self.rpc.templates = [_template(12, PARENT_B, "tpl-b", chain_tip_hash=TIP_B)]
        await self.server.refresh_template(force_broadcast=True)
        self.assertNotIn(old_id, self.server.jobs)
        self.assertEqual(self.server.current_job.template_id, "tpl-b")
        self.assertTrue(self.server._job_is_live(self.server.current_job))


class ConfirmationAndPayoutTests(PoolTestCase):
    async def test_ghostdag_rpc_failure_does_not_orphan_pending_block(self):
        self.server.ledger.record_block(10, SIDE_HASH, 5000000000, MINER, "rig1", int(time.time()) - 30)
        self.rpc.heads = {"block_hash": TIP_B, "height": 12, "dag_active": True}
        self.rpc.by_height[10] = {"hash": SELECTED_HASH, "height": 10}

        original = self.rpc.call

        def flaky(method, params=None, timeout=15.0):
            if method == "tachyoncoin_getBlockGhostdag":
                raise RuntimeError("RPC timeout")
            return original(method, params, timeout)

        self.rpc.call = flaky
        await self.server._run_confirmations_and_payouts(10**18)
        counts = self.server.ledger.block_counts()
        self.assertEqual(counts["pending"], 1)
        self.assertEqual(counts["orphaned"], 0)

    async def test_pplns_credit_is_idempotent_and_applies_fee(self):
        now = int(time.time())
        self.server.ledger.record_valid_share(now - 5, MINER, "rig1", "00000001", 10, 10.0, True)
        other = MINER_B
        self.server.ledger.record_valid_share(now - 4, other, "rig2", "00000001", 10, 30.0, False)
        self.server.ledger.record_block(10, SELECTED_HASH, 100000000, MINER, "rig1", now - 3)
        blk = self.server.ledger.pending_blocks()[0]
        first = self.server.ledger.credit_block_pplns(int(blk["id"]), int(blk["created_ts"]), 100000000, 1.0, 1000, now)
        second = self.server.ledger.credit_block_pplns(int(blk["id"]), int(blk["created_ts"]), 100000000, 1.0, 1000, now)
        self.assertTrue(first)
        self.assertFalse(second)
        miner_bal = self.server.ledger.conn.execute("SELECT pending_base FROM balances WHERE address=?", (MINER,)).fetchone()
        other_bal = self.server.ledger.conn.execute("SELECT pending_base FROM balances WHERE address=?", (other,)).fetchone()
        # 1% fee => 99_000_000 net. Weights 10 and 30 => 24_750_000 and remainder 74_250_000.
        self.assertEqual(int(miner_bal["pending_base"]) + int(other_bal["pending_base"]), 99000000)
        self.assertEqual(int(miner_bal["pending_base"]), 24750000)
        self.assertEqual(int(other_bal["pending_base"]), 74250000)

    async def test_min_confirm_age_keeps_young_dag_block_pending(self):
        self.server.args.min_confirm_age = 60.0
        self.server.ledger.record_block(10, SELECTED_HASH, 5000000000, MINER, "rig1", int(time.time()) - 5)
        self.rpc.heads = {"block_hash": TIP_B, "height": 20, "dag_active": True}
        self.rpc.by_height[10] = {"hash": SELECTED_HASH, "height": 10}
        await self.server._run_confirmations_and_payouts(10**18)
        counts = self.server.ledger.block_counts()
        self.assertEqual(counts["pending"], 1)
        self.assertEqual(counts["confirmed"], 0)

    async def test_payable_balances_respect_min_payout_and_inflight(self):
        self.server.ledger.touch_miner(MINER, int(time.time()))
        self.server.ledger.conn.execute("UPDATE balances SET pending_base=? WHERE address=?", (50_000_000, MINER))
        self.server.ledger.conn.commit()
        self.assertEqual(self.server.ledger.payable_balances(100_000_000), [])
        self.server.ledger.conn.execute("UPDATE balances SET pending_base=? WHERE address=?", (200_000_000, MINER))
        self.server.ledger.conn.commit()
        payable = self.server.ledger.payable_balances(100_000_000)
        self.assertEqual(len(payable), 1)
        pid = self.server.ledger.begin_payout(int(time.time()), MINER, 200_000_000, 1000)
        self.assertIsNotNone(pid)
        self.assertEqual(self.server.ledger.payable_balances(100_000_000), [])
        again = self.server.ledger.begin_payout(int(time.time()), MINER, 200_000_000, 1000)
        self.assertIsNone(again)


class PreBroadcastMarkerTests(unittest.TestCase):
    def test_nonce_pending_and_node_rejections_are_definite_pre_broadcast(self):
        live = 'exit 1: error: {"code":-32000,"message":"that nonce is already pending"}'
        self.assertTrue(tachyon_pool._definite_pre_broadcast_failure(1, live, ""))
        self.assertTrue(
            tachyon_pool._definite_pre_broadcast_failure(
                1, 'error: {"code":-32000,"message":"that nonce is already pending"}', ""
            )
        )
        for msg in (
            "nonce too low: account is at 4",
            "nonce is too far ahead of the account",
            "mempool is full",
            "fee below minimum",
            "bad signature",
            "bad address",
            "insufficient balance",
            "wrong chain",
            "transaction rejected: insufficient balance",
        ):
            self.assertTrue(
                tachyon_pool._definite_pre_broadcast_failure(1, f'error: {{"code":-32000,"message":"{msg}"}}', ""),
                msg,
            )

    def test_timeouts_and_resets_stay_ambiguous(self):
        self.assertFalse(tachyon_pool._definite_pre_broadcast_failure(1, "wallet_bin timeout", ""))
        self.assertFalse(
            tachyon_pool._definite_pre_broadcast_failure(
                1, "error: bitcoin rpc transport: Timeout was reached", ""
            )
        )
        self.assertFalse(
            tachyon_pool._definite_pre_broadcast_failure(
                1, "error: bitcoin rpc transport: Recv failure: Connection reset by peer", ""
            )
        )
        self.assertFalse(tachyon_pool._definite_pre_broadcast_failure(1, "broken pipe", ""))
        self.assertFalse(
            tachyon_pool._definite_pre_broadcast_failure(
                1, 'error: {"code":-32000,"message":"transaction is already in the mempool"}', ""
            )
        )


class PayoutNonceSafetyTests(PoolTestCase):
    def setUp(self):
        super().setUp()
        self.wallet_path = os.path.join(self.tmp.name, "pool-wallet.json")
        with open(self.wallet_path, "w", encoding="utf-8") as fh:
            json.dump({"address": POOL_ADDR, "secret_hex": "00" * 32}, fh)
        self.server.args.pool_wallet = self.wallet_path
        self.server.args.pool_address = POOL_ADDR
        self.server.args.dry_run_payouts = False
        self.server.args.wallet_bin = "tachyoncoin-wallet"
        self.wallet_calls = []

    def _credit(self, address: str, pending_base: int):
        self.server.ledger.touch_miner(address, int(time.time()))
        self.server.ledger.conn.execute(
            "UPDATE balances SET pending_base=? WHERE address=?", (pending_base, address)
        )
        self.server.ledger.conn.commit()

    def _payout_rows(self, address: Optional[str] = None):
        if address:
            return list(
                self.server.ledger.conn.execute(
                    "SELECT * FROM payouts WHERE address=? ORDER BY id ASC", (address,)
                )
            )
        return list(self.server.ledger.conn.execute("SELECT * FROM payouts ORDER BY id ASC"))

    def _balance(self, address: str) -> int:
        row = self.server.ledger.conn.execute(
            "SELECT pending_base FROM balances WHERE address=?", (address,)
        ).fetchone()
        return int(row["pending_base"]) if row else 0

    def _wallet_ok(self, cmd, capture_output=True, text=True, timeout=30):
        self.wallet_calls.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"status": "pending", "tx_hash": PAYOUT_TX}), stderr=""
        )

    def _wallet_fail(self, stderr: str, returncode: int = 1):
        def _run(cmd, capture_output=True, text=True, timeout=30):
            self.wallet_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr=stderr)

        return _run

    async def test_nonce_pending_refunds_without_leaving_in_flight(self):
        self._credit(MINER, 200_000_000)
        err = 'error: {"code":-32000,"message":"that nonce is already pending"}'
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_fail(err)):
            await self.server._run_confirmations_and_payouts(100_000_000)
        rows = self._payout_rows(MINER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(self.server.ledger.in_flight_payouts(), [])
        self.assertEqual(self._balance(MINER), 200_000_000)
        self.assertEqual(len(self.wallet_calls), 1)

    async def test_other_node_rejection_also_refunds(self):
        self._credit(MINER, 200_000_000)
        err = 'error: {"code":-32000,"message":"fee below minimum"}'
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_fail(err)):
            await self.server._run_confirmations_and_payouts(100_000_000)
        rows = self._payout_rows(MINER)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(self._balance(MINER), 200_000_000)
        self.assertEqual(self.server.ledger.in_flight_payouts(), [])

    async def test_timeout_and_reset_stay_in_flight(self):
        self._credit(MINER, 200_000_000)

        def timeout_run(cmd, capture_output=True, text=True, timeout=30):
            self.wallet_calls.append(list(cmd))
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

        with patch.object(tachyon_pool.subprocess, "run", side_effect=timeout_run):
            await self.server._run_confirmations_and_payouts(100_000_000)
        rows = self._payout_rows(MINER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "in_flight")
        self.assertEqual(rows[0]["tx_hash"], "")
        self.assertEqual(rows[0]["note"], "wallet_bin timeout")
        self.assertEqual(self._balance(MINER), 0)

        self._credit(MINER_B, 200_000_000)
        reset_err = "error: bitcoin rpc transport: Recv failure: Connection reset by peer"
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_fail(reset_err)):
            attempted = await self.server._pay_one(MINER_B, 200_000_000, int(time.time()))
        # An unresolved timeout row means the pool wallet nonce may still be in use.
        self.assertFalse(attempted)
        self.assertEqual(self._payout_rows(MINER_B), [])

    async def test_connection_reset_from_wallet_stays_in_flight(self):
        self._credit(MINER, 200_000_000)
        reset_err = "error: bitcoin rpc transport: Recv failure: Connection reset by peer"
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_fail(reset_err)):
            await self.server._run_confirmations_and_payouts(100_000_000)
        rows = self._payout_rows(MINER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "in_flight")
        self.assertIn("reset by peer", rows[0]["note"])
        self.assertEqual(self._balance(MINER), 0)

    async def test_payout_loop_defers_while_prior_tx_pending_then_pays_when_confirmed(self):
        self._credit(MINER, 200_000_000)
        now = int(time.time())
        self.server.ledger.conn.execute(
            """
            INSERT INTO payouts(ts, address, amount_base, tx_hash, status, debit_base, fee_base, updated_ts, note)
            VALUES(?, ?, ?, ?, 'sent', ?, ?, ?, '')
            """,
            (now, MINER_B, 149_999_000, PAYOUT_TX, 150_000_000, 1000, now),
        )
        self.server.ledger.conn.commit()
        self.rpc.tx_status[PAYOUT_TX] = {"hash": PAYOUT_TX, "state": "mempool"}
        self.rpc.pending_txs = [
            {"hash": PAYOUT_TX, "state": "mempool", "sender": POOL_ADDR, "receiver": MINER_B}
        ]

        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        self.assertEqual(self.wallet_calls, [])
        self.assertEqual(self._payout_rows(MINER), [])
        self.assertEqual(self.server.ledger.in_flight_payouts(), [])
        failed = [r for r in self._payout_rows() if r["status"] == "failed" and r["address"] == MINER]
        self.assertEqual(failed, [])
        self.assertEqual(self._balance(MINER), 200_000_000)

        self.rpc.tx_status[PAYOUT_TX] = {"hash": PAYOUT_TX, "state": "confirmed"}
        self.rpc.pending_txs = []
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        self.assertEqual(len(self.wallet_calls), 1)
        rows = self._payout_rows(MINER)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "sent")
        self.assertEqual(rows[0]["tx_hash"], PAYOUT_TX)

    async def test_multi_miner_cycle_sends_at_most_one_payout(self):
        self._credit(MINER, 200_000_000)
        self._credit(MINER_B, 300_000_000)
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        self.assertEqual(len(self.wallet_calls), 1)
        sent = [r for r in self._payout_rows() if r["status"] == "sent"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(self.server.ledger.in_flight_payouts(), [])
        payable = self.server.ledger.payable_balances(100_000_000)
        self.assertEqual(len(payable), 1)

        # Next cycle still sees the first payout unconfirmed, so the second miner waits.
        self.rpc.tx_status[PAYOUT_TX] = {"hash": PAYOUT_TX, "state": "mempool"}
        self.rpc.pending_txs = [
            {"hash": PAYOUT_TX, "state": "mempool", "sender": POOL_ADDR, "receiver": sent[0]["address"]}
        ]
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        self.assertEqual(len(self.wallet_calls), 1)
        self.assertEqual(len(self.server.ledger.payable_balances(100_000_000)), 1)

    async def test_startup_auto_recovery_refunds_only_definite_pre_broadcast_notes(self):
        now = int(time.time())
        self._credit(MINER, 200_000_000)
        nonce_id = self.server.ledger.begin_payout(now, MINER, 200_000_000, 1000)
        self.server.ledger.note_payout_unresolved(
            nonce_id,
            now,
            'exit 1: error: {"code":-32000,"message":"that nonce is already pending"}',
        )

        self._credit(MINER_B, 200_000_000)
        timeout_id = self.server.ledger.begin_payout(now, MINER_B, 200_000_000, 1000)
        self.server.ledger.note_payout_unresolved(timeout_id, now, "wallet_bin timeout")

        empty_addr = _classic_address(b"empty-addr")
        self._credit(empty_addr, 200_000_000)
        empty_id = self.server.ledger.begin_payout(now, empty_addr, 200_000_000, 1000)
        self.assertIsNotNone(empty_id)

        self.server._auto_reconcile_definite_pre_broadcast_inflight()

        nonce_row = self.server.ledger.conn.execute("SELECT * FROM payouts WHERE id=?", (nonce_id,)).fetchone()
        timeout_row = self.server.ledger.conn.execute("SELECT * FROM payouts WHERE id=?", (timeout_id,)).fetchone()
        empty_row = self.server.ledger.conn.execute("SELECT * FROM payouts WHERE id=?", (empty_id,)).fetchone()
        self.assertEqual(nonce_row["status"], "failed")
        self.assertIn("auto-reconciled", nonce_row["note"])
        self.assertEqual(self._balance(MINER), 200_000_000)
        self.assertEqual(timeout_row["status"], "in_flight")
        self.assertEqual(timeout_row["note"], "wallet_bin timeout")
        self.assertEqual(self._balance(MINER_B), 0)
        self.assertEqual(empty_row["status"], "in_flight")
        self.assertEqual(empty_row["note"], "")
        self.assertEqual(self._balance(empty_addr), 0)


class StatsAccuracyTests(PoolTestCase):
    async def test_stats_payload_keeps_website_keys_and_adds_tracker_aliases(self):
        self.server.network_height = 39401
        self.server.network_bits = 0x200FFFFF
        self.server.network_algo = "randomx"
        self.server.ledger.record_block(39401, TIP_B, 8333333, MINER, "rig1", 1_700_000_000)
        payload = self.server.stats_payload()
        for key in (
            "pool_name",
            "stratum_endpoint",
            "pow_algorithm",
            "pool_hashrate_hps",
            "active_miners",
            "active_workers",
            "network_height",
            "network_bits",
            "blocks_found",
            "blocks_confirmed",
            "blocks_merged",
            "blocks_pending",
            "blocks_orphaned",
            "fee_pct",
            "min_payout_tch",
            "confirmations",
            "payout_scheme",
            "timestamp",
        ):
            self.assertIn(key, payload)
        self.assertEqual(payload["hashrate"], payload["pool_hashrate_hps"])
        self.assertEqual(payload["workers"], payload["active_workers"])
        self.assertEqual(payload["fee"], payload["fee_pct"])
        self.assertEqual(payload["height"], 39401)
        self.assertEqual(payload["last_block"], 39401)
        self.assertEqual(payload["network_bits"], "0x200fffff")
        self.assertEqual(payload["payout_scheme"], "PPLNS")

    async def test_hashrate_uses_share_weight_over_window(self):
        now = int(time.time())
        for i in range(10):
            self.server.ledger.record_valid_share(now - 20 + i, MINER, "rig1", "00000001", 10, 16.0, False)
        rate = self.server.ledger.estimate_hashrate(300)
        self.assertGreater(rate, 0.0)
        self.assertLess(rate, 20.0)


def json_dumps(obj):
    return json.dumps(obj, separators=(",", ":"))


def json_loads(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(raw)



PREV_TX = "cd" * 32
LANDED_TX = "ef" * 32
OTHER_TX = "12" * 32


class ChainReconcileTests(PayoutNonceSafetyTests):
    """Unresolved in_flight payouts settle from chain state, whatever left them stuck."""

    def _old(self):
        return int(time.time()) - tachyon_pool.PAYOUT_RECONCILE_GRACE_SEC - 60

    def _status(self, pid):
        return self.server.ledger.conn.execute("SELECT * FROM payouts WHERE id=?", (pid,)).fetchone()

    def _stuck(self, address, debit, ts, nonce=None, height=None, note="wallet_bin timeout"):
        pid = self.server.ledger.begin_payout(ts, address, debit, 1000)
        if note:
            self.server.ledger.note_payout_unresolved(pid, ts, note)
        if nonce is not None:
            self.server.ledger.set_payout_chain_anchor(pid, nonce, height or 0)
        return pid

    def _timeout_wallet(self, cmd, capture_output=True, text=True, timeout=30):
        self.wallet_calls.append(list(cmd))
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    async def test_anchor_nonce_is_recorded_before_send(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 271
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._timeout_wallet):
            await self.server._run_confirmations_and_payouts(100_000_000)
        row = self._payout_rows(MINER)[0]
        self.assertEqual(row["status"], "in_flight")
        self.assertEqual(row["wallet_nonce"], 271)

    async def test_timeout_row_refunded_once_chain_shows_nonce_unused(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 271
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=271)
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        rows = self._payout_rows(MINER)
        self.assertEqual(self._status(pid)["status"], "failed")
        self.assertIn("chain-reconciled", self._status(pid)["note"])
        # Refunded balance is paid again in the same cycle.
        self.assertEqual(len(self.wallet_calls), 1)
        self.assertEqual(rows[-1]["status"], "sent")

    async def test_crash_row_with_empty_note_is_refunded(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 5
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=5, note="")
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "failed")
        self.assertEqual(self._balance(MINER), 200_000_000)

    async def test_young_row_is_left_alone(self):
        self._credit(MINER, 200_000_000)
        pid = self._stuck(MINER, 200_000_000, int(time.time()), nonce=0)
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "in_flight")

    async def test_pending_pool_tx_keeps_row_in_flight_even_without_blocks(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 7
        self.rpc.pending_txs = [{"sender": POOL_ADDR, "receiver": MINER, "nonce": 7}]
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=7)
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "in_flight")
        self.assertEqual(self._balance(MINER), 0)

    async def test_landed_transfer_is_marked_sent_not_refunded(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 8
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=7, height=20)
        self.rpc.heads = {"block_hash": PARENT_A, "height": 22, "dag_active": True}
        self.server.network_height = 22
        for h in (20, 22):
            self.rpc.by_height.setdefault(h, {"hash": PARENT_A, "txs": []})
        self.rpc.by_height[21] = {"hash": SIDE_HASH, "txs": [
            {"hash": LANDED_TX, "sender": POOL_ADDR, "receiver": MINER, "nonce": 7, "amount": "199999000"}]}
        await self.server._reconcile_in_flight_payouts()
        row = self._status(pid)
        self.assertEqual(row["status"], "sent")
        self.assertEqual(row["tx_hash"], LANDED_TX)
        self.assertEqual(self._balance(MINER), 0)

    async def test_nonce_spent_by_other_tx_refunds(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 8
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=7, height=20)
        self.rpc.heads = {"block_hash": PARENT_A, "height": 22, "dag_active": True}
        self.server.network_height = 22
        for h in (20, 22):
            self.rpc.by_height.setdefault(h, {"hash": PARENT_A, "txs": []})
        self.rpc.by_height[21] = {"hash": SIDE_HASH, "txs": [
            {"hash": OTHER_TX, "sender": POOL_ADDR, "receiver": MINER_B, "nonce": 7, "amount": "5"}]}
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "failed")
        self.assertEqual(self._balance(MINER), 200_000_000)

    async def test_nonce_advanced_but_tx_not_found_stays_in_flight(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 8
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=7, height=20)
        self.rpc.heads = {"block_hash": PARENT_A, "height": 22, "dag_active": True}
        self.server.network_height = 22
        for h in (20, 22):
            self.rpc.by_height.setdefault(h, {"hash": PARENT_A, "txs": []})
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "in_flight")
        self.assertEqual(self._balance(MINER), 0)

    async def test_rpc_failure_never_refunds(self):
        self._credit(MINER, 200_000_000)
        pid = self._stuck(MINER, 200_000_000, self._old(), nonce=3)
        def boom(method, params=None, timeout=15.0):
            if method == "tachyoncoin_getAccount":
                raise RuntimeError("rpc down")
            return FakeRpc.call(self.rpc, method, params, timeout)
        with patch.object(self.rpc, "call", side_effect=boom):
            await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "in_flight")

    def _legacy_274(self):
        # payout #273 sent with pool nonce 270 in block 49049; #274 stuck with no anchor.
        old = self._old()
        self.server.ledger.record_payout(old - 20, MINER, 131_999_984, PREV_TX, "sent")
        self._credit(MINER, 165_000_000)
        pid = self.server.ledger.begin_payout(old, MINER, 165_000_000, 4)
        self.rpc.tx_status[PREV_TX] = {"hash": PREV_TX, "state": "confirmed", "block_height": 49049}
        self.rpc.by_height[49049] = {"hash": SIDE_HASH, "txs": [
            {"hash": PREV_TX, "sender": POOL_ADDR, "receiver": MINER, "nonce": 270, "amount": "131999984"}]}
        return pid

    async def test_legacy_row_like_274_refunded_when_nonce_never_advanced(self):
        pid = self._legacy_274()
        self.assertIsNone(self._status(pid)["wallet_nonce"])
        self.rpc.account_nonce = 271
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "failed")
        self.assertEqual(self._balance(MINER), 165_000_000)
        self.assertEqual(len(self.server.ledger.payable_balances(100_000_000)), 1)

    async def test_legacy_row_kept_while_previous_payout_unconfirmed(self):
        pid = self._legacy_274()
        self.rpc.tx_status[PREV_TX] = {"hash": PREV_TX, "state": "mempool"}
        self.rpc.account_nonce = 270
        await self.server._reconcile_in_flight_payouts()
        self.assertEqual(self._status(pid)["status"], "in_flight")

    async def test_anchor_rpc_failure_refunds_without_calling_wallet(self):
        self._credit(MINER, 200_000_000)
        def boom(method, params=None, timeout=15.0):
            if method == "tachyoncoin_getAccount":
                raise RuntimeError("rpc down")
            return FakeRpc.call(self.rpc, method, params, timeout)
        with patch.object(self.rpc, "call", side_effect=boom), \
                patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            attempted = await self.server._pay_one(MINER, 200_000_000, int(time.time()))
        self.assertFalse(attempted)
        self.assertEqual(self.wallet_calls, [])
        self.assertEqual(self._balance(MINER), 200_000_000)
        self.assertEqual(self._payout_rows(MINER)[0]["status"], "failed")


class MinerAddressLookupTests(PoolTestCase):
    def test_normalize_accepts_example_tch1_and_tchq1_addresses(self):
        self.assertEqual(tachyon_pool.normalize_miner_address(EXAMPLE_TCH1), EXAMPLE_TCH1)
        self.assertEqual(tachyon_pool.normalize_miner_address(EXAMPLE_TCHQ1), EXAMPLE_TCHQ1)
        self.assertEqual(tachyon_pool.normalize_miner_address("  " + EXAMPLE_TCH1.upper() + "\n"), EXAMPLE_TCH1)
        self.assertEqual(tachyon_pool.normalize_miner_address(EXAMPLE_TCHQ1.upper()), EXAMPLE_TCHQ1)
        self.assertEqual(tachyon_pool.normalize_miner_address(MINER), MINER)
        self.assertEqual(tachyon_pool.normalize_miner_address(PQ_MINER), PQ_MINER)

    def test_normalize_rejects_invalid_addresses(self):
        classic_body = EXAMPLE_TCH1[4:]
        pq_body = EXAMPLE_TCHQ1[5:]
        bad_checksum = EXAMPLE_TCH1[:-1] + ("0" if EXAMPLE_TCH1[-1] != "0" else "1")
        cases = [
            "",
            "tch1nothex",
            "tch1" + ("a" * 40),
            "tchq1" + ("b" * 72),
            "btc1" + classic_body,
            "ttch1" + classic_body,
            "ttchq1" + pq_body,
            "rtch1" + classic_body,
            bad_checksum,
            "tchq1" + classic_body,  # classic key with PQ prefix
            "tch1" + pq_body,  # PQ account with legacy prefix
            EXAMPLE_TCH1[:-2],
            EXAMPLE_TCHQ1 + "00",
        ]
        for addr in cases:
            self.assertIsNone(tachyon_pool.normalize_miner_address(addr), addr)

    async def _http_get(self, path: str):
        srv = await asyncio.start_server(
            self.server.handle_http_client, "127.0.0.1", 0, limit=tachyon_pool.MAX_HTTP_LINE
        )
        port = srv.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("utf-8"))
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=2.0)
            writer.close()
            await writer.wait_closed()
        finally:
            srv.close()
            await srv.wait_closed()
        header, _, body = raw.partition(b"\r\n\r\n")
        status = int(header.split(b" ")[1])
        payload = json.loads(body.decode("utf-8")) if body else {}
        return status, payload

    async def test_http_miner_lookup_accepts_tch1_and_tchq1(self):
        now = int(time.time())
        self.server.ledger.record_valid_share(now, EXAMPLE_TCH1, "rig1", "00000001", 10, 16.0, False)
        self.server.ledger.record_valid_share(now, EXAMPLE_TCHQ1, "rigq", "00000001", 11, 16.0, False)

        status, data = await self._http_get("/api/pool/miner/" + EXAMPLE_TCH1)
        self.assertEqual(status, 200)
        self.assertEqual(data["address"], EXAMPLE_TCH1)
        self.assertTrue(data["found"])
        self.assertEqual(data["valid_shares"], 1)

        status, data = await self._http_get("/api/pool/miner/" + EXAMPLE_TCHQ1)
        self.assertEqual(status, 200)
        self.assertEqual(data["address"], EXAMPLE_TCHQ1)
        self.assertTrue(data["found"])
        self.assertEqual(data["valid_shares"], 1)

        status, data = await self._http_get("/api/pool/miner/" + EXAMPLE_TCHQ1.upper())
        self.assertEqual(status, 200)
        self.assertEqual(data["address"], EXAMPLE_TCHQ1)
        self.assertTrue(data["found"])

    async def test_http_miner_lookup_rejects_invalid_addresses(self):
        for path in (
            "/api/pool/miner/tch1nothex",
            "/api/pool/miner/" + "tch1" + ("a" * 40),
            "/api/pool/miner/" + EXAMPLE_TCH1[:-1] + ("0" if EXAMPLE_TCH1[-1] != "0" else "1"),
            "/api/pool/miner/ttch1" + EXAMPLE_TCH1[4:],
        ):
            status, data = await self._http_get(path)
            self.assertEqual(status, 400, path)
            self.assertEqual(data["error"], "invalid tch1 or tchq1 address")

    async def test_authorize_accepts_normalized_tchq1_and_rejects_bad_checksum(self):
        self.server.pow = FakePow()
        job = self._install_job("00000041", "tpl-auth", 12, PARENT_A, chain_tip_hash=TIP_A)
        self.server.current_job = job
        srv = await asyncio.start_server(
            self.server.handle_stratum_client, "127.0.0.1", 0, limit=tachyon_pool.MAX_STRATUM_LINE
        )
        port = srv.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write((json.dumps({"id": 1, "method": "mining.subscribe", "params": []}) + "\n").encode("utf-8"))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), timeout=2.0)
            writer.write(
                (json.dumps({"id": 2, "method": "mining.authorize", "params": [EXAMPLE_TCHQ1.upper() + ".rigq"]}) + "\n").encode(
                    "utf-8"
                )
            )
            await writer.drain()
            auth = json.loads(await asyncio.wait_for(reader.readline(), timeout=2.0))
            self.assertTrue(auth["result"])
            stats = self.server.ledger.miner_stats(EXAMPLE_TCHQ1)
            self.assertTrue(stats["found"])
        finally:
            writer.close()
            await writer.wait_closed()
            srv.close()
            await srv.wait_closed()

        srv = await asyncio.start_server(
            self.server.handle_stratum_client, "127.0.0.1", 0, limit=tachyon_pool.MAX_STRATUM_LINE
        )
        port = srv.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write((json.dumps({"id": 1, "method": "mining.subscribe", "params": []}) + "\n").encode("utf-8"))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), timeout=2.0)
            bad = EXAMPLE_TCH1[:-1] + ("0" if EXAMPLE_TCH1[-1] != "0" else "1")
            writer.write((json.dumps({"id": 2, "method": "mining.authorize", "params": [bad + ".rig1"]}) + "\n").encode("utf-8"))
            await writer.drain()
            auth = json.loads(await asyncio.wait_for(reader.readline(), timeout=2.0))
            self.assertFalse(auth["result"])
        finally:
            writer.close()
            await writer.wait_closed()
            srv.close()
            await srv.wait_closed()


class PoolFrontendAddressTests(unittest.TestCase):
    def test_pool_page_check_miner_accepts_tch1_and_tchq1(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "site", "pool"))
        with open(os.path.join(root, "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        with open(os.path.join(root, "pool.js"), encoding="utf-8") as fh:
            js = fh.read()
        self.assertIn("tchq1… or tch1…", html)
        self.assertIn("pool-address.js", html)
        self.assertNotIn("/^tch1[a-z0-9]{20,90}$/", js)
        script = r"""
const api = require(%s);
const assert = require("assert");
const tch1 = %s;
const tchq1 = %s;
assert.strictEqual(api.normalizeMinerAddress(tch1), tch1);
assert.strictEqual(api.normalizeMinerAddress(tchq1), tchq1);
assert.strictEqual(api.normalizeMinerAddress(" " + tchq1.toUpperCase() + " "), tchq1);
assert.strictEqual(api.normalizeMinerAddress("tch1nothex"), null);
assert.strictEqual(api.normalizeMinerAddress("tch1" + "a".repeat(40)), null);
assert.strictEqual(api.normalizeMinerAddress(tch1.slice(0, -1) + (tch1.endsWith("0") ? "1" : "0")), null);
assert.strictEqual(api.normalizeMinerAddress("ttch1" + tch1.slice(4)), null);
console.log("ok");
""" % (
            json.dumps(os.path.join(root, "pool-address.js")),
            json.dumps(EXAMPLE_TCH1),
            json.dumps(EXAMPLE_TCHQ1),
        )
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ok", proc.stdout)


class MlDsaPoolWalletTests(unittest.TestCase):
    def test_pool_accepts_tchq1_and_legacy_tch1_addresses(self):
        self.assertEqual(tachyon_pool.normalize_miner_address(EXAMPLE_TCH1), EXAMPLE_TCH1)
        self.assertEqual(tachyon_pool.normalize_miner_address(EXAMPLE_TCHQ1), EXAMPLE_TCHQ1)
        self.assertIsNone(tachyon_pool.normalize_miner_address("btc1" + EXAMPLE_TCH1[4:]))

    def test_migration_generate_is_idempotent_and_never_prints_the_seed(self):
        wallet_bin = os.environ.get("TACHYONCOIN_WALLET", "")
        if not wallet_bin:
            root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            candidate = os.path.join(root, "build", "tachyoncoin-wallet")
            wallet_bin = candidate if os.path.isfile(candidate) else ""
        if not wallet_bin:
            self.skipTest("tachyoncoin-wallet is not built")
        sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
        import migrate_pool_wallet

        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "pool-wallet-mldsa.json")
            rc = migrate_pool_wallet.main(["generate", "--wallet-bin", wallet_bin, "--new-wallet", dest])
            self.assertEqual(rc, 0)
            with open(dest, encoding="utf-8") as fh:
                data = json.loads(fh.read())
            self.assertEqual(data["scheme"], "ml-dsa-44")
            self.assertTrue(data["address"].startswith("tchq1"))
            self.assertEqual(len(data["seed_hex"]), 64)
            typed = os.path.join(tmp, "explicit-tch1.json")
            proc = subprocess.run(
                [wallet_bin, "keygen", "--type", "tch1", "--quiet", "--out", typed],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(typed, encoding="utf-8") as fh:
                legacy = json.loads(fh.read())
            self.assertEqual(legacy["scheme"], "ed25519")
            self.assertTrue(legacy["address"].startswith("tch1"))
            self.assertFalse(legacy["address"].startswith("tchq1"))
            rc2 = migrate_pool_wallet.main(["generate", "--wallet-bin", wallet_bin, "--new-wallet", dest])
            self.assertEqual(rc2, 0)
            with open(dest, encoding="utf-8") as fh:
                again = json.loads(fh.read())
            self.assertEqual(again["address"], data["address"])
            self.assertEqual(again["seed_hex"], data["seed_hex"])

    def test_migration_switch_and_rollback_rewrite_pool_env(self):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
        import migrate_pool_wallet

        with tempfile.TemporaryDirectory() as tmp:
            env = os.path.join(tmp, "pool.env")
            state = os.path.join(tmp, "wallet-migration.json")
            old = os.path.join(tmp, "old.json")
            new = os.path.join(tmp, "new.json")
            with open(old, "w", encoding="utf-8") as fh:
                json.dump({"scheme": "ed25519", "address": "tch1" + ("a" * 72), "secret_hex": "11" * 32}, fh)
            with open(new, "w", encoding="utf-8") as fh:
                json.dump({"scheme": "ml-dsa-44", "address": "tchq1" + ("b" * 72), "seed_hex": "22" * 32}, fh)
            with open(env, "w", encoding="utf-8") as fh:
                fh.write("POOL_WALLET=" + old + "\nPOOL_ADDRESS=tch1" + ("a" * 72) + "\n")
            self.assertEqual(
                migrate_pool_wallet.main(["switch", "--pool-env", env, "--new-wallet", new, "--state", state]),
                0,
            )
            with open(env, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("POOL_WALLET=" + new, text)
            self.assertIn("POOL_ADDRESS=tchq1" + ("b" * 72), text)
            self.assertEqual(
                migrate_pool_wallet.main(["switch", "--pool-env", env, "--new-wallet", new, "--state", state]),
                0,
            )
            self.assertEqual(migrate_pool_wallet.main(["rollback", "--pool-env", env, "--state", state]), 0)
            with open(env, encoding="utf-8") as fh:
                rolled = fh.read()
            self.assertIn("POOL_WALLET=" + old, rolled)
            self.assertIn("POOL_ADDRESS=tch1" + ("a" * 72), rolled)


class MlDsaPayoutTests(PoolTestCase):
    def setUp(self):
        super().setUp()
        self.pq_addr = PQ_MINER
        self.wallet_path = os.path.join(self.tmp.name, "pool-wallet.json")
        with open(self.wallet_path, "w", encoding="utf-8") as fh:
            json.dump({"scheme": "ml-dsa-44", "address": self.pq_addr, "seed_hex": "33" * 32}, fh)
        self.server.args.pool_wallet = self.wallet_path
        self.server.args.pool_address = self.pq_addr
        self.server.args.dry_run_payouts = False
        self.server.args.wallet_bin = "tachyoncoin-wallet"
        self.wallet_calls = []

    def _credit(self, address: str, pending_base: int):
        self.server.ledger.touch_miner(address, int(time.time()))
        self.server.ledger.conn.execute(
            "UPDATE balances SET pending_base=? WHERE address=?", (pending_base, address)
        )
        self.server.ledger.conn.commit()

    def _wallet_ok(self, cmd, capture_output=True, text=True, timeout=30):
        self.wallet_calls.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"status": "pending", "tx_hash": PAYOUT_TX}), stderr=""
        )

    async def test_mldsa_pool_wallet_pays_and_records_nonce(self):
        self._credit(MINER, 200_000_000)
        self.rpc.account_nonce = 7
        with patch.object(tachyon_pool.subprocess, "run", side_effect=self._wallet_ok):
            await self.server._run_confirmations_and_payouts(100_000_000)
        self.assertEqual(len(self.wallet_calls), 1)
        self.assertEqual(self.wallet_calls[0][self.wallet_calls[0].index("--wallet") + 1], self.wallet_path)
        rows = list(self.server.ledger.conn.execute("SELECT * FROM payouts WHERE address=? ORDER BY id ASC", (MINER,)))
        self.assertEqual(rows[0]["status"], "sent")
        self.assertEqual(rows[0]["wallet_nonce"], 7)
        self.assertEqual(self.server._read_pool_wallet_address(), self.pq_addr)


class PoolHardeningTests(PoolTestCase):
    async def test_stats_cache_reuses_payload_within_ttl(self):
        self.server.network_height = 12
        first = self.server.cached_stats_payload()
        self.server.network_height = 99
        second = self.server.cached_stats_payload()
        self.assertEqual(first["height"], 12)
        self.assertEqual(second["height"], 12)
        self.server._stats_cache_ts = 0
        third = self.server.cached_stats_payload()
        self.assertEqual(third["height"], 99)

    async def test_share_writes_are_batched_until_flush(self):
        now = int(time.time())
        self.server.ledger.record_valid_share(now, MINER, "rig1", "00000001", 10, 16.0, False)
        self.assertGreaterEqual(self.server.ledger.pending_share_count(), 1)
        row = self.server.ledger.conn.execute("SELECT COUNT(*) AS c FROM shares").fetchone()
        self.assertEqual(int(row["c"]), 0)
        self.server.ledger.flush(force=True)
        self.assertEqual(self.server.ledger.pending_share_count(), 0)
        row = self.server.ledger.conn.execute("SELECT COUNT(*) AS c FROM shares").fetchone()
        self.assertEqual(int(row["c"]), 1)
        mode = self.server.ledger.conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")

    async def test_per_ip_connection_limit_rejects_excess_loopback_when_enabled(self):
        self.server.args.max_connections_per_ip = 1
        self.server.args.limit_loopback_connections = True
        srv = await asyncio.start_server(
            self.server.handle_stratum_client, "127.0.0.1", 0, limit=tachyon_pool.MAX_STRATUM_LINE
        )
        port = srv.sockets[0].getsockname()[1]
        reader1, writer1 = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.05)
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer2.write(b'{"id":1,"method":"mining.subscribe","params":[]}\n')
            await writer2.drain()
            with self.assertRaises((asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError)):
                line = await asyncio.wait_for(reader2.readline(), timeout=0.4)
                if not line:
                    raise ConnectionError("closed")
            writer1.write(b'{"id":1,"method":"mining.subscribe","params":[]}\n')
            await writer1.drain()
            line = await asyncio.wait_for(reader1.readline(), timeout=2.0)
            self.assertTrue(line)
        finally:
            writer1.close()
            writer2.close()
            await writer1.wait_closed()
            try:
                await writer2.wait_closed()
            except Exception:
                pass
            srv.close()
            await srv.wait_closed()

    async def test_valid_share_above_network_diff_still_submits_block(self):
        current = self._install_job("00000002", "tpl-new", 11, PARENT_A)
        self.server.current_job = current
        self.rpc.heads = {"block_hash": PARENT_A, "height": 10, "dag_active": True}
        client = FakeClient()
        client.share_diff = 4096.0
        target = self.server._client_share_target(client, current)
        self.assertLessEqual(int.from_bytes(target, "big"), int.from_bytes(current.network_target, "big"))
        accepted = await self.server._submit_network_block(current, 9, client, int(time.time()))
        self.assertTrue(accepted)
        self.assertIn("tachyoncoin_submitBlock", self.rpc.methods())


class DefaultMaturityTests(unittest.TestCase):
    def test_pool_payout_maturity_defaults_are_separate_from_payment_guidance(self):
        args = tachyon_pool.parse_args.__defaults__
        parsed = None
        import sys
        old = sys.argv
        try:
            sys.argv = ["tachyon_pool.py"]
            parsed = tachyon_pool.parse_args()
        finally:
            sys.argv = old
        self.assertEqual(parsed.confirmations, 600)
        self.assertEqual(parsed.min_confirm_age, 1800.0)




class PendingBalanceTests(MinerAddressLookupTests):
    def _share(self, ts, addr, weight):
        self.server.ledger.record_valid_share(ts, addr, "rig", "00000001", 10, weight, False)

    async def _lookup(self, addr):
        status, data = await MinerAddressLookupTests._http_get(self, "/api/pool/miner/" + addr)
        return status, data

    async def test_miner_pending_matches_later_pplns_credit(self):
        now = int(time.time())
        self.server.args.confirmations = 600
        self.server.args.min_confirm_age = 1800.0
        self._share(now - 100, MINER, 10.0)
        self._share(now - 99, MINER_B, 30.0)
        self.server.ledger.record_block(1000, SELECTED_HASH, 100000000, MINER, "rig", now - 90)
        self.server.network_height = 1100

        status, data = await self._lookup(MINER)
        self.assertEqual(status, 200)
        self.assertEqual(data["immature_base"], "24750000")
        self.assertEqual(data["immature_tch"], "0.2475")
        self.assertEqual(data["immature_blocks"], 1)
        self.assertEqual(data["unpaid_base"], "0")
        blk = data["pending"][0]
        self.assertEqual(blk["height"], 1000)
        self.assertEqual(blk["confirmations"], 100)
        self.assertEqual(blk["confirmations_required"], 600)
        self.assertEqual(blk["confirmations_remaining"], 500)
        # Age rule: about 1800 - 90 = 1710 s left, longer than 500 confirmations.
        self.assertGreater(blk["seconds_remaining"], 1700)
        self.assertLessEqual(blk["seconds_remaining"], 1710)

        status, other = await self._lookup(MINER_B)
        self.assertEqual(other["immature_base"], "74250000")

        status, pend = await self._http_get("/api/pool/pending")
        self.assertEqual(status, 200)
        self.assertEqual(pend["pending_total_base"], "99000000")
        self.assertEqual(pend["pending_blocks"], 1)
        self.assertNotIn("credits", pend["blocks"][0])

        row = self.server.ledger.pending_blocks()[0]
        self.server.ledger.credit_block_pplns(int(row["id"]), int(row["created_ts"]), 100000000, 1.0, 1000, now)
        self.server._pending_cache = None
        status, after = await self._lookup(MINER)
        self.assertEqual(after["immature_base"], "0")
        self.assertEqual(after["pending"], [])
        self.assertEqual(after["unpaid_base"], "24750000")

    async def test_countdown_uses_confirmations_when_slower_than_age_rule(self):
        now = int(time.time())
        self.server.args.confirmations = 600
        self.server.args.min_confirm_age = 1800.0
        self._share(now - 2000, MINER, 1.0)
        self.server.ledger.record_block(1000, SELECTED_HASH, 100000000, MINER, "rig", now - 1900)
        self.server.network_height = 1100
        self.server._height_samples.clear()
        self.server._note_network_height(1000, now - 300)
        self.server._note_network_height(1100, now)
        self.assertAlmostEqual(self.server.observed_block_interval(), 3.0, places=3)
        _, data = await self._lookup(MINER)
        blk = data["pending"][0]
        self.assertEqual(blk["age_remaining_seconds"], 0)
        self.assertEqual(blk["confirmations_remaining"], 500)
        self.assertAlmostEqual(blk["seconds_remaining"], 1500, delta=2)
        self.assertEqual(data["next_maturity_seconds"], blk["seconds_remaining"])

    async def test_orphaned_block_drops_out_of_pending(self):
        now = int(time.time())
        self._share(now - 50, MINER, 1.0)
        self.server.ledger.record_block(1000, ORPHAN_HASH, 100000000, MINER, "rig", now - 40)
        _, data = await self._lookup(MINER)
        self.assertEqual(data["immature_blocks"], 1)
        row = self.server.ledger.pending_blocks()[0]
        self.server.ledger.mark_block_orphaned(int(row["id"]), now)
        self.server._pending_cache = None
        _, data = await self._lookup(MINER)
        self.assertEqual(data["immature_blocks"], 0)
        self.assertEqual(data["immature_base"], "0")
        _, pend = await self._http_get("/api/pool/pending")
        self.assertEqual(pend["pending_blocks"], 0)
        self.assertIsNone(pend["next_maturity_seconds"])

    async def test_stats_include_pending_total(self):
        now = int(time.time())
        self._share(now - 50, MINER, 1.0)
        self.server.ledger.record_block(1000, SELECTED_HASH, 100000000, MINER, "rig", now - 40)
        stats = self.server.stats_payload()
        self.assertEqual(stats["pending_total_base"], "99000000")
        self.assertIn("min_confirm_age", stats)
        self.assertIn("block_interval_sec", stats)


class PoolFrontendPendingTests(unittest.TestCase):
    def test_pool_page_shows_pending_countdown(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "site", "pool"))
        with open(os.path.join(root, "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        with open(os.path.join(root, "pool.js"), encoding="utf-8") as fh:
            js = fh.read()
        for needle in ("m-pending", "m-pending-tbody", "st-pending"):
            self.assertIn(needle, html)
        self.assertIn("seconds_remaining", js)
        self.assertIn("immature_tch", js)
        proc = subprocess.run(["node", "--check", os.path.join(root, "pool.js")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)



class XmrigStratumTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "pool.db")
        args = argparse.Namespace(
            pow_lib="",
            rpc_url="http://127.0.0.1:1",
            rpc_token="",
            db=self.db_path,
            pool_address=POOL_ADDR,
            pool_fee_pct=1.0,
            min_payout=1.0,
            confirmations=600,
            min_confirm_age=1800,
            pplns_window=1000,
            share_diff_mult=4.0,
            min_share_diff=16.0,
            max_connections_per_ip=32,
            limit_loopback_connections=False,
        )
        with patch.object(tachyon_pool, "PowVerifier", FakePow):
            self.server = tachyon_pool.TachyonPoolServer(args)
        tpl = _template(180001, TIP_A, "tpl-rx", chain_tip_hash=TIP_A)
        tpl["pow_algorithm"] = "randomx"
        tpl["randomx_seed_hex"] = "11" * 32
        tpl["header_hex"] = "22" * 216
        tpl["nonce_offset"] = 180
        job = self.server._build_job_from_template(tpl)
        self.server.jobs[job.job_id] = job
        self.server.job_order.append(job.job_id)
        self.server.current_job = job
        self.tcp = await asyncio.start_server(self.server.handle_stratum_client, "127.0.0.1", 0)
        self.port = self.tcp.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.stop_event.set()
        self.tcp.close()
        await self.tcp.wait_closed()
        self.server.ledger.conn.close()
        self.tmpdir.cleanup()

    def test_xmrig_target_hex_encoding(self):
        # 32-byte big-endian target -> top 8 bytes reversed to little-endian hex
        t = bytes.fromhex("0000ffff00000000" + "ff" * 24)
        self.assertEqual(tachyon_pool.xmrig_target_hex(t), "00000000ffff0000")
        self.assertEqual(tachyon_pool.xmrig_target_hex(b"\x00" * 32), "0100000000000000")

    async def test_xmrig_login_submit_keepalived_and_errors(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            async def rpc(obj):
                writer.write((json.dumps(obj) + "\n").encode())
                await writer.drain()
                return json.loads((await asyncio.wait_for(reader.readline(), timeout=2.0)).decode())

            # Invalid address rejected
            bad = await rpc({"id": 1, "jsonrpc": "2.0", "method": "login", "params": {"login": "notanaddress", "pass": "x"}})
            self.assertIsNotNone(bad["error"])

            # Valid login returns job with 216-byte blob, nonce_offset 180, rx/tachyon, seed_hash, 16-char target
            ok = await rpc({"id": 2, "jsonrpc": "2.0", "method": "login", "params": {"login": f"{PQ_MINER}.rig1", "pass": "x"}})
            self.assertIsNone(ok["error"])
            self.assertEqual(ok["result"]["status"], "OK")
            job = ok["result"]["job"]
            self.assertEqual(len(bytes.fromhex(job["blob"])), 216)
            self.assertEqual(job["nonce_offset"], 180)
            self.assertEqual(job["algo"], "rx/tachyon")
            self.assertEqual(job["seed_hash"], "11" * 32)
            self.assertEqual(len(job["target"]), 16)
            sid = ok["result"]["id"]

            # Keepalived
            ka = await rpc({"id": 3, "jsonrpc": "2.0", "method": "keepalived", "params": {"id": sid}})
            self.assertEqual(ka["result"]["status"], "KEEPALIVED")

            # Submit with mismatched result hash rejected
            bad_res = await rpc({
                "id": 4, "jsonrpc": "2.0", "method": "submit",
                "params": {"id": sid, "job_id": job["job_id"], "nonce": "01020304", "result": "ff" * 32},
            })
            self.assertIsNotNone(bad_res["error"])

            # Valid submit accepted (FakePow returns 00*32)
            sub = await rpc({
                "id": 5, "jsonrpc": "2.0", "method": "submit",
                "params": {"id": sid, "job_id": job["job_id"], "nonce": "11223344", "result": "00" * 32},
            })
            self.assertIsNone(sub["error"])
            self.assertEqual(sub["result"]["status"], "OK")

            # Duplicate nonce rejected
            dup = await rpc({
                "id": 6, "jsonrpc": "2.0", "method": "submit",
                "params": {"id": sid, "job_id": job["job_id"], "nonce": "11223344"},
            })
            self.assertIsNotNone(dup["error"])
        finally:
            writer.close()
            await writer.wait_closed()


if __name__ == "__main__":
    unittest.main()
