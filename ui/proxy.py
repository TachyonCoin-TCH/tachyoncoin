#!/usr/bin/env python3
"""Loopback bridge for the TachyonCoin miner and wallet UI.

Serves the page and a small JSON API. Every chain figure comes from a
local node. When no node answers, the page is NODE OFFLINE and mining
stays off. The wallet secret is used only to sign transfers and is never
returned to the browser.

Binds to 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import deque
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
sys.path.insert(0, str(ROOT))

import segno  # noqa: E402

from nodecfg import MAINNET_ONLY_FROM_SCRIPT, find_node, rpc_url, write_leader  # noqa: E402
import wallet  # noqa: E402
from wallet import (  # noqa: E402
    HALVING_INTERVAL,
    INITIAL_SUBSIDY,
    SCHEME_MLDSA44,
    Wallet,
    decode_address,
    difficulty_from_bits,
    encode_address,
    expected_hashes,
    format_difficulty,
    next_halving_height,
    parse_amount,
    subsidy_at,
    wallet_from_data,
)

STATIC = ROOT / "static"
NETWORK_NAMES = ("mainnet", "testnet", "regtest")
DEFAULT_RPCS = (
    "http://127.0.0.1:19732",
    "http://127.0.0.1:29732",
    "http://127.0.0.1:18420",
    "http://127.0.0.1:9732",
)
BANNED = (
    ("bitcoin", "settlement"),
    ("Bitcoin", "settlement"),
    ("BITCOIN", "SETTLEMENT"),
)
# Phase 4 GHOSTDAG: 1-second blue blocks mint subsidy/600 from this height.
DAG_ACTIVATION_HEIGHT = 14_700
DAG_EMISSION_SCALE = 600
BLOCK_MAGICS = (b"TACH.block.v2", b"TACH.block.v3", b"TACH.block.v4")


def scrub(value):
    if isinstance(value, str):
        for old, new in BANNED:
            value = value.replace(old, new)
        value = re.sub(r"\bBTC\b", "TCH", value)
        value = re.sub(r"\b[Bb]tc\b", "coin", value)
        return value
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item) for item in value]
    return value


def as_int(value, default=0) -> int:
    if value is None or value is False:
        return default
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return default
    if text.lower().startswith("0x"):
        return int(text, 16)
    return int(text, 10)


def bits_int(value) -> int:
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if not text:
        return 0
    if any(ch in text for ch in "abcdef") or (len(text) == 8 and text.isdigit() is False):
        return int(text, 16)
    if len(text) == 8 and set(text) <= set("0123456789abcdef"):
        return int(text, 16)
    try:
        return int(text, 10)
    except ValueError:
        return int(text, 16)


def local_rpc_url(url: str) -> str:
    parsed = urlparse(url.strip())
    host = parsed.hostname
    if parsed.scheme != "http" or host not in ("127.0.0.1", "localhost", "::1") or not parsed.port:
        raise ValueError("node URL must be http://127.0.0.1:PORT")
    return f"http://{host}:{parsed.port}"


def rpc_call(url: str, method: str, params=None, timeout: float = 3.0):
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": {} if params is None else params}
    ).encode()
    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
    data = json.loads(raw.decode())
    if isinstance(data, dict) and data.get("error"):
        err = data["error"]
        message = err.get("message") if isinstance(err, dict) else str(err)
        raise RuntimeError(message or "rpc error")
    if not isinstance(data, dict) or "result" not in data:
        raise RuntimeError("node returned an unexpected body")
    return data["result"]


def read_dag_activation_height(source, default: int = DAG_ACTIVATION_HEIGHT) -> int:
    """Use the node's dag_activation_height when present; otherwise 14,700."""
    if isinstance(source, dict) and source.get("dag_activation_height") not in (None, ""):
        value = as_int(source.get("dag_activation_height"), default)
        if value > 0:
            return value
    return default


def dag_mapped_height(height: int, activation: int = DAG_ACTIVATION_HEIGHT) -> int:
    if height < activation:
        return height
    return activation + (height - activation) // DAG_EMISSION_SCALE


def block_reward_base(
    height: int,
    *,
    dag_activation_height: int = DAG_ACTIVATION_HEIGHT,
    initial: int = INITIAL_SUBSIDY,
    interval: int = HALVING_INTERVAL,
    is_blue: bool = True,
) -> int:
    """Subsidy in base units. Pre-DAG blocks pay the era subsidy (50 TCH at launch).

    From dag_activation_height, each blue block pays subsidy/600 (8,333,333 =
    0.08333333 TCH while the era subsidy is 50 TCH). Red blocks pay 0.
    """
    if height < 0:
        return 0
    if height < dag_activation_height:
        return subsidy_at(height, initial, interval)
    if not is_blue:
        return 0
    mapped = dag_mapped_height(height, dag_activation_height)
    return subsidy_at(mapped, initial, interval) // DAG_EMISSION_SCALE


def recent_block_reward_base(
    raw,
    parsed,
    height: int,
    *,
    dag_activation_height: int = DAG_ACTIVATION_HEIGHT,
    initial: int = INITIAL_SUBSIDY,
    interval: int = HALVING_INTERVAL,
) -> int:
    """Prefer the node's coinbase (blue scaled payout, red 0); fall back to the schedule."""
    if isinstance(raw, dict) and raw.get("coinbase") not in (None, ""):
        return as_int(raw.get("coinbase"))
    if isinstance(parsed, dict) and parsed.get("coinbase") is not None:
        return as_int(parsed.get("coinbase"))
    return block_reward_base(
        height,
        dag_activation_height=dag_activation_height,
        initial=initial,
        interval=interval,
    )


def parse_block_header(hex_text: str):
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
    # Header-only slices still yield miner/coinbase. Full bodies fill v3/v4 extras.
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


def tx_view(tx: dict, height: int, wallet: str) -> dict:
    sender = str(tx.get("sender") or "")
    receiver = str(tx.get("receiver") or "")
    if sender == wallet and receiver == wallet:
        direction = "self"
    elif sender == wallet:
        direction = "out"
    elif receiver == wallet:
        direction = "in"
    else:
        direction = "other"
    return {
        "hash": str(tx.get("hash") or ""),
        "kind": str(tx.get("kind") or "transfer"),
        "sender": sender,
        "receiver": receiver,
        "amount_base": str(as_int(tx.get("amount"))),
        "fee_base": str(as_int(tx.get("fee"))),
        "height": height,
        "direction": direction,
    }


def chain_snapshot(
    *,
    chain_id,
    height,
    bits,
    hashrate,
    reward,
    interval,
    next_halving,
    wallet_address,
    wallet_balance,
    nonce,
    miner_address,
    miner_balance,
    fee,
    blocks,
    activity,
) -> dict:
    return {
        "chain_id": chain_id,
        "height": height,
        "bits": f"{bits:08x}",
        "difficulty": format_difficulty(bits),
        "hashrate": hashrate,
        "reward_base": str(reward),
        "halving_interval": interval,
        "next_halving_height": next_halving,
        "wallet": {
            "address": wallet_address,
            "balance_base": str(wallet_balance),
            "nonce": nonce,
            "xsat_base": "0",
        },
        "miner": {
            "address": miner_address,
            "balance_base": str(miner_balance),
        },
        "fee_base": str(fee),
        "blocks": blocks,
        "activity": activity,
    }


SYNC_TOLERANCE = 2  # blocks; a node this close to the network height is treated as caught up
SYNC_STALL_SECS = 120  # if a higher claim never delivers connectable blocks, stop pausing mining
SYNC_MSG = "SYNCING: waiting until this node has caught up with the network before mining."


def network_peer_height(peers) -> int | None:
    """Lower median of ready peer heights. One outlier cannot raise the estimate."""
    hs = sorted(
        as_int(p.get("height"))
        for p in (peers or [])
        if p.get("height") is not None and p.get("ready", True)
    )
    if not hs:
        return None
    return hs[(len(hs) - 1) // 2]

ISOLATED_MSG = ("NOT CONNECTED: 0 peers. This node is mining its own private chain, and those blocks "
                "and rewards are not on the TachyonCoin mainnet. Run ./check-miner.sh and see the Mine page.")


def _mainnet_conf_text(data_dir: Path) -> str:
    # The mainnet UI data folder is ~/.tachyoncoin/mainnet-ui; the node config sits next to it.
    for cand in (os.environ.get("TACHYON_NODE_CONF", ""), str(Path(data_dir).parent / "mainnet.conf")):
        if cand and Path(cand).is_file():
            try:
                return Path(cand).read_text()
            except OSError:
                pass
    return ""


def configured_payout(data_dir: Path) -> str | None:
    m = re.search(r'(?m)^miner_payout\s*=\s*"((?:ttchq1|rtchq1|tchq1|ttch1|rtch1|tch1)[0-9a-f]{72})"', _mainnet_conf_text(data_dir))
    return m.group(1) if m else None


def configured_peers(data_dir: Path) -> bool:
    """True when this node is set up to join other nodes (addnode/seednode). A seed with none is exempt."""
    text = _mainnet_conf_text(data_dir)
    for key in ("addnode", "seednode"):
        m = re.search(r'(?m)^' + key + r'\s*=\s*(.*)$', text)
        if m and re.search(r'[A-Za-z0-9]\.[A-Za-z0-9]|:[0-9]', m.group(1).strip().strip('"')):
            return True
    return False


class Bridge:
    def __init__(self, data_dir: Path):
        self.rpc_token = os.environ.get("TACHYON_RPC_TOKEN", "")  # M-3
        self.data_dir = data_dir
        self.wallet = Wallet.load_or_create(data_dir / "wallet.json")
        self.peers = None
        self.peer_height = None  # lower-median height of ready peers (None if unknown)
        self.local_height = None
        self.node_syncing = None  # node's own syncing flag when the RPC reports it
        self.sync_phase = None
        self.sync_progress_pct = None
        self.sync_blocks_per_sec = None
        self.sync_eta_seconds = None
        self.sync_stalled = False
        self._sync_progress_at = time.time()
        self._sync_seen_height = None
        self._sync_stall_latched = False
        self._mu = threading.Lock()
        self.live_ok = False
        self.live = None
        self.live_error = "probing"
        self.rpc_url = None
        self.mining_live = False
        self.mine_error = None
        self._hash_samples = deque(maxlen=64)  # (server seconds, total hashes the node has tried)
        self.hash_supported = None  # None until the node answers, then True or False
        self._bits = 0x207FFFFF
        self._generating = False
        self._fails = 0
        self.sent = []
        self.threads = 1
        self.intensity = 80
        self.session_earn = 0
        self.found = []
        self._reward = INITIAL_SUBSIDY
        self.node_proc = None
        self._stop = threading.Event()
        self.setup = self._load_setup()
        self.preferred = self._load_preferred()
        # On launch a finished setup starts mining on its own (TACHYON_AUTOSTART=0 turns that off).
        # STOP MINING only pauses the miner in this session; the node and its seed port keep running.
        self._autostart_pending = bool(os.environ.get("TACHYON_AUTOSTART", "1") != "0" and self.setup.get("complete"))
        self._probe_fast()
        self._threads = [
            threading.Thread(target=self._poll, name="tachyon-ui-poll", daemon=True),
            threading.Thread(target=self._mine, name="tachyon-ui-mine", daemon=True),
            threading.Thread(target=self._sample_hashes, name="tachyon-ui-hash", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def close(self) -> None:
        self._stop.set()

    def _load_setup(self) -> dict:
        path = self.data_dir / "setup.json"
        setup = {"complete": False, "network": "testnet", "threads": 1, "intensity": 80}
        if path.exists():
            try:
                raw = json.loads(path.read_text())
                if isinstance(raw, dict):
                    setup.update({k: raw[k] for k in setup if k in raw})
            except (OSError, json.JSONDecodeError):
                pass
        network = str(setup.get("network") or "testnet")
        if network not in NETWORK_NAMES:
            network = "testnet"
        setup["network"] = network
        setup["complete"] = bool(setup.get("complete"))
        setup["threads"] = max(1, min(int(setup.get("threads") or 1), 32))
        setup["intensity"] = max(1, min(int(setup.get("intensity") or 80), 100))
        self.threads = setup["threads"]
        self.intensity = setup["intensity"]
        return setup

    def _save_setup(self) -> None:
        path = self.data_dir / "setup.json"
        path.write_text(json.dumps(self.setup, indent=2) + "\n")
        os.chmod(path, 0o600)

    def _load_preferred(self) -> list[str]:
        found = []
        try:
            found.append(rpc_url(self.setup.get("network") or "testnet"))
        except ValueError:
            pass
        env = os.environ.get("TACHYON_RPC", "").strip()
        if env:
            try:
                found.append(local_rpc_url(env))
            except ValueError:
                pass
        saved = self.data_dir / "rpc.url"
        if saved.exists():
            text = saved.read_text().strip()
            if text:
                try:
                    found.append(local_rpc_url(text))
                except ValueError:
                    pass
        for url in DEFAULT_RPCS:
            if url not in found:
                found.append(url)
        return found

    def _probe_fast(self) -> None:
        for candidate in self.preferred:
            try:
                rpc_call(candidate, "tachyoncoin_getChainHead", timeout=0.4)
            except Exception:
                continue
            try:
                self._read_node(candidate)
                return
            except Exception as exc:
                with self._mu:
                    self.live_error = str(exc)

    def set_rpc(self, url: str) -> dict:
        clean = local_rpc_url(url)
        rpc_call(clean, "tachyoncoin_getChainHead", timeout=1.2)
        (self.data_dir / "rpc.url").write_text(clean + "\n")
        with self._mu:
            self.rpc_url = clean
            self.preferred = [clean] + [item for item in self.preferred if item != clean]
        self._refresh(force_url=clean)
        return {"ok": True, "rpc": clean}

    def _isolated(self) -> bool:
        if os.environ.get("TACHYON_ALLOW_ISOLATED", "0") == "1":
            return False
        if self.setup.get("network") != "mainnet":
            return False
        with self._mu:
            peers = self.peers
        return peers == 0 and configured_peers(self.data_dir)

    def _note_sync_height_locked(self, local_h) -> None:
        if local_h is None:
            return
        if self._sync_seen_height is None or local_h > self._sync_seen_height:
            if not self._sync_stall_latched:
                self._sync_progress_at = time.time()
            elif not self.mining_live:
                # Network blocks arrived after a stall: treat this as IBD again.
                self._sync_stall_latched = False
                self._sync_progress_at = time.time()
            self._sync_seen_height = local_h

    def _syncing(self) -> bool:
        """True on mainnet while the node is still catching up with the network."""
        if self.setup.get("network") != "mainnet":
            return False
        with self._mu:
            peers, peer_h, local_h = self.peers, self.peer_height, self.local_height
            node_syncing = self.node_syncing
            stall_latched = self._sync_stall_latched
            progress_at = self._sync_progress_at
        if not peers or local_h is None:
            return False
        if node_syncing is not None:
            return bool(node_syncing)
        if peer_h is None:
            return True  # peers connected but their height is not known yet: do not mine yet
        behind = local_h + SYNC_TOLERANCE < peer_h
        if not behind:
            with self._mu:
                self._sync_stall_latched = False
            return False
        if stall_latched:
            return False
        if progress_at and time.time() - progress_at >= SYNC_STALL_SECS:
            with self._mu:
                self._sync_stall_latched = True
            return False
        return True

    @staticmethod
    def _format_eta(seconds: int | None) -> str:
        if seconds is None or seconds < 0:
            return ""
        secs = int(seconds)
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins, sec = divmod(rem, 60)
        if days > 0:
            return f"{days}d {hours}h"
        if hours > 0:
            return f"{hours}h {mins:02d}m"
        if mins > 0:
            return f"{mins}m {sec:02d}s"
        return f"{sec}s"

    def _sync_text(self) -> str:
        with self._mu:
            local_h, peer_h = self.local_height, self.peer_height
            pct = self.sync_progress_pct
            rate = self.sync_blocks_per_sec
            eta = self.sync_eta_seconds
            stalled = self.sync_stalled
        if peer_h is None:
            return "SYNCING %s / ?" % f"{local_h or 0:,}"
        base = "SYNCING %s / %s" % (f"{local_h or 0:,}", f"{peer_h:,}")
        details = []
        if pct is not None:
            details.append(f"{pct:.1f}%")
        if stalled:
            details.append("STALLED")
        elif rate is not None and rate > 0.0:
            details.append(f"{rate:.1f} blk/s")
            eta_str = self._format_eta(eta)
            if eta_str:
                details.append(f"ETA {eta_str}")
        if details:
            return f"{base} ({', '.join(details)})"
        return base

    def _refresh_found(self, url: str) -> None:
        """Keep only found blocks that are still on the active chain; mark the others orphaned."""
        with self._mu:
            items = [dict(f) for f in self.found]
        changed = False
        for f in items:
            h = f.get("hash") or ""
            if not h:
                continue
            coinbase = None
            try:
                blk = rpc_call(url, "tachyoncoin_getBlockByHash", {"hash": h}, timeout=1.5)
                active, height = True, as_int(blk.get("height"))
                if isinstance(blk, dict) and blk.get("coinbase") not in (None, ""):
                    coinbase = as_int(blk.get("coinbase"))
            except RuntimeError as exc:
                if "main chain" in str(exc) or "no block" in str(exc):
                    active, height = False, f.get("height") or 0
                else:
                    continue  # node busy or older node: leave as is
            except Exception:
                continue
            reward_changed = coinbase is not None and str(coinbase) != str(f.get("reward_base"))
            if f.get("active") != active or (height and f.get("height") != height) or reward_changed:
                f["active"] = active
                if height:
                    f["height"] = height
                if coinbase is not None:
                    f["reward_base"] = str(coinbase)
                changed = True
        if changed:
            with self._mu:
                by_hash = {f.get("hash"): f for f in items}
                new = []
                for cur in self.found:
                    upd = by_hash.get(cur.get("hash"))
                    if upd:
                        cur = dict(cur)
                        cur["active"] = upd.get("active", True)
                        cur["height"] = upd.get("height", cur.get("height", 0))
                        if upd.get("reward_base") is not None:
                            cur["reward_base"] = upd.get("reward_base")
                    new.append(cur)
                self.found = new
                self.session_earn = sum(as_int(f.get("reward_base")) for f in new if f.get("active", True))

    def set_mining(self, on: bool, threads: int | None = None, intensity: int | None = None) -> dict:
        if threads is not None:
            self._apply_controls(threads, intensity if intensity is not None else self.intensity)
        elif intensity is not None:
            self._apply_controls(self.threads, intensity)
        if on and not self._live_now():
            raise RuntimeError("node is offline")
        if on and self._isolated():
            raise RuntimeError(ISOLATED_MSG)
        already_live = self.mining_live
        if on:
            with self._mu:
                self.mine_error = None
                self.mining_live = True
                self._autostart_pending = False
                if not already_live:
                    self.session_earn = 0
                    self.found = []
        else:
            with self._mu:
                self.mining_live = False
                self._autostart_pending = False
        return {"ok": True, "mining": on}

    def _apply_controls(self, threads: int, intensity: int) -> None:
        threads = max(1, min(int(threads), 32))
        intensity = max(1, min(int(intensity), 100))
        with self._mu:
            self.threads = threads
            self.intensity = intensity
        self.setup["threads"] = threads
        self.setup["intensity"] = intensity
        self._save_setup()

    def save_setup(self, network: str, threads: int, intensity: int, complete: bool) -> dict:
        if network not in NETWORK_NAMES:
            raise ValueError("Choose mainnet, testnet or regtest.")
        self._apply_controls(threads, intensity)
        self.setup["network"] = network
        self.setup["complete"] = bool(complete)
        self._save_setup()
        url = rpc_url(network)
        with self._mu:
            self.preferred = [url] + [item for item in self.preferred if item != url]
        return {"ok": True, "setup": dict(self.setup)}

    def create_wallet(self, address_type: str = "tchq1") -> dict:
        path = self.data_dir / "wallet.json"
        if path.exists():
            backup = path.with_name("wallet-previous.json")
            backup.write_bytes(path.read_bytes())
            os.chmod(backup, 0o600)
        scheme = wallet.scheme_for_address_type(address_type)
        created = Wallet.generate(path, scheme=scheme)
        created.save()
        self._swap_wallet(created)
        return {"ok": True, "address": created.address, "scheme": created.scheme}

    def import_wallet(self, secret: str) -> dict:
        text = secret.strip()
        if text.startswith("{"):
            payload = json.loads(text)
            path = self.data_dir / "wallet.json"
            imported = wallet_from_data(payload, path=path)
            imported.save()
            self._swap_wallet(imported)
            return {"ok": True, "address": imported.address}
        text = text.strip().lower()
        if len(text) != 64:
            raise ValueError("key must be 64 hex characters")
        seed = bytes.fromhex(text)
        path = self.data_dir / "wallet.json"
        # Bare 64-hex imports stay Ed25519 so existing backups keep working.
        # ML-DSA-44 wallets are imported from the JSON key file.
        wallet = Wallet(seed, path)
        wallet.save()
        self._swap_wallet(wallet)
        return {"ok": True, "address": wallet.address}

    def _swap_wallet(self, wallet: Wallet) -> None:
        self.wallet = wallet

    def export_wallet(self) -> bytes:
        path = self.data_dir / "wallet.json"
        return path.read_bytes()

    def start_node(self, network: str) -> dict:
        if network not in NETWORK_NAMES:
            raise ValueError("Choose mainnet, testnet or regtest.")
        url = rpc_url(network)
        try:
            rpc_call(url, "tachyoncoin_getChainHead", timeout=0.6)
            self.set_rpc(url)
            self.save_setup(network, self.threads, self.intensity, self.setup.get("complete", False))
            return {"ok": True, "rpc": url, "already": True}
        except Exception:
            pass
        if network == "mainnet":
            raise RuntimeError(MAINNET_ONLY_FROM_SCRIPT)
        binary = find_node(ROOT.parent)
        if binary is None:
            raise RuntimeError("tachyoncoin-node is not built. Run ./ui/start-mining.sh")
        directory = self.data_dir / "nodes" / network
        config = write_leader(directory, self.wallet, network)
        log_path = directory / "node.log"
        log_file = open(log_path, "ab")  # noqa: SIM115 — held for the child process
        proc = subprocess.Popen(
            [str(binary), "--config", str(config)],
            stdout=log_file,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.node_proc = proc
        deadline = time.time() + 8
        last = "node did not answer"
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("the node stopped while starting")
            try:
                rpc_call(url, "tachyoncoin_getChainHead", timeout=0.5)
                self.set_rpc(url)
                self.save_setup(network, self.threads, self.intensity, True)
                return {"ok": True, "rpc": url, "already": False}
            except Exception as exc:
                last = str(exc)
                time.sleep(0.25)
        raise RuntimeError(last)

    def send(self, to: str, amount: str, confirm: bool) -> dict:
        decode_address(to)
        value = parse_amount(amount)
        if value <= 0:
            raise ValueError("amount must be greater than zero")
        if not self._live_now():
            raise RuntimeError("node is offline")
        head = rpc_call(self._require_url(), "tachyoncoin_getChainHead", timeout=4)
        account = rpc_call(
            self._require_url(),
            "tachyoncoin_getAccount",
            {"address": self.wallet.address},
            timeout=4,
        )
        fees = rpc_call(self._require_url(), "tachyoncoin_getFeeSchedule", timeout=4)
        fee = as_int(fees.get("min_fee"), 1)
        try:
            est = rpc_call(
                self._require_url(),
                "tachyoncoin_estimatefee",
                {"weight": self.wallet.transfer_weight_hint(), "scheme": self.wallet.scheme},
                timeout=4,
            )
            fee = max(fee, as_int(est.get("recommended_fee"), fee), as_int(est.get("min_fee"), fee))
        except Exception:
            pass
        balance = as_int(account.get("balance"))
        if value + fee > balance:
            raise ValueError("not enough TCH")
        target = decode_address(to)
        target_text = encode_address(target)
        preview = {
            "ok": True,
            "confirm": False,
            "to": target_text,
            "amount_base": str(value),
            "fee_base": str(fee),
            "balance_after_base": str(balance - value - fee),
        }
        if not confirm:
            return preview
        pq_ctx = b""
        if head.get("stark_pi_mldsa_ctx_next_active") or head.get("pq_sig_ctx") == "TachyonCoin/tx/v6":
            pq_ctx = b"TachyonCoin/tx/v6"
        raw, tx_hash = self.wallet.sign_transfer(
            target_text,
            value,
            fee,
            as_int(account.get("nonce")),
            str(head.get("chain_id") or "tachyoncoin"),
            pq_ctx=pq_ctx,
        )
        result = rpc_call(
            self._require_url(),
            "tachyoncoin_sendTransaction",
            {"tx": raw},
            timeout=20,
        )
        returned = tx_hash
        status = "sent"
        height = 0
        if isinstance(result, dict):
            returned = str(result.get("tx_hash") or tx_hash)
            status = str(result.get("status") or result.get("finality") or "sent")
            height = as_int(result.get("block_height"))
        entry = {
            "hash": returned or tx_hash,
            "kind": "transfer",
            "sender": self.wallet.address,
            "receiver": target_text,
            "amount_base": str(value),
            "fee_base": str(fee),
            "height": height,
            "direction": "out",
        }
        with self._mu:
            self.sent.insert(0, entry)
            del self.sent[24:]
        return {"ok": True, "status": status, "tx_hash": returned or tx_hash, "amount_base": str(value), "fee_base": str(fee)}

    def state(self) -> dict:
        with self._mu:
            live_ok = self.live_ok
            live = self.live
            mining_live = self.mining_live
            rpc_url = self.rpc_url
            error = self.live_error
            mine_error = self.mine_error
            sent = list(self.sent)
            rate = self._measured_rate() if mining_live else 0.0
            hash_supported = self.hash_supported
        if not live_ok or live is None:
            snap = {
                "offline": True,
                "mining": False,
                "chain_id": "",
                "height": None,
                "bits": None,
                "difficulty": None,
                "hashrate": 0.0,
                "hashrate_measured": False,
                "reward_base": None,
                "halving_interval": None,
                "next_halving_height": None,
                "wallet": {
                    "address": self.wallet.address,
                    "balance_base": None,
                    "nonce": None,
                    "xsat_base": None,
                },
                "miner": {"address": None, "balance_base": None},
                "fee_base": None,
                "blocks": [],
                "activity": [],
                "notice": "NODE OFFLINE",
                "rpc": None,
            }
            if error and error != "probing":
                snap["detail"] = error
            earn, found = 0, []
        else:
            snap = dict(live)
            merged = []
            seen = set()
            for item in sent + list(snap.get("activity") or []):
                key = item.get("hash") or ""
                if key in seen:
                    continue
                seen.add(key)
                merged.append(item)
            snap["activity"] = merged[:16]
            snap["offline"] = False
            snap["hashrate"] = rate if rate is not None else 0.0
            snap["hashrate_measured"] = bool(rate is not None)
            snap["hash_supported"] = hash_supported
            snap["mining"] = mining_live
            snap["rpc"] = rpc_url
            snap["notice"] = mine_error or ""
            with self._mu:
                earn, found = self.session_earn, list(self.found)
        snap["session_earn_base"] = str(earn)
        snap["found"] = found
        snap["peers"] = self.peers
        with self._mu:
            snap["peer_height"] = self.peer_height
            snap["sync_phase"] = self.sync_phase
            snap["sync_progress_pct"] = self.sync_progress_pct
            snap["sync_blocks_per_sec"] = self.sync_blocks_per_sec
            snap["sync_eta_seconds"] = self.sync_eta_seconds
            snap["sync_stalled"] = self.sync_stalled
            found_now = list(self.found)
        snap["local_height"] = snap.get("height")
        syncing = self._syncing()
        snap["syncing"] = syncing
        snap["sync_text"] = self._sync_text() if syncing else ""
        snap["found_active"] = sum(1 for f in found_now if f.get("active", True))
        snap["found_orphaned"] = sum(1 for f in found_now if not f.get("active", True))
        isolated = self._isolated()
        snap["isolated"] = isolated
        if isolated:
            snap["notice"] = ISOLATED_MSG
        elif syncing and not snap.get("mining"):
            snap["notice"] = SYNC_MSG
        elif snap.get("notice") in (ISOLATED_MSG, SYNC_MSG):
            snap["notice"] = ""
            with self._mu:
                if self.mine_error == ISOLATED_MSG:
                    self.mine_error = None
        snap["threads"] = self.threads
        snap["intensity"] = self.intensity
        snap["cpu"] = os.cpu_count() or 1
        snap["setup"] = dict(self.setup)
        snap["node_binary"] = find_node(ROOT.parent) is not None
        snap["mainnet_launched"] = self.setup.get("network") == "mainnet"
        snap["command"] = "./ui/start-mining.sh " + str(self.setup.get("network") or "testnet")
        rate_now = float(snap.get("hashrate") or 0) if mining_live else 0.0
        bits = bits_int(snap.get("bits") or "1d00ffff")
        snap["eta_secs"] = (expected_hashes(bits) / rate_now) if rate_now > 0 else None
        return scrub(snap)

    def _measured_rate(self):
        # Hashes per second the node really tried over the last few seconds; None if it cannot report them.
        # Caller holds self._mu.
        if self.hash_supported is not True:
            return None
        samples = list(self._hash_samples)
        if len(samples) < 2:
            return 0.0
        newest_t, newest_n = samples[-1]
        first = samples[0]
        for item in samples:
            if newest_t - item[0] <= 5.0:
                first = item
                break
        dt = newest_t - first[0]
        if dt <= 0.05:
            return 0.0
        return max(0.0, (newest_n - first[1]) / dt)

    def _sample_hashes(self) -> None:
        while not self._stop.is_set():
            with self._mu:
                url = self.rpc_url
                live = self.live_ok
                mining = self.mining_live
            if url and live:
                try:
                    stats = rpc_call(url, "tachyoncoin_gethashstats", timeout=4.0)
                    total = stats.get("hashes_total") if isinstance(stats, dict) else None
                    server_ms = stats.get("server_ms") if isinstance(stats, dict) else None
                    if total is None or server_ms is None:
                        raise ValueError("no hash counter")
                    with self._mu:
                        self.hash_supported = True
                        self._hash_samples.append((int(server_ms) / 1000.0, int(total)))
                except Exception:  # noqa: BLE001 — an older node has no counter
                    with self._mu:
                        if self.hash_supported is None:
                            self.hash_supported = False
            if not mining:
                with self._mu:
                    self._hash_samples.clear()
            self._stop.wait(0.5 if mining else 1.5)

    def _live_now(self) -> bool:
        with self._mu:
            return self.live_ok

    def _require_url(self) -> str:
        with self._mu:
            if not self.rpc_url:
                raise RuntimeError("no node")
            return self.rpc_url

    def _poll(self) -> None:
        while not self._stop.is_set():
            # GB-70: keep refreshing while a generate call is in flight. Local RPC
            # stays responsive during solo mining, and skipping the poll froze the
            # miner screen height for minutes while blocks were still being found.
            try:
                self._refresh()
            except Exception as exc:  # noqa: BLE001 — keep the last good chain on a blip
                self._note_failure(str(exc))
            self._stop.wait(0.9)

    def _note_failure(self, message: str) -> None:
        with self._mu:
            self._fails += 1
            self.live_error = message
            if self._fails >= 3:
                self.live_ok = False

    def _refresh(self, force_url: str | None = None) -> None:
        url = force_url
        if url is None:
            with self._mu:
                url = self.rpc_url
            if url:
                try:
                    self._read_node(url)
                    return
                except Exception:
                    url = None
            for candidate in self.preferred:
                try:
                    self._read_node(candidate)
                    return
                except Exception as exc:
                    with self._mu:
                        self.live_error = str(exc)
                    continue
            with self._mu:
                err = self.live_error or "no node"
            self._note_failure(err)
            return
        self._read_node(url)

    def _read_node(self, url: str) -> None:
        head = rpc_call(url, "tachyoncoin_getChainHead", timeout=5.0)
        supply = rpc_call(url, "tachyoncoin_getsupply", timeout=5.0)
        info = rpc_call(url, "tachyoncoin_getmininginfo", timeout=5.0)
        display_address = self.wallet.address
        if self.setup.get("network") == "mainnet":
            display_address = configured_payout(self.data_dir) or self.wallet.address
        account = rpc_call(url, "tachyoncoin_getAccount", {"address": display_address}, timeout=5.0)
        net = None
        try:
            net = rpc_call(url, "tachyoncoin_getNetworkInfo", timeout=5.0)
            peers = as_int(net.get("inbound")) + as_int(net.get("outbound"))
        except Exception:
            peers = None
        peer_height = None
        node_syncing = None
        sync_phase = None
        sync_progress_pct = None
        sync_blocks_per_sec = None
        sync_eta_seconds = None
        sync_stalled = False
        if isinstance(net, dict) and "peer_height" in net:
            raw_peer_h = net.get("peer_height")
            peer_height = None if raw_peer_h is None else as_int(raw_peer_h)
            if "syncing" in net:
                node_syncing = bool(net.get("syncing"))
            if isinstance(net.get("sync_phase"), str):
                sync_phase = net.get("sync_phase")
            if net.get("sync_progress_pct") is not None:
                try:
                    sync_progress_pct = float(net.get("sync_progress_pct"))
                except (TypeError, ValueError):
                    sync_progress_pct = None
            if net.get("sync_blocks_per_sec") is not None:
                try:
                    sync_blocks_per_sec = float(net.get("sync_blocks_per_sec"))
                except (TypeError, ValueError):
                    sync_blocks_per_sec = None
            if net.get("sync_eta_seconds") is not None:
                try:
                    sync_eta_seconds = int(net.get("sync_eta_seconds"))
                except (TypeError, ValueError):
                    sync_eta_seconds = None
            if "sync_stalled" in net:
                sync_stalled = bool(net.get("sync_stalled"))
        elif peers:
            try:
                pinfo = rpc_call(url, "tachyoncoin_getPeerInfo", timeout=5.0)
                peer_height = network_peer_height(pinfo.get("peers") or [])
            except Exception:
                peer_height = None
        local_height = as_int(head.get("height"))
        with self._mu:
            self.peers = peers
            self.peer_height = peer_height
            self.node_syncing = node_syncing
            self.sync_phase = sync_phase
            self.sync_progress_pct = sync_progress_pct
            self.sync_blocks_per_sec = sync_blocks_per_sec
            self.sync_eta_seconds = sync_eta_seconds
            self.sync_stalled = sync_stalled
            self.local_height = local_height
            self._note_sync_height_locked(local_height)
        try:
            self._refresh_found(url)
        except Exception:
            pass
        try:
            fees = rpc_call(url, "tachyoncoin_getFeeSchedule", timeout=5.0)
            fee = as_int(fees.get("min_fee"), 1)
        except Exception:
            fee = as_int(head.get("min_fee"), 1)
        height = as_int(head.get("height"))
        bits = bits_int(info.get("bits") or "207fffff")
        interval = as_int(supply.get("halving_interval"), HALVING_INTERVAL)
        initial = as_int(supply.get("initial_subsidy"), INITIAL_SUBSIDY)
        dag_height = read_dag_activation_height(head if head.get("dag_activation_height") not in (None, "") else info)
        next_height = height + 1
        scheduled = block_reward_base(
            next_height,
            dag_activation_height=dag_height,
            initial=initial,
            interval=interval,
        )
        if next_height >= dag_height:
            reward = scheduled
        else:
            reward = as_int(supply.get("next_block_reward"), scheduled)
        nxt = as_int(supply.get("next_halving_height"), next_halving_height(height, interval))
        blocks = []
        start = max(0, height - 7)
        for block_height in range(height, start - 1, -1):
            try:
                raw = rpc_call(url, "tachyoncoin_getBlockByHeight", {"height": block_height}, timeout=5.0)
            except Exception:
                continue
            parsed = parse_block_header(str(raw.get("hex") or ""))
            reward_paid = recent_block_reward_base(
                raw,
                parsed,
                block_height,
                dag_activation_height=dag_height,
                initial=initial,
                interval=interval,
            )
            if parsed and parsed.get("miner"):
                miner = parsed["miner"]
            elif raw.get("miner"):
                miner = str(raw.get("miner"))
            else:
                miner = str(head.get("sequencer") or "")
            txs = [tx_view(tx, block_height, self.wallet.address) for tx in (raw.get("txs") or [])]
            blocks.append(
                {
                    "height": block_height,
                    "hash": str(raw.get("hash") or ""),
                    "tx_count": as_int(raw.get("tx_count"), len(txs)),
                    "reward_base": str(reward_paid),
                    "timestamp_ms": as_int(raw.get("timestamp_ms")),
                    "miner": miner,
                    "nonce": parsed["nonce"] if parsed else 0,
                    "bits": f"{parsed['bits']:08x}" if parsed else f"{bits:08x}",
                    "txs": txs,
                }
            )
        miner_address = blocks[0]["miner"] if blocks and blocks[0].get("miner") else str(head.get("sequencer") or "")
        miner_balance = 0
        if miner_address:
            try:
                miner_account = rpc_call(url, "tachyoncoin_getAccount", {"address": miner_address}, timeout=5.0)
                miner_balance = as_int(miner_account.get("balance"))
            except Exception:
                miner_balance = 0
        activity = []
        for block in blocks:
            for tx in block.get("txs") or []:
                if tx["direction"] != "other":
                    activity.append(tx)
        snap = chain_snapshot(
            chain_id=str(head.get("chain_id") or ""),
            height=height,
            bits=bits,
            hashrate=0.0,
            reward=reward,
            interval=interval,
            next_halving=nxt,
            wallet_address=str(account.get("address") or display_address),
            wallet_balance=as_int(account.get("balance")),
            nonce=as_int(account.get("nonce")),
            miner_address=miner_address,
            miner_balance=miner_balance,
            fee=fee,
            blocks=blocks,
            activity=activity[:16],
        )
        snap["xsat_base"] = str(as_int(account.get("xsat")))
        snap["wallet"]["xsat_base"] = snap["xsat_base"]
        with self._mu:
            self.rpc_url = url
            self.live_ok = True
            self.live = snap
            self.live_error = None
            self._fails = 0
            self._bits = bits_int(info.get("next_bits") or info.get("bits") or bits)
            self._reward = reward

    def _mine(self) -> None:
        while not self._stop.is_set():
            with self._mu:
                live_on = self.mining_live and self.live_ok
                url = self.rpc_url
                bits = self._bits
                threads = self.threads
                intensity = self.intensity
                reward = self._reward
            pause = max(0.08, (100 - intensity) / 100.0 * 1.5)
            syncing_now = self._syncing()
            with self._mu:
                if self._autostart_pending and self.live_ok and self.rpc_url and self.peers is None:
                    pass  # wait until the peer count is known
                elif self._autostart_pending and self.live_ok and self.rpc_url and syncing_now:
                    pass  # wait until the node has caught up with its peers
                elif self._autostart_pending and self.live_ok and self.rpc_url:
                    self._autostart_pending = False
                    self.mine_error = None
                    self.mining_live = True
                    self.session_earn = 0
                    self.found = []
                    live_on = True
                    url = self.rpc_url
            if live_on and url and self._isolated():
                with self._mu:
                    self.mining_live = False
                    self.mine_error = ISOLATED_MSG
                live_on = False
            if live_on and url and self._syncing():
                live_on = False  # pause hashing while catching up; mining resumes on its own
            if live_on and url:
                count = max(1, min(int(threads), 8))
                with self._mu:
                    self._generating = True
                try:
                    # One block per node call, so STOP MINING takes effect before the next search starts.
                    for _ in range(count):
                        with self._mu:
                            if not self.mining_live:
                                break
                        if self._syncing():
                            break
                        gen_params = {"blocks": 1}
                        if self.rpc_token:
                            gen_params["token"] = self.rpc_token
                        result = rpc_call(url, "tachyoncoin_generate", gen_params, timeout=120)
                        mined = result.get("blocks") if isinstance(result, dict) else []
                        found_now = []
                        if isinstance(mined, list):
                            for block_hash in mined:
                                found_reward, found_height = reward, 0
                                try:
                                    mined_block = rpc_call(
                                        url, "tachyoncoin_getBlockByHash", {"hash": str(block_hash)}, timeout=2.0
                                    )
                                    if isinstance(mined_block, dict):
                                        found_height = as_int(mined_block.get("height"))
                                        if mined_block.get("coinbase") not in (None, ""):
                                            found_reward = as_int(mined_block.get("coinbase"))
                                except Exception:
                                    pass
                                found_now.append(
                                    {
                                        "height": found_height,
                                        "reward_base": str(found_reward),
                                        "hash": str(block_hash),
                                        "active": True,
                                    }
                                )
                        with self._mu:
                            self.mine_error = None
                            if self.mining_live and found_now:
                                for item in found_now:
                                    self.found.insert(0, item)
                                del self.found[50:]
                                self.session_earn = sum(as_int(f.get("reward_base")) for f in self.found if f.get("active", True))
                except Exception as exc:
                    if "no nonce satisfied" in str(exc):
                        # The node tries 4,000,000 nonces per round. At higher difficulty a round can come up empty;
                        # the next round uses a fresh timestamp, so keep going instead of stopping.
                        pass
                    else:
                        with self._mu:
                            self.mining_live = False
                            self.mine_error = str(exc)
                finally:
                    with self._mu:
                        self._generating = False
                self._stop.wait(pause)
            if not live_on:
                self._stop.wait(0.2)


class UIServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host: str, port: int, bridge: Bridge):
        self.bridge = bridge
        self.ui_host = host
        self.ui_port = port
        super().__init__((host, port), Handler)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s\n" % (fmt % args))

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self.send_error(403)
            return
        parsed = urlparse(self.path)
        if parsed.path == "/api/state":
            self._json(self.server.bridge.state())
            return
        if parsed.path == "/api/wallet/export":
            if not self._origin_ok():
                self.send_error(403)
                return
            data = self.server.bridge.export_wallet()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="wallet.json"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        if parsed.path == "/api/qr.svg":
            self._qr(parse_qs(parsed.query).get("d", [""])[0])
            return
        if parsed.path in ("/", "/index.html"):
            self._file(STATIC / "index.html")
            return
        self._file(self._static_path(parsed.path))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._json({"ok": False, "error": "blocked host"}, status=403)
            return
        if not self._origin_ok():
            self._json({"ok": False, "error": "blocked origin"}, status=403)
            return
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or "0")
        if length > 100_000:
            self._json({"ok": False, "error": "request too large"}, status=413)
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            self._json({"ok": False, "error": "bad json"}, status=400)
            return
        if not isinstance(body, dict):
            self._json({"ok": False, "error": "bad json"}, status=400)
            return
        try:
            if parsed.path == "/api/mine":
                threads = body.get("threads")
                intensity = body.get("intensity")
                result = self.server.bridge.set_mining(
                    bool(body.get("on")),
                    int(threads) if threads is not None else None,
                    int(intensity) if intensity is not None else None,
                )
            elif parsed.path == "/api/setup":
                result = self.server.bridge.save_setup(
                    str(body.get("network") or "testnet"),
                    int(body.get("threads") or 1),
                    int(body.get("intensity") or 80),
                    bool(body.get("complete")),
                )
            elif parsed.path == "/api/wallet/create":
                result = self.server.bridge.create_wallet(
                    str(body.get("type") or body.get("address_type") or "tchq1")
                )
            elif parsed.path == "/api/wallet/import":
                result = self.server.bridge.import_wallet(str(body.get("secret") or ""))
            elif parsed.path == "/api/node/start":
                result = self.server.bridge.start_node(str(body.get("network") or "testnet"))
            elif parsed.path == "/api/send":
                result = self.server.bridge.send(
                    str(body.get("to") or ""),
                    str(body.get("amount") or ""),
                    bool(body.get("confirm")),
                )
            elif parsed.path == "/api/rpc":
                result = self.server.bridge.set_rpc(str(body.get("url") or ""))
            else:
                self._json({"ok": False, "error": "unknown path"}, status=404)
                return
        except Exception as exc:  # noqa: BLE001 — returned to the page as a short error
            self._json({"ok": False, "error": scrub(str(exc))}, status=400)
            return
        self._json(scrub(result))

    def _host_ok(self) -> bool:
        # H-5: reject DNS-rebinding. The Host header must be loopback (any port).
        # Low #28: an empty or missing Host header is rejected too.
        host = (self.headers.get("Host") or "").strip()
        name = host.rsplit(":", 1)[0] if ":" in host and not host.endswith("]") else host
        name = name.strip("[]")
        return name in ("127.0.0.1", "localhost", "::1")

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        allowed = {
            f"http://{host}",
            f"http://127.0.0.1:{self.server.ui_port}",
            f"http://localhost:{self.server.ui_port}",
        }
        return origin in allowed

    def _static_path(self, url_path: str) -> Path:
        rel = unquote(url_path).lstrip("/")
        path = (STATIC / rel).resolve()
        if not path.is_relative_to(STATIC.resolve()) or not path.is_file():
            return STATIC / "__missing__"
        return path

    def _file(self, path: Path) -> None:
        if not path.is_file():
            self.send_error(404)
            return
        data = path.read_bytes()
        kind = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".ttf": "font/ttf",
            ".txt": "text/plain; charset=utf-8",
        }.get(path.suffix.lower(), "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, payload, status=200) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _qr(self, text: str) -> None:
        text = text.strip()
        if not text or len(text) > 200:
            self.send_error(400)
            return
        try:
            decode_address(text)
        except ValueError:
            self.send_error(400)
            return
        qr = segno.make(text, error="m", micro=False)
        import io

        buf = io.BytesIO()
        qr.save(buf, kind="svg", scale=4, border=2, dark="#04180a", light="#c8ffb0", xmldecl=False)
        data = buf.getvalue()
        if isinstance(data, str):
            data = data.encode()
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the TachyonCoin CRT wallet on loopback.")
    parser.add_argument("--host", default=os.environ.get("TACHYON_UI_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("TACHYON_UI_PORT", "8080")))
    parser.add_argument("--data", default=os.environ.get("TACHYON_UI_DATA", str(ROOT / "data")))
    args = parser.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("refusing to bind a public address")
    bridge = Bridge(Path(args.data))
    try:
        server = UIServer(args.host, args.port, bridge)
    except OSError as exc:
        sys.exit(f"cannot listen on {args.host}:{args.port}: {exc}")
    print(f"TachyonCoin UI on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping", flush=True)
    finally:
        bridge.close()
        server.server_close()


if __name__ == "__main__":
    main()
