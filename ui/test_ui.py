"""Checks for the CRT wallet bridge. No node required."""

import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import wallet
from wallet import Wallet, decode_address, encode_address, format_difficulty, parse_amount, subsidy_at
from proxy import (
    DAG_ACTIVATION_HEIGHT,
    DAG_EMISSION_SCALE,
    Bridge,
    UIServer,
    block_reward_base,
    parse_block_header,
    read_dag_activation_height,
    recent_block_reward_base,
    scrub,
    network_peer_height,
    SYNC_STALL_SECS,
)

ROOT = Path(__file__).resolve().parent
BANNED = re.compile(r"bitcoin|\bBTC\b", re.I)


def test_rfc_ed25519():
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    w = Wallet(seed)
    assert w.public.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = w.private.sign(b"")
    assert sig.hex().startswith("e5564300c360ac72")
    Ed25519PublicKey.from_public_bytes(w.public).verify(sig, b"")


def test_default_wallet_is_mldsa44_and_legacy_ed25519_still_loads():
    created = Wallet.generate()
    assert created.scheme == wallet.SCHEME_MLDSA44
    assert created.address.startswith("tchq1")
    assert decode_address(created.address) == created.public
    raw, tx_hash = created.sign_transfer(created.address, 1, 4, 0, "tachyoncoin")
    blob = bytes.fromhex(raw)
    assert blob.startswith(b"TACH.tx.v3")
    assert blob[10] == 1
    assert len(blob) > 3800
    explicit_legacy = Wallet.generate(scheme=wallet.scheme_for_address_type("tch1"))
    assert explicit_legacy.scheme == wallet.SCHEME_ED25519
    assert explicit_legacy.address.startswith("tch1")
    assert not explicit_legacy.address.startswith("tchq1")
    legacy = Wallet(bytes([7]) * 32)
    assert legacy.scheme == wallet.SCHEME_ED25519
    assert legacy.address.startswith("tch1")
    raw_legacy, _ = legacy.sign_transfer(legacy.address, 1, 4, 0, "tachyoncoin")
    assert bytes.fromhex(raw_legacy).startswith(b"TACH.tx.v2")
    path = Path("/tmp/tachyon-ui-default-wallet.json")
    if path.exists():
        path.unlink()
    fresh = Wallet.load_or_create(path)
    assert fresh.scheme == wallet.SCHEME_MLDSA44
    assert fresh.address.startswith("tchq1")
    loaded = Wallet.load_or_create(path)
    assert loaded.address == fresh.address
    path.unlink()
    legacy_path = Path("/tmp/tachyon-ui-legacy-wallet.json")
    if legacy_path.exists():
        legacy_path.unlink()
    made_legacy = Wallet.load_or_create(legacy_path, scheme=wallet.SCHEME_ED25519)
    assert made_legacy.address.startswith("tch1")
    legacy_path.unlink()


def test_default_tchq1_wallet_signs_before_and_after_ctx_activation():
    created = Wallet.generate()
    assert created.address.startswith("tchq1")
    raw_before, _ = created.sign_transfer(created.address, 1, 4, 0, "tachyoncoin", pq_ctx=b"")
    raw_after, _ = created.sign_transfer(
        created.address, 1, 4, 0, "tachyoncoin", pq_ctx=wallet.PQ_TX_CTX_V2
    )
    before = bytes.fromhex(raw_before)
    after = bytes.fromhex(raw_after)
    assert before.startswith(b"TACH.tx.v3")
    assert after.startswith(b"TACH.tx.v3")
    assert before != after
    assert before[-wallet.PQ_SIG_BYTES:] != after[-wallet.PQ_SIG_BYTES:]
    # Height 160000 selects TachyonCoin/tx/v6. Empty ctx remains the pre-activation signature.
    assert wallet.PQ_TX_CTX_V2 == b"TachyonCoin/tx/v6"


def test_ui_create_wallet_defaults_to_tchq1_and_legacy_option_makes_tch1():
    data = Path("/tmp/tachyon-ui-create-wallet")
    if data.exists():
        for child in data.glob("*"):
            child.unlink()
    data.mkdir(parents=True, exist_ok=True)
    bridge = Bridge(data)
    try:
        created = bridge.create_wallet()
        assert created["address"].startswith("tchq1")
        assert created["scheme"] == wallet.SCHEME_MLDSA44
        legacy = bridge.create_wallet("tch1")
        assert legacy["address"].startswith("tch1")
        assert not legacy["address"].startswith("tchq1")
        assert legacy["scheme"] == wallet.SCHEME_ED25519
        again = bridge.create_wallet("legacy")
        assert again["address"].startswith("tch1")
        default_again = bridge.create_wallet("tchq1")
        assert default_again["address"].startswith("tchq1")
    finally:
        bridge.close()


def test_address_roundtrip_and_amounts():
    w = Wallet(bytes([7]) * 32)
    assert decode_address(w.address) == w.public
    assert w.address.startswith("tch1")
    assert parse_amount("12,350") == 12350 * wallet.DECIMALS
    assert parse_amount("0.00000001") == 1
    assert subsidy_at(0) == 5_000_000_000
    assert subsidy_at(300_000) == 2_500_000_000
    assert subsidy_at(299_999) == 5_000_000_000
    assert format_difficulty(0x1D00FFFF) == "1.0000"
    try:
        parse_amount("1.123456789")
        raise AssertionError("expected rejection")
    except ValueError:
        pass
    try:
        decode_address("tch1" + "ab" * 36)
        raise AssertionError("expected rejection")
    except ValueError:
        pass
    example = "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6"
    raw = decode_address(example)
    assert encode_address(raw) == example
    assert encode_address(raw, "ttchq1").startswith("ttchq1")
    assert encode_address(raw, "rtchq1").startswith("rtchq1")
    assert decode_address(encode_address(raw, "ttchq1")) == raw
    assert decode_address(encode_address(raw, "rtchq1")) == raw


def test_solo_payout_scripts_accept_tchq1():
    example = "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6"
    decode_address(example)
    start_miner = (ROOT.parent / "miner-package" / "start-miner.sh").read_text()
    assert "decode_address" in start_miner
    start_mining = (ROOT / "start-mining.sh").read_text()
    assert "decode_address(payout)" in start_mining
    guide = (ROOT.parent / "miner-package" / "MINING-GUIDE.md").read_text()
    assert "tchq1PASTE_YOUR_ADDRESS_HERE" in guide
    minerwallet = (ROOT.parent / "miner-package" / "ui" / "minerwallet.py").read_text()
    assert "tchq1" in minerwallet
    assert "--type tchq1|tch1" in minerwallet
    start_miner_text = (ROOT.parent / "miner-package" / "start-miner.sh").read_text()
    assert 'TACHYON_WALLET_TYPE:-tchq1' in start_miner_text
    assert "^tch1[0-9a-f]{72}$" not in start_miner_text
    start_mining = (ROOT / "start-mining.sh").read_text()
    assert 're.fullmatch(r"tch1[0-9a-f]{72}"' not in start_mining
    check_miner = (ROOT.parent / "miner-package" / "check-miner.sh").read_text()
    assert "tchq1" in check_miner
    html = (ROOT / "static" / "index.html").read_text()
    assert "LEGACY KEY" in html
    js = (ROOT / "static" / "app.js").read_text()
    assert 'createWallet("tchq1")' in js
    assert 'createWallet("tch1")' in js


def test_wallet_cli_default_is_tchq1_and_explicit_tch1_still_works():
    import json
    import subprocess

    wallet_bin = ROOT.parent / "build" / "tachyoncoin-wallet"
    if not wallet_bin.is_file():
        raise AssertionError("tachyoncoin-wallet is not built")
    out_dir = Path("/tmp/tachyon-ui-cli-wallets")
    out_dir.mkdir(parents=True, exist_ok=True)
    default_path = out_dir / "default.json"
    typed_pq = out_dir / "typed-pq.json"
    typed_legacy = out_dir / "typed-legacy.json"
    flag_legacy = out_dir / "flag-legacy.json"
    for path in (default_path, typed_pq, typed_legacy, flag_legacy):
        if path.exists():
            path.unlink()

    def run(args):
        proc = subprocess.run([str(wallet_bin), *args], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr
        return proc.stdout.strip()

    default_addr = run(["keygen", "--quiet", "--out", str(default_path)])
    assert default_addr.startswith("tchq1")
    default_data = json.loads(default_path.read_text())
    assert default_data["scheme"] == "ml-dsa-44"
    assert default_data["address"] == default_addr

    pq_addr = run(["keygen", "--type", "tchq1", "--quiet", "--out", str(typed_pq)])
    assert pq_addr.startswith("tchq1")

    legacy_addr = run(["keygen", "--type", "tch1", "--quiet", "--out", str(typed_legacy)])
    assert legacy_addr.startswith("tch1")
    assert not legacy_addr.startswith("tchq1")
    legacy_data = json.loads(typed_legacy.read_text())
    assert legacy_data["scheme"] == "ed25519"

    flag_addr = run(["keygen", "--ed25519", "--quiet", "--out", str(flag_legacy)])
    assert flag_addr.startswith("tch1")

    bad = subprocess.run(
        [str(wallet_bin), "keygen", "--type", "btc1", "--out", str(out_dir / "bad.json")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0


def test_miner_resolve_defaults_to_tchq1_and_type_tch1_still_works():
    import subprocess

    minerwallet = ROOT.parent / "miner-package" / "ui" / "minerwallet.py"
    home_default = Path("/tmp/tachyon-miner-default-home")
    home_legacy = Path("/tmp/tachyon-miner-legacy-home")
    for home in (home_default, home_legacy):
        if home.exists():
            for child in sorted(home.rglob("*"), reverse=True):
                if child.is_file():
                    child.unlink()
                elif child.is_dir():
                    child.rmdir()
            home.rmdir()
    env = os.environ.copy()
    env.pop("TACHYON_WALLET_TYPE", None)
    created = subprocess.run(
        ["python3", str(minerwallet), "resolve", str(home_default), "--type", "tchq1"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert created.returncode == 0, created.stderr
    addr, mode, state = created.stdout.split()
    assert addr.startswith("tchq1")
    assert mode == "local"
    assert state == "new"
    reused = subprocess.run(
        ["python3", str(minerwallet), "resolve", str(home_default)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert reused.returncode == 0, reused.stderr
    assert reused.stdout.split()[0] == addr
    assert reused.stdout.split()[2] == "reused"

    legacy = subprocess.run(
        ["python3", str(minerwallet), "resolve", str(home_legacy), "--type", "tch1"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert legacy.returncode == 0, legacy.stderr
    legacy_addr = legacy.stdout.split()[0]
    assert legacy_addr.startswith("tch1")
    assert not legacy_addr.startswith("tchq1")


def test_solo_miner_launcher_accepts_tchq1_and_tch1_and_rejects_bad_checksum():
    import subprocess

    start = ROOT.parent / "miner-package" / "start-miner.sh"
    good_pq = "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6"
    good_legacy = "tch139704244c161bdb256beba1b9ddebb79b571538f74c3fb89967cbb520b46b22d82f599e1"
    decode_address(good_pq)
    decode_address(good_legacy)
    bad_pq = good_pq[:-1] + ("0" if good_pq[-1] != "0" else "1")
    bad_legacy = good_legacy[:-1] + ("0" if good_legacy[-1] != "0" else "1")

    def run(addr):
        return subprocess.run(
            ["bash", str(start), addr],
            cwd=str(ROOT.parent / "miner-package"),
            capture_output=True,
            text=True,
            check=False,
        )

    for bad in (bad_pq, bad_legacy, "tchq1notanaddress", "tch1" + ("a" * 72)):
        proc = run(bad)
        assert proc.returncode == 2, (bad, proc.returncode, proc.stderr)
        assert "not a TachyonCoin address" in proc.stderr

    # Valid addresses are accepted by the same checksum and account-type check
    # the launcher uses. Do not start a node from this unit test.
    decode_address(good_pq)
    decode_address(good_legacy)
    start_text = start.read_text()
    assert "decode_address(sys.argv[1])" in start_text


def test_pack_miner_zip_defaults_to_tchq1_and_accepts_both_address_types():
    import subprocess
    import zipfile

    pack = ROOT.parent / "scripts" / "pack-miner-zip.sh"
    out = Path("/tmp/tachyoncoin-miner-mainnet-test.zip")
    if out.exists():
        out.unlink()
    proc = subprocess.run(["bash", str(pack), str(out)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert out.is_file()
    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
        start = zf.read("tachyoncoin-miner/start-miner.sh").decode()
        wallet = zf.read("tachyoncoin-miner/ui/wallet.py").decode()
        minerwallet = zf.read("tachyoncoin-miner/ui/minerwallet.py").decode()
        start_mining = zf.read("tachyoncoin-miner/ui/start-mining.sh").decode()
        check = zf.read("tachyoncoin-miner/check-miner.sh").decode()
    assert "tachyoncoin-miner/ui/wallet.py" in names
    assert "tachyoncoin-miner/ui/minerwallet.py" in names
    assert "decode_address" in start
    assert "^tch1[0-9a-f]{72}$" not in start
    assert 'DEFAULT_SCHEME = SCHEME_MLDSA44' in wallet
    assert "tchq1" in minerwallet
    assert "decode_address(payout)" in start_mining
    assert "tchq1" in check
    assert 're.fullmatch(r"tch1[0-9a-f]{72}"' not in start_mining


def test_sync_guard_pauses_mining_while_behind_peers():
    data = Path("/tmp/tachyon-ui-sync-guard")
    data.mkdir(parents=True, exist_ok=True)
    bridge = Bridge(data)
    try:
        bridge._stop.set()
        bridge.setup = {"network": "mainnet"}
        with bridge._mu:
            bridge.peers = 1
            bridge.peer_height = 20
            bridge.local_height = 10
        assert bridge._syncing() is True
        with bridge._mu:
            bridge.local_height = 19
        assert bridge._syncing() is False
        with bridge._mu:
            bridge.peers = 0
            bridge.local_height = 10
        assert bridge._syncing() is False
    finally:
        bridge.close()


def test_sync_text_includes_progress_rate_and_eta():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        bridge = Bridge(Path(td))
        with bridge._mu:
            bridge.local_height = 42100
            bridge.peer_height = 181300
            bridge.sync_progress_pct = 23.22
            bridge.sync_blocks_per_sec = 34.1
            bridge.sync_eta_seconds = 4082
            bridge.sync_stalled = False
        txt = bridge._sync_text()
        assert "42,100 / 181,300" in txt, txt
        assert "23.2%" in txt, txt
        assert "34.1 blk/s" in txt, txt
        assert "ETA 1h 08m" in txt, txt

        with bridge._mu:
            bridge.sync_stalled = True
        stalled_txt = bridge._sync_text()
        assert "STALLED" in stalled_txt, stalled_txt


def test_sync_guard_ignores_single_outlier_peer_height():
    data = Path("/tmp/tachyon-ui-sync-outlier")
    data.mkdir(parents=True, exist_ok=True)
    bridge = Bridge(data)
    try:
        bridge._stop.set()
        bridge.setup = {"network": "mainnet"}
        honest = [
            {"height": 26909, "ready": True},
            {"height": 26909, "ready": True},
            {"height": 26955, "ready": True},
        ]
        assert network_peer_height(honest) == 26909
        with bridge._mu:
            bridge.peers = 3
            bridge.peer_height = network_peer_height(honest)
            bridge.local_height = 26909
            bridge.node_syncing = None
        assert bridge._syncing() is False
        ibd = [
            {"height": 26909, "ready": True},
            {"height": 26909, "ready": True},
            {"height": 26955, "ready": True},
        ]
        with bridge._mu:
            bridge.peer_height = network_peer_height(ibd)
            bridge.local_height = 5000
        assert bridge._syncing() is True
        with bridge._mu:
            bridge.node_syncing = False
            bridge.peer_height = 26955
            bridge.local_height = 26909
        assert bridge._syncing() is False
        with bridge._mu:
            bridge.node_syncing = True
            bridge.local_height = 5000
            bridge.peer_height = 26909
        assert bridge._syncing() is True
    finally:
        bridge.close()


def test_sync_guard_stall_unconnectable_peer_does_not_deadlock():
    data = Path("/tmp/tachyon-ui-sync-stall")
    data.mkdir(parents=True, exist_ok=True)
    bridge = Bridge(data)
    try:
        bridge._stop.set()
        bridge.setup = {"network": "mainnet"}
        with bridge._mu:
            bridge.peers = 1
            bridge.peer_height = 26955
            bridge.local_height = 26909
            bridge.node_syncing = None
            bridge._sync_progress_at = __import__("time").time()
            bridge._sync_stall_latched = False
        assert bridge._syncing() is True
        with bridge._mu:
            bridge._sync_progress_at = __import__("time").time() - (SYNC_STALL_SECS + 1)
        assert bridge._syncing() is False
        with bridge._mu:
            bridge.local_height = 26910
            bridge.mining_live = True
            bridge._note_sync_height_locked(26910)
        assert bridge._syncing() is False
    finally:
        bridge.close()


def test_offline_rejects_mining_and_bad_address():
    data = Path("/tmp/tachyon-ui-offline")
    data.mkdir(parents=True, exist_ok=True)
    for child in data.iterdir():
        if child.is_file():
            child.unlink()
    bridge = Bridge(data)
    try:
        bridge._stop.set()
        with bridge._mu:
            bridge.live_ok = False
            bridge.live = None
            bridge.mining_live = False
        state = bridge.state()
        assert state["offline"] is True
        assert state["wallet"]["balance_base"] is None
        assert state["hashrate"] == 0.0
        assert state["hashrate_measured"] is False
        assert "demo" not in state
        try:
            bridge.send("not-an-address", "1", False)
            raise AssertionError("bad address accepted")
        except ValueError:
            pass
        target = encode_address(Wallet(bytes([9]) * 32).public)
        try:
            bridge.send(target, "1.25", False)
            raise AssertionError("send ran without a node")
        except RuntimeError as exc:
            assert "offline" in str(exc)
        try:
            bridge.set_mining(True)
            raise AssertionError("mining started without a node")
        except RuntimeError as exc:
            assert "offline" in str(exc)
    finally:
        bridge.close()


def _encode_block(magic: bytes, *, height: int, coinbase: int, miner: bytes, nonce: int = 99,
                  message: str = "", parents=None, timestamp_ms: int = 1234) -> bytes:
    chain = b"node"
    raw = bytearray(magic)
    raw += len(chain).to_bytes(2, "little") + chain
    raw += height.to_bytes(8, "little")
    raw += bytes(32)
    raw += (1).to_bytes(8, "little")
    raw += timestamp_ms.to_bytes(8, "little")
    raw += bytes(32) + bytes(32)
    raw += (0).to_bytes(4, "little")
    raw += coinbase.to_bytes(8, "little")
    raw += (0x1D00FFFF).to_bytes(4, "little")
    raw += nonce.to_bytes(4, "little")
    raw += miner
    raw += (0).to_bytes(4, "little")  # tx count
    if magic in (b"TACH.block.v3", b"TACH.block.v4"):
        msg = message.encode()
        raw += len(msg).to_bytes(2, "little") + msg
    if magic == b"TACH.block.v4":
        parents = list(parents or [bytes([0x11]) * 32, bytes([0x22]) * 32])
        raw += len(parents).to_bytes(4, "little")
        for parent in parents:
            raw += parent
    raw += bytes(64)
    return bytes(raw)


def test_block_header_and_scrub():
    # Minimal header through the miner field. Trailing bytes are ignored.
    chain = b"node"
    raw = bytearray(b"TACH.block.v2")
    raw += len(chain).to_bytes(2, "little") + chain
    raw += (7).to_bytes(8, "little")
    raw += bytes(32)
    raw += (1).to_bytes(8, "little")
    raw += (1234).to_bytes(8, "little")
    raw += bytes(32) + bytes(32)
    raw += (0).to_bytes(4, "little")
    raw += (5_000_000_000).to_bytes(8, "little")
    raw += (0x1D00FFFF).to_bytes(4, "little")
    raw += (99).to_bytes(4, "little")
    miner = Wallet(bytes([3]) * 32).public
    raw += miner
    parsed = parse_block_header(raw.hex())
    assert parsed["height"] == 7
    assert parsed["coinbase"] == 5_000_000_000
    assert parsed["nonce"] == 99
    assert parsed["miner"] == encode_address(miner)
    assert scrub("talks to Bitcoin") == "talks to settlement"


def test_proxy_parses_tach_block_v4():
    miner = Wallet(bytes([3]) * 32).public
    parents = [bytes([0x11]) * 32, bytes([0x22]) * 32]
    raw = _encode_block(
        b"TACH.block.v4",
        height=14_700,
        coinbase=8_333_333,
        miner=miner,
        message="dag",
        parents=parents,
    )
    parsed = parse_block_header(raw.hex())
    assert parsed is not None
    assert parsed["version"] == "TACH.block.v4"
    assert parsed["height"] == 14_700
    assert parsed["coinbase"] == 8_333_333
    assert parsed["miner"] == encode_address(miner)
    assert parsed["coinbase_message"] == "dag"
    assert parsed["parent_hashes"] == [p.hex() for p in parents]
    red = parse_block_header(_encode_block(b"TACH.block.v4", height=14_701, coinbase=0, miner=miner).hex())
    assert red["coinbase"] == 0
    assert red["miner"] == encode_address(miner)


def test_gateway_parses_tach_block_v4_and_indexes_reward():
    import gateway

    miner_wallet = Wallet(bytes([4]) * 32)
    parents = [bytes([0x33]) * 32]
    raw = _encode_block(
        b"TACH.block.v4",
        height=14_700,
        coinbase=8_333_333,
        miner=miner_wallet.public,
        message="blue",
        parents=parents,
    )
    parsed = gateway.parse_header(raw.hex())
    assert parsed is not None
    assert parsed["height"] == 14_700
    assert parsed["coinbase"] == 8_333_333
    assert parsed["miner"] == miner_wallet.address
    assert parsed["timestamp_ms"] == 1234
    wire = gateway.parse_block_wire(raw.hex())
    assert wire is not None
    assert wire["version"] == 4
    assert wire["height"] == 14_700
    assert wire["coinbase"] == 8_333_333
    assert wire["miner"] == miner_wallet.address
    assert wire["parent_hashes"] == [parents[0].hex()]
    assert wire["coinbase_message"] == "blue"

    index = gateway.Index("http://127.0.0.1:1", gateway.DexStore(":memory:"))
    index._ingest({
        "height": 14_700,
        "hash": "ab" * 32,
        "timestamp_ms": 1,
        "hex": raw.hex(),
        "coinbase": "8333333",
        "miner": miner_wallet.address,
        "txs": [],
    })
    hist = index.history(miner_wallet.address, 10)
    assert hist["count"] == 1
    assert hist["txs"][0]["kind"] == "reward"
    assert hist["txs"][0]["amount"] == "8333333"

    red_raw = _encode_block(b"TACH.block.v4", height=14_701, coinbase=0, miner=miner_wallet.public)
    index._ingest({
        "height": 14_701,
        "hash": "cd" * 32,
        "timestamp_ms": 2,
        "hex": red_raw.hex(),
        "coinbase": "0",
        "miner": miner_wallet.address,
        "txs": [],
    })
    hist = index.history(miner_wallet.address, 10)
    # Zero-coinbase DAG red blocks are parsed, but they are not indexed as rewards.
    assert hist["count"] == 1
    assert hist["txs"][0]["amount"] == "8333333"
    assert index.height == 14_701


def test_block_reward_before_and_after_dag_activation():
    assert DAG_ACTIVATION_HEIGHT == 14_700
    assert DAG_EMISSION_SCALE == 600
    assert read_dag_activation_height({}) == 14_700
    assert read_dag_activation_height({"dag_activation_height": 20}) == 20
    assert block_reward_base(14_699) == 5_000_000_000
    assert block_reward_base(14_700) == 8_333_333
    assert block_reward_base(14_700) == 5_000_000_000 // 600
    assert f"{8_333_333 / wallet.DECIMALS:.8f}" == "0.08333333"
    assert block_reward_base(14_700, is_blue=False) == 0
    # Node coinbase wins for recent blocks, including a red-block zero payout.
    assert recent_block_reward_base({"coinbase": "8333333"}, None, 14_700) == 8_333_333
    assert recent_block_reward_base({"coinbase": "0"}, {"coinbase": 8_333_333}, 14_701) == 0
    assert recent_block_reward_base({}, None, 100) == 5_000_000_000
    assert recent_block_reward_base({}, None, 14_700) == 8_333_333


def test_http_offline_page():
    data = Path("/tmp/tachyon-ui-http")
    data.mkdir(parents=True, exist_ok=True)
    bridge = Bridge(data)
    server = UIServer("127.0.0.1", 0, bridge)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
        assert "SYSTEM STATUS" in page and "START MINING" in page
        assert "DEMO" not in page
        assert BANNED.search(page) is None
        import json
        state = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state"))
        assert "demo" not in state
        assert "offline" in state
        if state["offline"]:
            assert state["wallet"]["balance_base"] is None
            assert state["hashrate"] in (None, 0.0)
        qr = urllib.request.urlopen(
            f"http://127.0.0.1:{port}/api/qr.svg?d={bridge.wallet.address}"
        ).read()
        assert qr.startswith(b"<svg")
        css = urllib.request.urlopen(f"http://127.0.0.1:{port}/style.css").read()
        assert b"Press Start 2P" in css
    finally:
        server.shutdown()
        bridge.close()


def test_node_config_testnet_and_regtest():
    from nodecfg import rpc_url, write_leader
    assert rpc_url("mainnet") == "http://127.0.0.1:9732"
    assert rpc_url("testnet") == "http://127.0.0.1:19732"
    try:
        rpc_url("nonsense")
        raise AssertionError("unknown network was accepted")
    except ValueError:
        pass
    data = Path("/tmp/tachyon-ui-nodecfg")
    wallet = Wallet(bytes([5]) * 32)
    path = write_leader(data, wallet, "regtest")
    text = path.read_text()
    assert 'miner_payout = "' + wallet.address + '"' in text
    assert 'listen = "127.0.0.1:29732"' in text
    assert "mainnet" not in text
    pq = Wallet.generate()
    pq_path = write_leader(Path("/tmp/tachyon-ui-nodecfg-pq"), pq, "regtest")
    pq_text = pq_path.read_text()
    assert pq.address.startswith("tchq1")
    assert 'miner_payout = "' + pq.address + '"' in pq_text
    assert "pq_activation_height = 1" in pq_text


def test_mainnet_config_is_filled_locally_and_stays_safe():
    from nodecfg import MAINNET_GENESIS_HASH, fill_mainnet_config, write_leader
    template = (ROOT.parent / "config" / "tachyoncoin.mainnet.conf").read_text()
    roles = {name: Wallet(bytes([index + 20]) * 32) for index, name in enumerate(["sequencer", "prover", "faucet", "federation", "payout"])}
    keys = {name: {"secret_hex": w.seed.hex(), "address": w.address} for name, w in roles.items()}
    text = fill_mainnet_config(template, Path("/tmp/tachyon-mainnet-test/chain"), keys)
    lines = text.splitlines()
    assert 'network = "mainnet"' in lines
    assert 'chain_id = "tachyoncoin"' in lines
    assert 'listen = "127.0.0.1:9732"' in lines
    assert 'p2p_listen = "0.0.0.0:9733"' in lines
    assert "enable_faucet = false" in lines
    assert 'miner_payout = "' + roles["payout"].address + '"' in lines
    assert 'sequencer_secret = "' + roles["sequencer"].seed.hex() + '"' in lines
    assert 'sequencer = "' + roles["sequencer"].address + '"' in lines
    assert "amount = 0" in lines
    assert "mine = false" in lines
    # Anchoring and the bridge stay off, and the bridge keeps no keys.
    section = {}
    current = ""
    for line in lines:
        if line.startswith("["):
            current = line
        elif "=" in line and not line.startswith("#"):
            section.setdefault(current, {})[line.split("=")[0].strip()] = line.split("=", 1)[1].strip()
    assert section["[bridge]"]["enable"] == "false"
    assert section["[bridge]"]["sign_wifs"] == "[]"
    anchor = [value for name, value in section.items() if name not in ("", "[consensus]", "[mempool]", "[genesis]", "[keys]", "[bridge]", "[[genesis.allocations]]")]
    assert len(anchor) == 1 and anchor[0]["enable"] == "false" and anchor[0]["allow_mainnet"] == "false"
    assert anchor[0]["rpc_url"] == '""'
    # Consensus numbers are the template's, untouched.
    template_consensus = [l for l in template.splitlines() if l.startswith(("halving_interval", "initial_subsidy", "max_supply", "retarget_interval", "target_spacing_secs", "pow_limit_bits"))]
    for line in template_consensus:
        assert line in lines
    assert len(MAINNET_GENESIS_HASH) == 64
    from nodecfg import make_join_config
    join = make_join_config(text)
    for role in roles.values():
        assert role.seed.hex() not in join
    assert roles["payout"].address not in join.split("[genesis]")[0]
    assert 'mode = "follower"' in join and 'listen = "127.0.0.1:9732"' in join
    assert 'sequencer = "' + roles["sequencer"].address + '"' in join
    # The throwaway writer refuses mainnet, and a bad key is refused.
    try:
        write_leader(Path("/tmp/tachyon-mainnet-test/x"), roles["payout"], "mainnet")
        raise AssertionError("write_leader accepted mainnet")
    except ValueError as exc:
        assert "start-mining.sh mainnet" in str(exc)
    keys["prover"] = {"secret_hex": "00", "address": "nope"}
    try:
        fill_mainnet_config(template, Path("/tmp/x"), keys)
        raise AssertionError("bad key accepted")
    except ValueError:
        pass
    # An edited template that lost a field is an error, not a silent blank.
    try:
        fill_mainnet_config(template.replace("miner_payout", "miner_x"), Path("/tmp/x"), {k: {"secret_hex": w.seed.hex(), "address": w.address} for k, w in roles.items()})
        raise AssertionError("template drift accepted")
    except ValueError as exc:
        assert "miner_payout" in str(exc)


def test_ui_accepts_mainnet_but_never_starts_it():
    import tempfile
    from pathlib import Path as P
    import proxy
    data = P(tempfile.mkdtemp())
    bridge = Bridge(data)
    original = proxy.rpc_call

    def down(*args, **kwargs):
        raise OSError("no node")

    proxy.rpc_call = down  # a mainnet node may be running on this computer
    try:
        result = bridge.save_setup("mainnet", 1, 80, True)
        assert result["setup"]["network"] == "mainnet"
        assert bridge.state()["mainnet_launched"] is True
        try:
            bridge.start_node("mainnet")
            raise AssertionError("UI started mainnet")
        except RuntimeError as exc:
            assert "start-mining.sh mainnet" in str(exc)
    finally:
        proxy.rpc_call = original
        bridge.close()


def test_sources_have_no_forbidden_names():
    roots = [ROOT / "wallet.py", ROOT / "run.sh", ROOT / "regtest.sh", ROOT / "nodecfg.py", ROOT / "start-mining.sh", ROOT / "stop-mining.sh", ROOT / "node-wait.sh", ROOT.parent / "scripts" / "gen-mainnet-keys.sh"]
    roots += list((ROOT / "static").rglob("*"))
    for path in roots:
        if not path.is_file() or path.suffix.lower() in {".ttf", ".txt"}:
            continue
        text = path.read_text(errors="ignore")
        match = BANNED.search(text)
        assert match is None, f"{path} contains {match.group(0)}"


def json_dump(value):
    import json
    return json.dumps(value)


def test_gateway_forwards_only_reads_and_signed_sends():
    import json as _json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import gateway

    payer = Wallet(bytes([9]) * 32)
    friend = Wallet(bytes([10]) * 32)
    seen = []

    class FakeNode(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            req = _json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(req["method"])
            m, p = req["method"], req.get("params") or {}
            if m == "tachyoncoin_getChainHead":
                res = {"height": 1, "genesis_hash": "aa" * 32, "chain_id": "tachyoncoin-regtest", "min_fee": "4"}
            elif m == "tachyoncoin_getBlockByHeight":
                txs = []
                if p["height"] == 1:
                    txs = [{"hash": "bb" * 32, "kind": "transfer", "sender": payer.address, "receiver": friend.address, "amount": "5", "fee": "4"}]
                res = {"height": p["height"], "hash": "%064x" % p["height"], "timestamp_ms": 1, "txs": txs, "hex": ""}
            elif m == "tachyoncoin_getAccount":
                res = {"address": p["address"], "balance": "7", "nonce": 0}
            else:
                res = {"method": m}
            body = _json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    node = ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
    threading.Thread(target=node.serve_forever, daemon=True).start()
    rpc = "http://127.0.0.1:%d" % node.server_address[1]
    index = gateway.Index(rpc, gateway.DexStore(":memory:"))
    index.sync_once()
    gw = gateway.Gateway(("127.0.0.1", 0), rpc, index, rate=1000, burst=1000, send_rate=1000)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % gw.server_address[1]

    def call(method, params=None):
        body = _json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.headers["Access-Control-Allow-Origin"] == "*"
            return _json.loads(resp.read())

    try:
        for admin in ("tachyoncoin_generate", "tachyoncoin_faucet", "tachyoncoin_getBridgeInfo"):
            assert call(admin)["error"]["message"] == "method not allowed"
        assert "tachyoncoin_generate" not in seen and "tachyoncoin_faucet" not in seen
        regtest_form = "rtch1" + friend.address[4:]
        assert call("tachyoncoin_getAccount", {"address": regtest_form})["result"]["address"] == friend.address
        assert call("tachyoncoin_getAccount", {"address": "tch1nothex"})["error"]["message"] == "bad address"
        hist = call("gateway_getHistory", {"address": friend.address})["result"]
        assert hist["count"] == 1 and hist["txs"][0]["sender"] == payer.address
        assert call("tachyoncoin_sendTransaction", {"tx": "00" * 40})["error"]["message"].startswith("only signed")
        raw, _ = payer.sign_transfer(friend.address, 5, 4, 0, "tachyoncoin-regtest")
        assert call("tachyoncoin_sendTransaction", {"tx": raw})["result"] == {"method": "tachyoncoin_sendTransaction"}
        # Soft-receipt methods are forwarded with validated params; bad input never reaches the node.
        assert call("tachyoncoin_getTxStatus", {"hash": "AB" * 32})["result"] == {"method": "tachyoncoin_getTxStatus"}
        assert call("tachyoncoin_getTxStatus", {"hash": "xyz"})["error"]["message"].startswith("hash must be")
        assert call("tachyoncoin_getTxStatuses", {"hashes": ["ab" * 32] * 3})["result"] == {"method": "tachyoncoin_getTxStatuses"}
        assert "error" in call("tachyoncoin_getTxStatuses", {"hashes": ["ab" * 32] * 51})
        assert "error" in call("tachyoncoin_getTxStatuses", {"hashes": []})
        assert call("tachyoncoin_getPendingTransactions", {"address": friend.address})["result"] == {"method": "tachyoncoin_getPendingTransactions"}
        assert call("tachyoncoin_getMempoolInfo")["result"] == {"method": "tachyoncoin_getMempoolInfo"}
        assert call("gateway_txStatus", {"hash": "ab" * 32})["result"] == {"method": "tachyoncoin_getTxStatus"}
        assert call("gateway_txStatus", {"txid": "ab" * 32})["result"] == {"method": "tachyoncoin_getTxStatus"}
        assert "error" in call("gateway_txStatus", {"hash": "zz"})
        assert call("gateway_pendingByAddress", {"address": friend.address})["result"] == {"method": "tachyoncoin_getPendingTransactions"}
        assert "error" in call("gateway_pendingByAddress", {"address": "nope"})
        assert call("tachyoncoin_getNetworkStats", {"window": 500})["result"] == {"method": "tachyoncoin_getNetworkStats"}
        assert "error" in call("tachyoncoin_getNetworkStats", {"window": "x"})
        for local_only in ("tachyoncoin_getPeerInfo", "tachyoncoin_getNetworkInfo"):
            assert call(local_only)["error"]["message"] == "method not allowed"
        hist = call("gateway_getHistory", {"address": friend.address})["result"]
        assert hist["txs"][0]["state"] == "confirmed" and hist["txs"][0]["confirmations"] == 1
        assert hist["pending"] == []
        # Token, DEX, and covenant reads are forwarded with validated params.
        token_ca = "tcht1" + "ab" * 20
        pool_id = "tchp1" + "cd" * 20
        vault_id = "tchv1" + "ef" * 20
        assert call("tachyoncoin_getToken", {"ca": token_ca})["result"] == {"method": "tachyoncoin_getToken"}
        assert "error" in call("tachyoncoin_getToken", {"ca": "bad"})
        assert call("tachyoncoin_listTokens")["result"] == {"method": "tachyoncoin_listTokens"}
        assert call("tachyoncoin_getTokenBalances", {"address": friend.address})["result"] == {"method": "tachyoncoin_getTokenBalances"}
        assert "error" in call("tachyoncoin_getTokenBalances", {"address": "nope"})
        assert call("tachyoncoin_getDexPool", {"ca": token_ca})["result"] == {"method": "tachyoncoin_getDexPool"}
        assert call("tachyoncoin_getDexPool", {"pool_id": pool_id})["result"] == {"method": "tachyoncoin_getDexPool"}
        assert "error" in call("tachyoncoin_getDexPool", {"ca": "nope"})
        assert call("tachyoncoin_listDexPools")["result"] == {"method": "tachyoncoin_listDexPools"}
        assert call("tachyoncoin_quoteDexSwap", {"ca": token_ca, "direction": 0, "amount_in": "1"})["result"] == {"method": "tachyoncoin_quoteDexSwap"}
        assert "error" in call("tachyoncoin_quoteDexSwap", {"ca": token_ca, "direction": 9, "amount_in": "1"})
        assert call("tachyoncoin_getCovenant", {"id": vault_id})["result"] == {"method": "tachyoncoin_getCovenant"}
        assert "error" in call("tachyoncoin_getCovenant", {"id": "bad"})
        assert call("tachyoncoin_listCovenants")["result"] == {"method": "tachyoncoin_listCovenants"}
        assert call("tachyoncoin_listCovenants", {"address": friend.address})["result"] == {"method": "tachyoncoin_listCovenants"}
        assert "error" in call("tachyoncoin_listCovenants", {"address": "nope"})
        chart = call("gateway_getTokenChart", {"token_ca": token_ca, "interval": "1h", "limit": 10})["result"]
        assert chart["interval"] == "1h"
        assert "error" in call("gateway_getTokenChart", {"token_ca": "bad"})
        info = call("gateway_getTokenInfo", {"token_ca": token_ca})["result"]
        assert "token" in info and "holders" in info
        market = call("gateway_listMarketTokens", {"limit": 10})["result"]
        assert "tokens" in market
        advertised = set(call("gateway_info")["result"]["methods"])
        for method in (
            "tachyoncoin_getToken",
            "tachyoncoin_listTokens",
            "tachyoncoin_getTokenBalances",
            "tachyoncoin_getDexPool",
            "tachyoncoin_listDexPools",
            "tachyoncoin_quoteDexSwap",
            "tachyoncoin_getCovenant",
            "tachyoncoin_listCovenants",
            "gateway_getTokenChart",
            "gateway_getTokenInfo",
            "gateway_listMarketTokens",
        ):
            assert method in advertised
        v4_tx = b"TACH.tx.v4".hex() + "00" * 8
        assert call("tachyoncoin_sendTransaction", {"tx": v4_tx})["result"] == {"method": "tachyoncoin_sendTransaction"}
        costly = gateway.Bucket(rate=0.001, burst=6)
        allowed, wait = costly.take("y", 6.0)
        assert allowed and wait == 0.0
        allowed, wait = costly.take("y", 1.0)
        assert not allowed and wait > 0
        bucket = gateway.Bucket(rate=0.001, burst=2)
        assert bucket.take("x")[0] and bucket.take("x")[0] and not bucket.take("x")[0]
    finally:
        gw.shutdown()
        node.shutdown()


def test_gateway_public_api_stats():
    import json as _json
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import gateway

    calls = []
    fail = {"on": False}

    class FakeNode(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            req = _json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append(req["method"])
            if fail["on"]:
                body = _json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "error": {"message": "offline"}}).encode()
            else:
                m = req["method"]
                if m == "tachyoncoin_getNetworkStats":
                    res = {"height": 15000, "bits": "200fffff", "difficulty": 1.0, "avg_block_time_secs": 1.02,
                           "est_hashrate_hps": 1234.5, "peers": 8, "target_spacing_secs": 600}
                elif m == "tachyoncoin_getsupply":
                    res = {"circulating_tch": "1000.5", "max_tch": "30000000", "current_reward_tch": "50"}
                elif m == "tachyoncoin_getmininginfo":
                    res = {"height": 15000, "bits": "200fffff", "pow_algorithm": "randomx", "dag_active": True,
                           "target_block_time_ms": 1000, "target_spacing_secs": 600}
                elif m == "tachyoncoin_getChainHead":
                    res = {"height": 15000, "genesis_hash": "aa" * 32, "chain_id": "tachyoncoin", "min_fee": "4"}
                else:
                    res = {"method": m}
                body = _json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    node = ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
    threading.Thread(target=node.serve_forever, daemon=True).start()
    rpc = "http://127.0.0.1:%d" % node.server_address[1]
    index = gateway.Index(rpc, gateway.DexStore(":memory:"))
    gw = gateway.Gateway(("127.0.0.1", 0), rpc, index, rate=1000, burst=1000, send_rate=1000)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % gw.server_address[1]
    try:
        req = urllib.request.Request(base + "/api/stats", method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers["Access-Control-Allow-Origin"] == "*"
            assert resp.headers["Cache-Control"] == "public, max-age=5"
            payload = _json.loads(resp.read())
        assert payload["coin"] == "Tachyon Coin"
        assert payload["ticker"] == "TCH"
        assert payload["algorithm"] == "RandomX"
        assert payload["height"] == 15000
        assert payload["target_block_time"] == 1.0
        assert payload["block_reward"] == 0.08333333
        assert payload["circulating_supply"] == 1000.5
        assert payload["peers"] == 8
        first_calls = list(calls)
        with urllib.request.urlopen(base + "/api/stats/", timeout=5) as resp:
            cached = _json.loads(resp.read())
        assert cached["height"] == 15000
        assert calls == first_calls
        opt = urllib.request.Request(base + "/api/stats", method="OPTIONS")
        with urllib.request.urlopen(opt, timeout=5) as resp:
            assert resp.status == 204
            assert resp.headers["Access-Control-Allow-Origin"] == "*"
        gw.stats_cache.stored_at = time.time() - 9
        fail["on"] = True
        with urllib.request.urlopen(base + "/api/stats", timeout=5) as resp:
            stale = _json.loads(resp.read())
        assert stale["height"] == 15000
        gw.stats_cache.payload = None
        gw.stats_cache.stored_at = 0
        try:
            urllib.request.urlopen(base + "/api/stats", timeout=5)
            raise AssertionError("expected 503")
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
    finally:
        gw.shutdown()
        node.shutdown()


def _quiet_bridge(name):
    data = Path("/tmp/" + name)
    data.mkdir(parents=True, exist_ok=True)
    for child in data.iterdir():
        if child.is_file():
            child.unlink()
    bridge = Bridge(data)
    bridge._stop.set()
    return data, bridge


def test_hashrate_is_measured_and_zero_when_stopped():
    _, bridge = _quiet_bridge("tachyon-ui-rate")
    try:
        with bridge._mu:
            bridge.live_ok = True
            bridge.live = {"chain_id": "t", "height": 1, "bits": "1d00ffff", "blocks": [], "activity": [],
                           "wallet": {"address": bridge.wallet.address, "balance_base": "0"}}
            bridge.hash_supported = True
            bridge._hash_samples.clear()
            bridge._hash_samples.extend([(100.0, 1_000), (102.0, 2_001_000)])
            bridge.mining_live = True
        state = bridge.state()
        assert state["mining"] is True
        assert abs(state["hashrate"] - 1_000_000.0) < 1.0
        assert state["hashrate_measured"] is True
        with bridge._mu:
            bridge.mining_live = False
        state = bridge.state()
        assert state["mining"] is False
        assert state["hashrate"] == 0.0
    finally:
        bridge.close()


def test_stop_works_offline_and_launch_autostarts():
    data, bridge = _quiet_bridge("tachyon-ui-persist")
    try:
        with bridge._mu:
            bridge.live_ok = False
            bridge.mining_live = True
        assert bridge.set_mining(False)["mining"] is False
        assert bridge.mining_live is False
        assert not (data / "mining.json").exists()
    finally:
        bridge.close()
    (data / "setup.json").write_text('{"complete": true, "network": "regtest", "threads": 1, "intensity": 80}\n')
    again = Bridge(data)
    again._stop.set()
    try:
        # a dev node already running on this computer may have started it already, which is also correct
        assert again._autostart_pending is True or again.mining_live is True
    finally:
        again.close()


def test_refresh_waits_for_three_failures_before_offline():
    import proxy as proxy_module
    _, bridge = _quiet_bridge("tachyon-ui-fails")
    real = proxy_module.rpc_call

    def fake(url, method, params=None, timeout=3.0):
        raise RuntimeError("timed out")

    try:
        proxy_module.rpc_call = fake
        with bridge._mu:
            bridge.live_ok = True
            bridge.rpc_url = "http://127.0.0.1:1"
            bridge.live = {"chain_id": "t", "height": 1, "bits": "1d00ffff", "blocks": [], "activity": [],
                           "wallet": {"address": bridge.wallet.address, "balance_base": "0"}}
            bridge._fails = 0
            bridge.preferred = []
            bridge.live_error = None
        bridge._refresh()
        assert bridge.live_ok is True
        assert bridge._fails == 1
        bridge._refresh()
        assert bridge.live_ok is True
        assert bridge._fails == 2
        bridge._refresh()
        assert bridge.live_ok is False
        assert bridge._fails == 3
        assert bridge.state()["offline"] is True
    finally:
        proxy_module.rpc_call = real
        bridge.close()


def test_old_node_without_counter_shows_no_made_up_rate():
    import proxy as proxy_module
    _, bridge = _quiet_bridge("tachyon-ui-oldnode")
    real = proxy_module.rpc_call

    def fake(url, method, params=None, timeout=3.0):
        raise RuntimeError("unknown method")

    try:
        proxy_module.rpc_call = fake
        for thread in bridge._threads:
            thread.join(timeout=3)
        with bridge._mu:
            bridge.live_ok = True
            bridge.rpc_url = "http://127.0.0.1:1"
            bridge.live = {"chain_id": "t", "height": 1, "bits": "1d00ffff", "blocks": [], "activity": [],
                           "wallet": {"address": bridge.wallet.address, "balance_base": "0"}}
            bridge.mining_live = True
            bridge.hash_supported = None
        bridge._stop.clear()
        sampler = threading.Thread(target=bridge._sample_hashes, daemon=True)
        sampler.start()
        for _ in range(40):
            if bridge.hash_supported is False:
                break
            threading.Event().wait(0.05)
        bridge._stop.set()
        state = bridge.state()
        assert state["hash_supported"] is False
        assert state["hashrate"] == 0.0
        assert state["hashrate_measured"] is False
    finally:
        proxy_module.rpc_call = real
        bridge._stop.set()
        bridge.close()


if __name__ == "__main__":
    test_rfc_ed25519()
    test_default_wallet_is_mldsa44_and_legacy_ed25519_still_loads()
    test_default_tchq1_wallet_signs_before_and_after_ctx_activation()
    test_ui_create_wallet_defaults_to_tchq1_and_legacy_option_makes_tch1()
    test_address_roundtrip_and_amounts()
    test_solo_payout_scripts_accept_tchq1()
    test_wallet_cli_default_is_tchq1_and_explicit_tch1_still_works()
    test_miner_resolve_defaults_to_tchq1_and_type_tch1_still_works()
    test_solo_miner_launcher_accepts_tchq1_and_tch1_and_rejects_bad_checksum()
    test_pack_miner_zip_defaults_to_tchq1_and_accepts_both_address_types()
    test_sync_guard_pauses_mining_while_behind_peers()
    test_sync_guard_ignores_single_outlier_peer_height()
    test_sync_text_includes_progress_rate_and_eta()
    test_sync_guard_stall_unconnectable_peer_does_not_deadlock()
    test_offline_rejects_mining_and_bad_address()
    test_block_header_and_scrub()
    test_proxy_parses_tach_block_v4()
    test_gateway_parses_tach_block_v4_and_indexes_reward()
    test_block_reward_before_and_after_dag_activation()
    test_http_offline_page()
    test_node_config_testnet_and_regtest()
    test_mainnet_config_is_filled_locally_and_stays_safe()
    test_ui_accepts_mainnet_but_never_starts_it()
    test_sources_have_no_forbidden_names()
    test_gateway_forwards_only_reads_and_signed_sends()
    test_gateway_public_api_stats()
    test_hashrate_is_measured_and_zero_when_stopped()
    test_stop_works_offline_and_launch_autostarts()
    test_refresh_waits_for_three_failures_before_offline()
    test_old_node_without_counter_shows_no_made_up_rate()
    import test_node_wait
    test_node_wait.test_launcher_scripts_use_patient_wait()
    test_node_wait.test_fast_stub_node_returns_quickly()
    test_node_wait.test_crash_stub_fails_fast_without_waiting_out_timeout()
    test_node_wait.test_live_timeout_reports_still_running()
    test_node_wait.test_slow_stub_node_waits_past_old_timeout()
    print("ok")
