"""Write node configs for the miner UI.

testnet and regtest: write_leader() writes a throwaway loopback leader under ui/data/.
mainnet: fill_mainnet_config() fills config/tachyoncoin.mainnet.conf with keys that
were generated on this machine. The result lives under ~/.tachyoncoin, never in the repo.
"""

from __future__ import annotations

import os
from pathlib import Path

from wallet import SCHEME_ED25519, Wallet

MAINNET_RPC = "127.0.0.1:9732"
MAINNET_P2P = "0.0.0.0:9733"
MAINNET_CHAIN_ID = "tachyoncoin"
MAINNET_GENESIS_HASH = "4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000"
MAINNET_ONLY_FROM_SCRIPT = "Mainnet starts from the terminal: ./ui/start-mining.sh mainnet"

NETWORKS = {
    "mainnet": {
        "listen": MAINNET_RPC,
        "chain_id": MAINNET_CHAIN_ID,
        "pow": None,
    },
    "testnet": {
        "listen": "127.0.0.1:19732",
        "chain_id": "tachyoncoin-testnet",
        "pow": None,
    },
    "regtest": {
        "listen": "127.0.0.1:29732",
        "chain_id": "tachyoncoin-regtest",
        "pow": 545259519,
    },
}


def rpc_url(network: str) -> str:
    spec = NETWORKS.get(network)
    if spec is None:
        raise ValueError("Choose mainnet, testnet or regtest.")
    return "http://" + spec["listen"]


def find_node(repo: Path) -> Path | None:
    for relative in (
        "build/tachyoncoin-node",
        "build-ui/tachyoncoin-node",
        "build-release/tachyoncoin-node",
    ):
        path = repo / relative
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def write_leader(directory: Path, wallet: Wallet, network: str) -> Path:
    if network == "mainnet":
        raise ValueError(MAINNET_ONLY_FROM_SCRIPT)
    spec = NETWORKS.get(network)
    if spec is None:
        raise ValueError("Choose testnet or regtest.")
    directory.mkdir(parents=True, exist_ok=True)
    # Sequencer, faucet and federation keys stay Ed25519: the node signs blocks
    # and faucet payouts with those 32-byte secrets. The user wallet is only the
    # miner payout address, which may be ML-DSA-44.
    sequencer = wallet if wallet.scheme == SCHEME_ED25519 else Wallet.generate(scheme=SCHEME_ED25519)
    prover = Wallet(bytes([0xA1]) * 32)
    federation = Wallet(bytes([0xA2]) * 32)
    lines = [
        f'network = "{network}"',
        f'chain_id = "{spec["chain_id"]}"',
        f'data_dir = "{directory / "node"}"',
        f'listen = "{spec["listen"]}"',
        'mode = "leader"',
        'p2p = "false"',
        f'miner_payout = "{wallet.address}"',
        "slot_ms = 400",
        "genesis_timestamp_ms = 1700000000000",
        "enable_faucet = true",
        "[fees]",
        "execution_fee = 1",
        "anchor_vbytes = 202",
        "sat_per_vb = 50",
        "spread_txs = 4096",
        "[consensus]",
        "halving_interval = 300000",
        "initial_subsidy = 5000000000",
        "max_supply = 3000000000000000",
        "retarget_interval = 2016",
        "target_spacing_secs = 600",
        # Local testnet/regtest chains start at height 0. Activate PQ on the first
        # block so a default ML-DSA-44 payout address can receive the subsidy.
        "pq_activation_height = 1",
        "defi_activation_height = 1",
    ]
    if spec["pow"] is not None:
        lines.append(f'pow_limit_bits = {spec["pow"]}')
    lines += [
        "mine = false",
        "[genesis]",
        f'sequencer = "{sequencer.address}"',
        f'prover = "{prover.address}"',
        f'faucet = "{sequencer.address}"',
        f'federation = "{federation.address}"',
        f'fee_collector = "{wallet.address}"',
        "[[genesis.allocations]]",
        f'address = "{wallet.address}"',
        "amount = 0",
        "[keys]",
        f'sequencer_secret = "{sequencer.seed.hex()}"',
        f'prover_secret = "{prover.seed.hex()}"',
        f'faucet_secret = "{sequencer.seed.hex()}"',
        f'federation_secret = "{federation.seed.hex()}"',
    ]
    path = directory / "leader.toml"
    path.write_text("\n".join(lines) + "\n")
    os.chmod(path, 0o600)
    return path


def _toml_set(text: str, edits: dict[tuple[str, str], str]) -> str:
    """Replace values of existing `key = ...` lines, one section at a time.

    A key that is not present in its section is an error, so a changed template
    can never leave a field silently empty. Only the first [[genesis.allocations]]
    block is edited.
    """
    section = ""
    seen_alloc = False
    done: set[tuple[str, str]] = set()
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.strip("[]").strip()
            if section == "genesis.allocations":
                seen_alloc = True
            out.append(line)
            continue
        key = stripped.split("=", 1)[0].strip() if "=" in stripped and not stripped.startswith("#") else ""
        slot = (section, key)
        if key and slot in edits and slot not in done and not (section == "genesis.allocations" and not seen_alloc):
            out.append(f"{key} = {edits[slot]}")
            done.add(slot)
        else:
            out.append(line)
    missing = set(edits) - done
    if missing:
        raise ValueError("mainnet template is missing " + ", ".join(f"[{s}] {k}" for s, k in sorted(missing)))
    return "\n".join(out) + "\n"


def fill_mainnet_config(template: str, data_dir: Path, keys: dict[str, dict]) -> str:
    """Return the local mainnet config.

    `keys` maps sequencer, prover, faucet, federation and payout to the JSON that
    `tachyoncoin-wallet keygen` wrote. Sequencer, prover, faucet and federation stay
    Ed25519 (`secret_hex`, `tch1` address). The payout wallet defaults to ML-DSA-44
    (`seed_hex`, `tchq1` address). Consensus numbers, the genesis block, magics,
    prefixes and ports come from the template untouched. The template's anchoring
    and bridge sections stay off. The faucet stays off. RPC stays on loopback, P2P
    listens on all interfaces, and genesis allocations stay at zero.
    """
    for role in ("sequencer", "prover", "faucet", "federation"):
        item = keys.get(role) or {}
        address = str(item.get("address", ""))
        if not address.startswith("tch1") or len(item.get("secret_hex", "")) != 64:
            raise ValueError(f"bad {role} key")
    payout = keys.get("payout") or {}
    payout_addr = str(payout.get("address", ""))
    payout_ok = (
        (payout_addr.startswith("tchq1") and len(payout.get("seed_hex", "")) == 64)
        or (payout_addr.startswith("tch1") and len(payout.get("secret_hex", "")) == 64)
    )
    if not payout_ok:
        raise ValueError("bad payout key")
    q = lambda value: '"' + str(value) + '"'  # noqa: E731
    payout = keys["payout"]["address"]
    edits = {
        ("", "network"): q("mainnet"),
        ("", "chain_id"): q(MAINNET_CHAIN_ID),
        ("", "data_dir"): q(data_dir),
        ("", "listen"): q(MAINNET_RPC),
        ("", "p2p"): "true",
        ("", "p2p_listen"): q(MAINNET_P2P),
        ("", "mode"): q("leader"),
        ("", "enable_faucet"): "false",
        ("", "miner_payout"): q(payout),
        ("consensus", "mine"): "false",
        ("genesis", "sequencer"): q(keys["sequencer"]["address"]),
        ("genesis", "prover"): q(keys["prover"]["address"]),
        ("genesis", "faucet"): q(keys["faucet"]["address"]),
        ("genesis", "federation"): q(keys["federation"]["address"]),
        ("genesis", "fee_collector"): q(payout),
        ("genesis.allocations", "address"): q(payout),
        ("genesis.allocations", "amount"): "0",
        ("keys", "sequencer_secret"): q(keys["sequencer"]["secret_hex"]),
        ("keys", "prover_secret"): q(keys["prover"]["secret_hex"]),
        ("keys", "faucet_secret"): q(keys["faucet"]["secret_hex"]),
        ("keys", "federation_secret"): q(keys["federation"]["secret_hex"]),
    }
    return _toml_set(template, edits)


def make_join_config(filled: str) -> str:
    """Return a copy of a filled mainnet config that is safe to hand to other people.

    It keeps the public addresses and every consensus number, drops all four secrets and the
    payout address in the root table, and sets mode = "follower" so a friend's node syncs and verifies the chain
    from the leader at HOST:9733 (`--addnode HOST:9733`).
    """
    edits = {
        ("", "mode"): '"follower"',
        ("", "rpc_token"): '""',
        ("", "data_dir"): '""',
        ("", "miner_payout"): '""',
        ("keys", "sequencer_secret"): '""',
        ("keys", "prover_secret"): '""',
        ("keys", "faucet_secret"): '""',
        ("keys", "federation_secret"): '""',
    }
    return _toml_set(filled, edits)


def load_mainnet_keys(directory: Path) -> dict[str, dict]:
    import json

    keys = {}
    for role in ("sequencer", "prover", "faucet", "federation", "payout"):
        keys[role] = json.loads((directory / f"{role}.json").read_text())
    return keys
