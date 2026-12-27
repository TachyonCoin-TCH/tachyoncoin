#!/usr/bin/env python3
"""Idempotent operator procedure: move the pool payout wallet from Ed25519 to ML-DSA-44.

This script never prints a private key. It does not talk to a live pool unless you
pass --rpc and the wallet paths. Dry-run is the default.

Typical use on the pool host, after this software is installed and the pool is stopped
or paused for payouts:

  python3 pool/migrate_pool_wallet.py generate \\
      --wallet-bin /usr/local/bin/tachyoncoin-wallet \\
      --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json

  python3 pool/migrate_pool_wallet.py status \\
      --rpc http://127.0.0.1:9732 \\
      --old-wallet /var/lib/tachyoncoin/pool/pool-wallet.json \\
      --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json

  python3 pool/migrate_pool_wallet.py sweep --i-have-stopped-payouts \\
      --rpc http://127.0.0.1:9732 \\
      --wallet-bin /usr/local/bin/tachyoncoin-wallet \\
      --old-wallet /var/lib/tachyoncoin/pool/pool-wallet.json \\
      --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json

  python3 pool/migrate_pool_wallet.py switch \\
      --pool-env /etc/tachyoncoin/pool.env \\
      --new-wallet /var/lib/tachyoncoin/pool/pool-wallet-mldsa.json \\
      --state /var/lib/tachyoncoin/pool/wallet-migration.json

Rollback (only after the new wallet has no pending outgoing tx):

  python3 pool/migrate_pool_wallet.py rollback \\
      --pool-env /etc/tachyoncoin/pool.env \\
      --state /var/lib/tachyoncoin/pool/wallet-migration.json

Payout nonce reconciliation (PR #27) keys off the pool wallet address in the
active wallet file. Finish or reconcile every in-flight payout on the old wallet
before sweep. After switch, new payouts use the new wallet's nonce. Do not point
the pool at the new wallet while the old wallet still has unresolved in_flight rows.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path


def rpc_call(url: str, method: str, params=None, token: str = "", timeout: float = 15.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode())
    if payload.get("error"):
        raise RuntimeError(payload["error"].get("message") or str(payload["error"]))
    return payload.get("result")


def load_wallet_public(path: Path) -> dict:
    data = json.loads(path.read_text())
    address = str(data.get("address") or "")
    if not address:
        raise SystemExit("wallet file has no address: " + str(path))
    scheme = str(data.get("scheme") or ("ml-dsa-44" if data.get("seed_hex") else "ed25519"))
    return {"address": address, "scheme": scheme}


def write_private_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def cmd_generate(args) -> int:
    dest = Path(args.new_wallet)
    if dest.exists():
        info = load_wallet_public(dest)
        if info["scheme"] != "ml-dsa-44" or not info["address"].startswith("tchq1"):
            raise SystemExit("existing new-wallet is not an ML-DSA-44 tchq1 wallet; refusing to overwrite")
        print("already generated", info["address"])
        return 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [args.wallet_bin, "keygen", "--quiet", "--out", str(dest)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit("keygen failed")
    os.chmod(dest, stat.S_IRUSR | stat.S_IWUSR)
    info = load_wallet_public(dest)
    printed = (proc.stdout or "").strip()
    if printed and printed != info["address"]:
        raise SystemExit("keygen printed an unexpected address")
    # Never echo seed_hex / secret_hex.
    print("generated", info["address"])
    print("key file", dest, "(mode 0600; back it up; never commit it)")
    return 0


def pending_from(rpc: str, address: str, token: str) -> list:
    try:
        pending = rpc_call(rpc, "tachyoncoin_getPendingTransactions", {"address": address, "limit": 50}, token)
    except Exception:
        return []
    return list((pending or {}).get("txs") or [])


def cmd_status(args) -> int:
    old = load_wallet_public(Path(args.old_wallet))
    new = load_wallet_public(Path(args.new_wallet)) if Path(args.new_wallet).exists() else None
    head = rpc_call(args.rpc, "tachyoncoin_getChainHead", {}, args.rpc_token)
    print("height", head.get("height"), "pq_active", head.get("pq_active"), "pq_activation_height", head.get("pq_activation_height"))
    if not head.get("pq_active"):
        print("ML-DSA-44 is not active at this height; do not migrate")
        return 2
    old_acct = rpc_call(args.rpc, "tachyoncoin_getAccount", {"address": old["address"]}, args.rpc_token)
    print("old", old["scheme"], old["address"], "balance", old_acct.get("balance"), "nonce", old_acct.get("nonce"))
    old_pending = pending_from(args.rpc, old["address"], args.rpc_token)
    print("old pending", len(old_pending))
    if new:
        new_acct = rpc_call(args.rpc, "tachyoncoin_getAccount", {"address": new["address"]}, args.rpc_token)
        print("new", new["scheme"], new["address"], "balance", new_acct.get("balance"), "nonce", new_acct.get("nonce"))
        print("new pending", len(pending_from(args.rpc, new["address"], args.rpc_token)))
    return 0


def cmd_sweep(args) -> int:
    if not args.i_have_stopped_payouts:
        raise SystemExit("refusing to sweep until --i-have-stopped-payouts is set (pool payouts must be idle)")
    old = load_wallet_public(Path(args.old_wallet))
    new = load_wallet_public(Path(args.new_wallet))
    if new["scheme"] != "ml-dsa-44":
        raise SystemExit("new wallet is not ML-DSA-44")
    head = rpc_call(args.rpc, "tachyoncoin_getChainHead", {}, args.rpc_token)
    if not head.get("pq_active"):
        raise SystemExit("ML-DSA-44 is not active; refusing to sweep")
    pending = pending_from(args.rpc, old["address"], args.rpc_token)
    if pending:
        raise SystemExit("old pool wallet still has pending transactions; wait and retry")
    acct = rpc_call(args.rpc, "tachyoncoin_getAccount", {"address": old["address"]}, args.rpc_token)
    balance = int(acct.get("balance") or 0)
    fees = rpc_call(args.rpc, "tachyoncoin_getFeeSchedule", {}, args.rpc_token)
    fee = int(fees.get("min_fee") or 4)
    if balance <= fee:
        print("nothing to sweep; old balance", balance, "fee", fee)
        return 0
    amount = balance - fee
    # format as TCH with 8 decimals
    whole, frac = divmod(amount, 100_000_000)
    amount_text = f"{whole}.{frac:08d}"
    proc = subprocess.run(
        [
            args.wallet_bin, "transfer",
            "--wallet", args.old_wallet,
            "--rpc", args.rpc,
            "--to", new["address"],
            "--amount", amount_text,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit("sweep transfer failed")
    print(proc.stdout.strip())
    print("swept", amount_text, "TCH to", new["address"])
    return 0


def _read_env(path: Path) -> list[str]:
    if not path.exists():
        return []
    return path.read_text().splitlines()


def _write_env_wallet(path: Path, wallet: str, address: str) -> None:
    lines = _read_env(path)
    out = []
    seen_wallet = seen_addr = False
    for line in lines:
        if line.startswith("POOL_WALLET="):
            out.append("POOL_WALLET=" + wallet)
            seen_wallet = True
        elif line.startswith("POOL_ADDRESS="):
            out.append("POOL_ADDRESS=" + address)
            seen_addr = True
        else:
            out.append(line)
    if not seen_wallet:
        out.append("POOL_WALLET=" + wallet)
    if not seen_addr:
        out.append("POOL_ADDRESS=" + address)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(out) + "\n")
    os.chmod(path, 0o600)


def cmd_switch(args) -> int:
    new = load_wallet_public(Path(args.new_wallet))
    if new["scheme"] != "ml-dsa-44":
        raise SystemExit("new wallet is not ML-DSA-44")
    state_path = Path(args.state)
    previous = {}
    if state_path.exists():
        previous = json.loads(state_path.read_text())
        if previous.get("active_wallet") == str(Path(args.new_wallet).resolve()) or previous.get("switched"):
            print("already switched to", new["address"])
            return 0
    env_path = Path(args.pool_env)
    old_wallet = ""
    old_address = ""
    for line in _read_env(env_path):
        if line.startswith("POOL_WALLET="):
            old_wallet = line.split("=", 1)[1]
        if line.startswith("POOL_ADDRESS="):
            old_address = line.split("=", 1)[1]
    _write_env_wallet(env_path, str(Path(args.new_wallet)), new["address"])
    write_private_json(state_path, {
        "switched": True,
        "switched_at": int(time.time()),
        "previous_wallet": old_wallet,
        "previous_address": old_address,
        "active_wallet": str(Path(args.new_wallet)),
        "active_address": new["address"],
        "note": "Restart the pool so it reads the new POOL_WALLET. Keep the old key file until the sweep is confirmed.",
    })
    print("switched pool config to", new["address"])
    print("restart the pool process so payouts use the new wallet")
    return 0


def cmd_rollback(args) -> int:
    state_path = Path(args.state)
    if not state_path.exists():
        raise SystemExit("no migration state file; nothing to roll back")
    state = json.loads(state_path.read_text())
    previous_wallet = state.get("previous_wallet") or ""
    previous_address = state.get("previous_address") or ""
    if not previous_wallet or not previous_address:
        raise SystemExit("migration state has no previous wallet path")
    if not Path(previous_wallet).exists():
        raise SystemExit("previous wallet file is missing: " + previous_wallet)
    _write_env_wallet(Path(args.pool_env), previous_wallet, previous_address)
    state["switched"] = False
    state["rolled_back_at"] = int(time.time())
    write_private_json(state_path, state)
    print("rolled pool config back to", previous_address)
    print("restart the pool process. If funds were already swept, send them back from the ML-DSA wallet after it has no pending tx.")
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="Migrate the pool payout wallet to ML-DSA-44")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate")
    g.add_argument("--wallet-bin", default="tachyoncoin-wallet")
    g.add_argument("--new-wallet", required=True)

    s = sub.add_parser("status")
    s.add_argument("--rpc", default="http://127.0.0.1:9732")
    s.add_argument("--rpc-token", default="")
    s.add_argument("--old-wallet", required=True)
    s.add_argument("--new-wallet", required=True)

    w = sub.add_parser("sweep")
    w.add_argument("--rpc", default="http://127.0.0.1:9732")
    w.add_argument("--rpc-token", default="")
    w.add_argument("--wallet-bin", default="tachyoncoin-wallet")
    w.add_argument("--old-wallet", required=True)
    w.add_argument("--new-wallet", required=True)
    w.add_argument("--i-have-stopped-payouts", action="store_true")

    sw = sub.add_parser("switch")
    sw.add_argument("--pool-env", required=True)
    sw.add_argument("--new-wallet", required=True)
    sw.add_argument("--state", required=True)

    rb = sub.add_parser("rollback")
    rb.add_argument("--pool-env", required=True)
    rb.add_argument("--state", required=True)

    args = p.parse_args(argv)
    if args.cmd == "generate":
        return cmd_generate(args)
    if args.cmd == "status":
        return cmd_status(args)
    if args.cmd == "sweep":
        return cmd_sweep(args)
    if args.cmd == "switch":
        return cmd_switch(args)
    if args.cmd == "rollback":
        return cmd_rollback(args)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
