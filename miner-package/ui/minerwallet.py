"""Local miner wallet for ./start-miner.sh (no web wallet needed).

Keys are generated on this computer and saved in ~/.tachyoncoin/miner-wallet.json
(mode 0600). If TACHYON_WALLET_PASSWORD is set, the key is encrypted on disk
(scrypt + AES-256-GCM); existing plaintext wallet files still load. Nothing is uploaded anywhere. The secret key is never printed unless
--show-secret is given.

  minerwallet.py resolve HOME [UI_DIR] [--type tchq1|tch1]
                                                choose the payout for a no-argument start; prints "ADDR MODE"
                                                new wallets default to tchq1; --type tch1 makes a legacy wallet
  minerwallet.py save-given HOME ADDR           remember an address given on the command line
  minerwallet.py info HOME [--show-secret]      print the payout address and where its key file is
  minerwallet.py address HOME                   print the saved payout address (for scripts)
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _candidate in (_HERE, _HERE.parent.parent / "ui"):
    if (_candidate / "wallet.py").is_file():
        sys.path.insert(0, str(_candidate))
        break
from wallet import (  # noqa: E402
    Wallet,
    WalletPasswordError,
    decode_address,
    file_is_encrypted_wallet,
    is_encrypted_wallet,
    scheme_for_address_type,
    seed_from_wallet_data,
    wallet_from_data,
    wallet_password,
    write_private_file,
)

ADDR_RE = re.compile(r"(?:ttchq1|rtchq1|tchq1|ttch1|rtch1|tch1)[0-9a-f]{72}")


def write_private(path: Path, text: str) -> None:
    write_private_file(path, text)


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def load_wallet_file(path: Path):
    """Return a Wallet from path, or None if missing. Exit if the file is damaged (never replace it silently)."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        wallet = wallet_from_data(data, None, path)
        if data.get("address") != wallet.address:
            raise ValueError("address mismatch")
        # Upgrade a legacy plaintext miner wallet once a password is configured.
        if wallet_password() and not is_encrypted_wallet(data) and path.name != "payout.json":
            save_local(path, wallet)
        return wallet
    except WalletPasswordError as exc:
        sys.exit(str(exc) + ". It was not changed, and no new wallet was made.")
    except Exception:
        sys.exit("The wallet file " + str(path) + " is damaged or incomplete. Restore it from your backup. "
                 "It was not changed, and no new wallet was made.")


def conf_payout(home: Path) -> str | None:
    conf = home / "mainnet.conf"
    if not conf.is_file():
        return None
    m = re.search(r'(?m)^miner_payout\s*=\s*"((?:ttchq1|rtchq1|tchq1|ttch1|rtch1|tch1)[0-9a-f]{72})"', conf.read_text())
    return m.group(1) if m else None


def node_payout_key(home: Path):
    return load_wallet_file(home / "mainnet-keys" / "payout.json") if (home / "mainnet-keys" / "payout.json").exists() else None


def save_local(path: Path, wallet: Wallet) -> None:
    wallet.path = path
    try:
        wallet.save()
    except WalletPasswordError as exc:
        sys.exit(str(exc) + ". Nothing was changed.")


def save_choice(home: Path, address: str, mode: str) -> None:
    write_private(home / "miner-payout.json", json.dumps({"address": address, "mode": mode}, indent=2) + "\n")


def sync_screen_wallet(home: Path, ui_dir: Path, wallet: Wallet | None) -> None:
    """Keep the miner screen's wallet equal to the payout wallet when we hold the payout key."""
    if wallet is None:
        return
    screen = ui_dir / "wallet.json"
    current = read_json(screen) if screen.exists() else None
    if current is not None and current.get("address") == wallet.address:
        os.chmod(screen, 0o600)
        return
    if current is not None:
        node_key = node_payout_key(home)
        # Replace only the key the screen got automatically from the node. A wallet the user
        # imported or made on the screen is kept (the screen still shows the payout balance).
        if node_key is None or current.get("address") != node_key.address:
            return
    ui_dir.mkdir(parents=True, exist_ok=True)
    save_local(screen, wallet)


def key_holder(home: Path, ui_dir: Path, address: str) -> Path | None:
    for cand in (home / "miner-wallet.json", home / "mainnet-keys" / "payout.json", ui_dir / "wallet.json"):
        data = read_json(cand) if cand.exists() else None
        if data and data.get("address") == address and (
            data.get("secret_hex") or data.get("seed_hex") or is_encrypted_wallet(data)
        ):
            return cand
    return None


def wallet_type_from_env() -> str:
    return (os.environ.get("TACHYON_WALLET_TYPE") or "tchq1").strip().lower() or "tchq1"


def resolve(home: Path, ui_dir: Path, address_type: str | None = None) -> tuple[str, str, bool]:
    """Return (address, mode, created_now)."""
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    local_path = home / "miner-wallet.json"
    choice = read_json(home / "miner-payout.json") if (home / "miner-payout.json").exists() else None
    local = load_wallet_file(local_path)

    if choice and ADDR_RE.fullmatch(str(choice.get("address", ""))):
        addr, mode = choice["address"], str(choice.get("mode", "given"))
        if mode == "local":
            if local is None:
                sys.exit("Your miner wallet file " + str(local_path) + " is missing, but this miner was set up to pay "
                         + addr + ". Restore it from your backup. No new wallet was made, so rewards are not sent to a new address.")
            if local.address != addr:
                sys.exit("The miner wallet file " + str(local_path) + " does not match the saved payout address " + addr
                         + ". Restore your backup. Nothing was changed.")
            sync_screen_wallet(home, ui_dir, local)
            return addr, "local", False
        holder = key_holder(home, ui_dir, addr)
        sync_screen_wallet(home, ui_dir, load_wallet_file(holder) if holder else None)
        return addr, "given" if holder is None or holder != local_path else "local", False

    if local is not None:
        save_choice(home, local.address, "local")
        sync_screen_wallet(home, ui_dir, local)
        return local.address, "local", False

    previous = conf_payout(home)
    if previous:
        # This computer mined before with the older package: keep paying the same address.
        node_key = node_payout_key(home)
        if node_key is not None and node_key.address == previous:
            save_local(local_path, node_key)
            save_choice(home, previous, "local")
            sync_screen_wallet(home, ui_dir, node_key)
            return previous, "kept-local", False
        save_choice(home, previous, "given")
        return previous, "kept-given", False

    scheme = scheme_for_address_type(address_type or wallet_type_from_env())
    wallet = Wallet.generate(local_path, scheme=scheme)
    save_local(local_path, wallet)
    save_choice(home, wallet.address, "local")
    sync_screen_wallet(home, ui_dir, wallet)
    return wallet.address, "local", True


def describe(home: Path, ui_dir: Path, show_secret: bool = False) -> str:
    choice = read_json(home / "miner-payout.json") if (home / "miner-payout.json").exists() else None
    addr = choice.get("address") if choice else None
    if not addr:
        addr = conf_payout(home)
    if not addr:
        return "No miner wallet yet. Run ./start-miner.sh once and it makes one on this computer."
    out = ["Payout address: " + addr]
    holder = key_holder(home, ui_dir, addr)
    if holder:
        out.append("Key file:       " + str(holder))
        out.append("")
        out.append("BACK UP THE KEY FILE. Copy " + str(holder) + " to a USB stick or another")
        out.append("safe place. If you lose it, you lose the TCH in this wallet. Anyone who gets")
        out.append("the file can spend your TCH, so never share it, post it or upload it.")
        if show_secret:
            data = read_json(holder)
            out.append("")
            if is_encrypted_wallet(data):
                try:
                    secret = seed_from_wallet_data(data, None, holder).hex()
                except WalletPasswordError as exc:
                    secret = "(encrypted: " + str(exc) + ")"
                out.append("Secret key (keep private): " + secret)
            else:
                secret = data.get("seed_hex") or data.get("secret_hex")
                out.append("Secret key (keep private): " + str(secret))
    else:
        out.append("Key file:       not on this computer. The key for this address is in the wallet")
        out.append("                where the address was made (for example the web wallet's 24 words).")
    return "\n".join(out)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, home = argv[1], Path(argv[2])
    ui_dir = home / "mainnet-ui"
    if cmd == "resolve":
        extra = argv[3:]
        address_type = wallet_type_from_env()
        if extra and extra[0] not in ("--type",) and not extra[0].startswith("-"):
            ui_dir = Path(extra[0])
            extra = extra[1:]
        if extra[:1] == ["--type"] and len(extra) >= 2:
            address_type = extra[1]
            extra = extra[2:]
        if extra:
            print("usage: minerwallet.py resolve HOME [UI_DIR] [--type tchq1|tch1]", file=sys.stderr)
            return 2
        addr, mode, created = resolve(home, ui_dir, address_type)
        print(addr, mode, "new" if created else "reused")
        return 0
    if cmd == "save-given":
        addr = argv[3]
        if not ADDR_RE.fullmatch(addr):
            return 2
        try:
            decode_address(addr)
        except Exception:
            return 2
        home.mkdir(parents=True, exist_ok=True)
        save_choice(home, addr, "given")
        holder = key_holder(home, ui_dir, addr)
        if holder:
            sync_screen_wallet(home, ui_dir, load_wallet_file(holder))
        return 0
    if cmd == "info":
        print(describe(home, ui_dir, "--show-secret" in argv[3:]))
        return 0
    if cmd == "address":
        choice = read_json(home / "miner-payout.json") if (home / "miner-payout.json").exists() else None
        addr = (choice or {}).get("address") or conf_payout(home) or ""
        print(addr)
        return 0
    print("unknown command", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
