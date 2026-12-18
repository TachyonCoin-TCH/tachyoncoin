"""Local TachyonCoin wallet: addresses, amounts, and transfer signing.

The key never leaves this process. Signing matches the node's Ed25519
preimage (domain TACH.tx.v2, little-endian lengths, SHA-256, then Ed25519).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DECIMALS = 100_000_000
INITIAL_SUBSIDY = 5_000_000_000
HALVING_INTERVAL = 300_000
ADDRESS_PREFIXES = ("ttchq1", "rtchq1", "tchq1", "ttch1", "rtch1", "tch1")
_AMOUNT = re.compile(r"\d+(\.\d{0,8})?")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return sha256(sha256(data))


def subsidy_at(height: int, initial: int = INITIAL_SUBSIDY, interval: int = HALVING_INTERVAL) -> int:
    if interval <= 0 or initial <= 0 or height < 0:
        return 0
    era = height // interval
    if era >= 63:
        return 0
    return initial >> era


def next_halving_height(height: int, interval: int = HALVING_INTERVAL) -> int:
    if interval <= 0:
        return 0
    return (height // interval + 1) * interval


def compact_target(bits: int) -> int:
    exponent = (bits >> 24) & 0xFF
    mantissa = bits & 0xFFFFFF
    if mantissa & 0x800000:
        mantissa &= 0x7FFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    shift = 8 * (exponent - 3)
    if shift >= 256:
        return 0
    return mantissa << shift


def difficulty_from_bits(bits: int) -> float:
    target = compact_target(bits)
    anchor = compact_target(0x1D00FFFF)
    if target <= 0:
        return 0.0
    return anchor / target


def format_difficulty(bits: int) -> str:
    value = difficulty_from_bits(bits)
    if value <= 0:
        return "0"
    if value >= 1000:
        return f"{value:,.2f}"
    if value >= 1:
        return f"{value:,.4f}"
    return f"{value:.4e}"


def expected_hashes(bits: int) -> float:
    target = compact_target(bits)
    if target <= 0:
        return 1.0
    return float(1 << 256) / float(target + 1)


def format_amount(base: int) -> str:
    sign = "-" if base < 0 else ""
    base = abs(int(base))
    return f"{sign}{base // DECIMALS}.{base % DECIMALS:08d}"


def parse_amount(text: str) -> int:
    raw = text.strip().replace(",", "")
    if raw.startswith("+"):
        raw = raw[1:]
    if not raw or not _AMOUNT.fullmatch(raw):
        raise ValueError("bad amount")
    if "." in raw:
        whole, frac = raw.split(".", 1)
        if len(frac) > 8:
            raise ValueError("at most 8 decimal places")
        frac = (frac + "00000000")[:8]
    else:
        whole, frac = raw, "00000000"
    if whole == "":
        whole = "0"
    value = int(whole) * DECIMALS + int(frac)
    if value < 0:
        raise ValueError("bad amount")
    return value


def ed25519_on_curve(raw: bytes) -> bool:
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


def is_pq_account(raw: bytes) -> bool:
    return len(raw) == 32 and not ed25519_on_curve(raw)


def encode_address(public: bytes, prefix: str | None = None) -> str:
    if len(public) != 32:
        raise ValueError("public key length")
    if prefix is None:
        prefix = "tchq1" if is_pq_account(public) else "tch1"
    return prefix + public.hex() + sha256d(public)[:4].hex()


def decode_address(text: str) -> bytes:
    raw = "".join(text.split())
    prefix = next((item for item in ADDRESS_PREFIXES if raw.startswith(item)), None)
    if prefix is None:
        raise ValueError("bad address")
    body = raw[len(prefix):]
    if len(body) != 64 + 8:
        raise ValueError("bad address")
    try:
        public = bytes.fromhex(body[:64])
        given = bytes.fromhex(body[64:])
    except ValueError as exc:
        raise ValueError("bad address") from exc
    if sha256d(public)[:4] != given:
        raise ValueError("bad address")
    if prefix.endswith("q1"):
        if not is_pq_account(public):
            raise ValueError("invalid post-quantum address")
    else:
        if not ed25519_on_curve(public):
            raise ValueError("invalid public key")
        try:
            Ed25519PublicKey.from_public_bytes(public)
        except Exception as exc:
            raise ValueError("invalid public key") from exc
    return public


def _u16(value: int) -> bytes:
    return int(value).to_bytes(2, "little")


def _u64(value: int) -> bytes:
    return int(value).to_bytes(8, "little")


def _append_str(text: str) -> bytes:
    blob = text.encode()
    if len(blob) > 65535:
        raise ValueError("string too long")
    return _u16(len(blob)) + blob


def transfer_preimage(sender: bytes, receiver: bytes, amount: int, fee: int, nonce: int, chain_id: str) -> bytes:
    locks = sorted({sender, receiver})
    out = bytearray(b"TACH.tx.v2")
    out += _append_str(chain_id)
    out.append(1)  # transfer
    out.append(0)  # native asset
    out += sender
    out += receiver
    out += _u64(amount)
    out += _u64(fee)
    out += _u64(nonce)
    out += _u16(len(locks))
    for lock in locks:
        out += lock
    out.append(0)  # no external txid
    out += _append_str("")
    return bytes(out)


class Wallet:
    def __init__(self, seed: bytes, path: Path | None = None):
        if len(seed) != 32:
            raise ValueError("seed length")
        self.seed = seed
        self.path = path
        self.private = Ed25519PrivateKey.from_private_bytes(seed)
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.address = encode_address(self.public)

    @classmethod
    def generate(cls, path: Path | None = None) -> "Wallet":
        return cls(os.urandom(32), path)

    @classmethod
    def load_or_create(cls, path: Path) -> "Wallet":
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text())
            seed = bytes.fromhex(data["secret_hex"])
            wallet = cls(seed, path)
            if data.get("address") != wallet.address:
                raise ValueError("wallet file does not match its secret")
            return wallet
        wallet = cls.generate(path)
        wallet.save()
        return wallet

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "secret_hex": self.seed.hex(),
            "public_hex": self.public.hex(),
            "address": self.address,
        }
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)
        os.chmod(self.path, 0o600)

    def sign_transfer(self, receiver_text: str, amount: int, fee: int, nonce: int, chain_id: str) -> tuple[str, str]:
        receiver = decode_address(receiver_text)
        preimage = transfer_preimage(self.public, receiver, amount, fee, nonce, chain_id)
        digest = sha256(preimage)
        signature = self.private.sign(digest)
        if len(signature) != 64:
            raise RuntimeError("bad signature length")
        Ed25519PublicKey.from_public_bytes(self.public).verify(signature, digest)
        raw = preimage + signature
        return raw.hex(), digest.hex()
