"""Local TachyonCoin wallet: addresses, amounts, and transfer signing.

The key never leaves this process. New wallets default to NIST FIPS 204
ML-DSA-44 (domain TACH.tx.v3, tchq1 addresses). Existing Ed25519 wallets
keep signing TACH.tx.v2. Pass scheme="ed25519" or address type tch1 to
create a legacy wallet.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import sys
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
SCHEME_ED25519 = "ed25519"
SCHEME_MLDSA44 = "ml-dsa-44"
DEFAULT_SCHEME = SCHEME_MLDSA44
DEFAULT_ADDRESS_TYPE = "tchq1"


def scheme_for_address_type(address_type: str | None = None) -> str:
    """Map a user-facing address type to a signature scheme.

    New wallets default to tchq1. Pass tch1 (or legacy / ed25519) to create
    a classic Ed25519 wallet.
    """
    text = (address_type or DEFAULT_ADDRESS_TYPE).strip().lower()
    if text in ("", "tchq1", "ml-dsa-44", "pq", "default"):
        return SCHEME_MLDSA44
    if text in ("tch1", "ed25519", "legacy"):
        return SCHEME_ED25519
    raise ValueError("address type must be tchq1 or tch1")


PQ_PUBKEY_BYTES = 1312
PQ_SIG_BYTES = 2420
# Conservative serialized sizes used when quoting a fee before the witness exists.
ED25519_TRANSFER_WEIGHT = 250
MLDSA_TRANSFER_WEIGHT = 4100
_AMOUNT = re.compile(r"\d+(\.\d{0,8})?")
_PQ_LIB = None

# ---------------------------------------------------------------------------
# Wallet-at-rest encryption (audit High #6).
#
# Encrypted wallet JSON (never contains "secret_hex"):
#   {"encrypted": true, "version": 1, "kdf": "scrypt", "cipher": "aes-256-gcm",
#    "kdf_params": {"n": 32768, "r": 8, "p": 1}, "salt": b64, "nonce": b64,
#    "ciphertext": b64, "public_hex": ..., "address": ...}
# The key is derived with hashlib.scrypt (stdlib) and the secret is sealed with
# AES-256-GCM from the 'cryptography' package, which the miner installer already
# installs (python3-cryptography) and which this wallet already uses for Ed25519.
# The address and public key are bound as authenticated data, so they cannot be
# swapped without the decryption failing.
# ---------------------------------------------------------------------------

WALLET_PASSWORD_ENV = "TACHYON_WALLET_PASSWORD"
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_WALLET_AAD_TAG = b"tachyoncoin-wallet-v1"


class WalletPasswordError(ValueError):
    """The wallet file is encrypted and the password is missing or wrong."""


def wallet_password(password: str | None = None) -> str | None:
    if password:
        return password
    env = os.environ.get(WALLET_PASSWORD_ENV, "")
    return env if env else None


def is_encrypted_wallet(data) -> bool:
    return isinstance(data, dict) and bool(data.get("encrypted"))


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _derive_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if not (1 << 14) <= n <= (1 << 20) or not 1 <= r <= 32 or not 1 <= p <= 16:
        raise ValueError("unsupported scrypt parameters")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32,
                          maxmem=128 * n * r * 2 + (1 << 20))


def _wallet_aad(address: str, public_hex: str) -> bytes:
    return _WALLET_AAD_TAG + b"|" + address.encode("ascii") + b"|" + public_hex.encode("ascii")


def encrypt_secret(seed: bytes, password: str, public_hex: str, address: str, scheme: str = SCHEME_ED25519) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not password:
        raise WalletPasswordError("empty wallet password")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    ct = AESGCM(key).encrypt(nonce, seed, _wallet_aad(address, public_hex))
    return {
        "encrypted": True,
        "version": 1,
        "kdf": "scrypt",
        "cipher": "aes-256-gcm",
        "kdf_params": {"n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P},
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ct),
        "public_hex": public_hex,
        "address": address,
        "scheme": scheme,
    }


def decrypt_secret(data: dict, password: str | None, path=None) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    where = (" " + str(path)) if path else ""
    if not password:
        raise WalletPasswordError(
            "wallet file" + where + " is encrypted; set " + WALLET_PASSWORD_ENV + " to open it")
    try:
        if data.get("kdf") != "scrypt" or data.get("cipher") != "aes-256-gcm":
            raise ValueError("unsupported wallet encryption")
        kp = data.get("kdf_params") or {}
        key = _derive_key(password, _b64d(data["salt"]), int(kp.get("n", _SCRYPT_N)),
                          int(kp.get("r", _SCRYPT_R)), int(kp.get("p", _SCRYPT_P)))
        seed = AESGCM(key).decrypt(_b64d(data["nonce"]), _b64d(data["ciphertext"]),
                                   _wallet_aad(str(data.get("address", "")), str(data.get("public_hex", ""))))
    except InvalidTag:
        raise WalletPasswordError("wrong wallet password or damaged encrypted wallet file" + where) from None
    except WalletPasswordError:
        raise
    except Exception:
        raise ValueError("encrypted wallet file" + where + " is damaged or incomplete") from None
    if len(seed) != 32:
        raise ValueError("encrypted wallet file" + where + " is damaged or incomplete")
    return seed


def seed_from_wallet_data(data, password: str | None = None, path=None) -> bytes:
    """Return the 32-byte secret from a plaintext (legacy) or encrypted wallet dict."""
    if not isinstance(data, dict):
        raise ValueError("wallet file is damaged or incomplete")
    if is_encrypted_wallet(data):
        return decrypt_secret(data, wallet_password(password), path)
    if data.get("scheme") == SCHEME_MLDSA44 or (data.get("seed_hex") and not data.get("secret_hex")):
        return bytes.fromhex(data["seed_hex"])
    return bytes.fromhex(data["secret_hex"])


def wallet_payload(seed: bytes, public_hex: str, address: str, password: str | None = None,
                   keep_encrypted: bool = False, path=None, scheme: str = SCHEME_ED25519,
                   extra: dict | None = None) -> dict:
    """Build the JSON dict to write. Encrypted when a password is available."""
    pw = wallet_password(password)
    if pw:
        payload = encrypt_secret(seed, pw, public_hex, address, scheme=scheme)
        if extra:
            payload.update({k: v for k, v in extra.items() if k not in ("secret_hex", "seed_hex")})
        return payload
    if keep_encrypted:
        # Never silently downgrade an encrypted wallet to plaintext.
        raise WalletPasswordError(
            "wallet file" + ((" " + str(path)) if path else "") + " is encrypted; set "
            + WALLET_PASSWORD_ENV + " before saving it again (refusing to write it unencrypted)")
    print(
        "WARNING: wallet key" + ((" " + str(path)) if path else "") + " is saved UNENCRYPTED (protected only by "
        "file permissions 0600). Set " + WALLET_PASSWORD_ENV + " to encrypt it with a password.",
        file=sys.stderr,
    )
    if scheme == SCHEME_MLDSA44:
        payload = {"scheme": SCHEME_MLDSA44, "seed_hex": seed.hex(), "public_hex": public_hex, "address": address}
    else:
        payload = {"scheme": SCHEME_ED25519, "secret_hex": seed.hex(), "public_hex": public_hex, "address": address}
    if extra:
        payload.update(extra)
    return payload


def file_is_encrypted_wallet(path: Path) -> bool:
    try:
        return is_encrypted_wallet(json.loads(Path(path).read_text()))
    except (OSError, ValueError):
        return False


def write_private_file(path: Path, text: str) -> None:
    """Atomically write text to path, created with mode 0600 from the very first byte (Low #24)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)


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


def transfer_preimage(sender: bytes, receiver: bytes, amount: int, fee: int, nonce: int, chain_id: str,
                      scheme: str = SCHEME_ED25519) -> bytes:
    locks = sorted({sender, receiver})
    if scheme == SCHEME_MLDSA44:
        out = bytearray(b"TACH.tx.v3")
        out.append(1)  # SigScheme::MlDsa44
    else:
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


def _pq_lib_candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    env = os.environ.get("TACHYON_PQ_LIB") or os.environ.get("TACHYON_POW_LIB")
    out = []
    if env:
        out.append(Path(env))
    for root in (here.parent, here, Path.cwd()):
        out.extend([
            root / "build" / "libtachyon_pow.so",
            root / "build-ui" / "libtachyon_pow.so",
            root / "build-release" / "libtachyon_pow.so",
            root / "build" / "libtachyon_pow.dylib",
            root / "build-ui" / "libtachyon_pow.dylib",
            root / "build-release" / "libtachyon_pow.dylib",
        ])
    out.append(Path("/usr/local/lib/libtachyon_pow.so"))
    out.append(Path("/usr/local/lib/libtachyon_pow.dylib"))
    out.append(Path("/opt/homebrew/lib/libtachyon_pow.dylib"))
    return out


def pq_lib():
    """Load libtachyon_pow.so, which now also exports the ML-DSA-44 helpers."""
    global _PQ_LIB
    if _PQ_LIB is not None:
        return _PQ_LIB
    last = None
    for path in _pq_lib_candidates():
        if not path.is_file():
            continue
        try:
            lib = ctypes.CDLL(str(path))
            lib.tachyon_pq_from_seed.argtypes = [
                ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_uint8),
            ]
            lib.tachyon_pq_from_seed.restype = ctypes.c_int
            lib.tachyon_pq_sign_hash.argtypes = [
                ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8),
                ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
            ]
            lib.tachyon_pq_sign_hash.restype = ctypes.c_int
            if hasattr(lib, "tachyon_pq_sign_hash_ctx"):
                lib.tachyon_pq_sign_hash_ctx.argtypes = [
                    ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8),
                    ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
                ]
                lib.tachyon_pq_sign_hash_ctx.restype = ctypes.c_int
            _PQ_LIB = lib
            return lib
        except OSError as exc:
            last = exc
    raise RuntimeError(
        "ML-DSA-44 wallet support needs libtachyon_pow.so (build the node, or set TACHYON_PQ_LIB)"
        + (": " + str(last) if last else "")
    )


def pq_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise ValueError("seed length")
    lib = pq_lib()
    seed_buf = (ctypes.c_uint8 * 32).from_buffer_copy(seed)
    pub = (ctypes.c_uint8 * PQ_PUBKEY_BYTES)()
    acct = (ctypes.c_uint8 * 32)()
    rc = lib.tachyon_pq_from_seed(seed_buf, pub, PQ_PUBKEY_BYTES, acct)
    if rc != 0:
        raise RuntimeError("ML-DSA-44 keygen failed")
    return bytes(pub), bytes(acct)


# Historical ML-DSA-44 signatures use an empty FIPS 204 context. After
# stark_pi_mldsa_ctx_activation_height, consensus requires this domain string.
# A payment signed with the empty context and still pending at block 160000
# is rejected and must be signed again. Update wallets before that height.
PQ_TX_CTX_V2 = b"TachyonCoin/tx/v6"


def pq_sign_hash(seed: bytes, digest: bytes, ctx: bytes = b"") -> bytes:
    if len(seed) != 32 or len(digest) != 32:
        raise ValueError("seed or hash length")
    if len(ctx) > 255:
        raise ValueError("ML-DSA-44 context longer than 255 bytes")
    lib = pq_lib()
    seed_buf = (ctypes.c_uint8 * 32).from_buffer_copy(seed)
    hash_buf = (ctypes.c_uint8 * 32).from_buffer_copy(digest)
    sig = (ctypes.c_uint8 * PQ_SIG_BYTES)()
    if ctx:
        if not hasattr(lib, "tachyon_pq_sign_hash_ctx"):
            raise RuntimeError("libtachyon_pow.so is too old for ML-DSA-44 context signing")
        ctx_buf = (ctypes.c_uint8 * len(ctx)).from_buffer_copy(ctx)
        rc = lib.tachyon_pq_sign_hash_ctx(seed_buf, hash_buf, ctx_buf, len(ctx), sig, PQ_SIG_BYTES)
    else:
        rc = lib.tachyon_pq_sign_hash(seed_buf, hash_buf, sig, PQ_SIG_BYTES)
    if rc != 0:
        raise RuntimeError("ML-DSA-44 signing failed")
    return bytes(sig)


def scheme_from_wallet_data(data) -> str:
    if not isinstance(data, dict):
        return SCHEME_ED25519
    scheme = str(data.get("scheme") or "")
    if scheme == SCHEME_MLDSA44 or (data.get("seed_hex") and not data.get("secret_hex")):
        return SCHEME_MLDSA44
    address = str(data.get("address") or "")
    if address.startswith(("tchq1", "ttchq1", "rtchq1")):
        return SCHEME_MLDSA44
    return SCHEME_ED25519


def wallet_from_data(data, password: str | None = None, path: Path | None = None) -> "Wallet":
    seed = seed_from_wallet_data(data, password, path)
    return Wallet(seed, path, scheme=scheme_from_wallet_data(data))


class Wallet:
    def __init__(self, seed: bytes, path: Path | None = None, scheme: str = SCHEME_ED25519):
        if len(seed) != 32:
            raise ValueError("seed length")
        if scheme not in (SCHEME_ED25519, SCHEME_MLDSA44):
            raise ValueError("unknown signature scheme")
        self.seed = seed
        self.path = path
        self.scheme = scheme
        self.pq_pubkey = b""
        if scheme == SCHEME_MLDSA44:
            self.private = None
            self.pq_pubkey, self.public = pq_from_seed(seed)
            self.address = encode_address(self.public)
        else:
            self.private = Ed25519PrivateKey.from_private_bytes(seed)
            self.public = self.private.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            self.address = encode_address(self.public)

    @classmethod
    def generate(cls, path: Path | None = None, scheme: str = DEFAULT_SCHEME) -> "Wallet":
        return cls(os.urandom(32), path, scheme=scheme)

    @classmethod
    def load_or_create(cls, path: Path, password: str | None = None, scheme: str = DEFAULT_SCHEME) -> "Wallet":
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text())
            wallet = wallet_from_data(data, password, path)
            if data.get("address") != wallet.address:
                raise ValueError("wallet file does not match its secret")
            # Upgrade a legacy plaintext wallet to encrypted once a password is configured.
            if wallet_password(password) and not is_encrypted_wallet(data):
                wallet.save(password)
            return wallet
        wallet = cls.generate(path, scheme=scheme)
        wallet.save(password)
        return wallet

    def save(self, password: str | None = None) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        keep_encrypted = self.path.exists() and file_is_encrypted_wallet(self.path)
        extra = None
        public_hex = self.public.hex()
        if self.scheme == SCHEME_MLDSA44:
            public_hex = self.pq_pubkey.hex()
            extra = {"account_id_hex": self.public.hex()}
        payload = wallet_payload(self.seed, public_hex, self.address, password,
                                 keep_encrypted=keep_encrypted, path=self.path,
                                 scheme=self.scheme, extra=extra)
        write_private_file(self.path, json.dumps(payload, indent=2) + "\n")

    def sign_transfer(self, receiver_text: str, amount: int, fee: int, nonce: int, chain_id: str,
                      pq_ctx: bytes = b"") -> tuple[str, str]:
        receiver = decode_address(receiver_text)
        preimage = transfer_preimage(self.public, receiver, amount, fee, nonce, chain_id, scheme=self.scheme)
        digest = sha256(preimage)
        if self.scheme == SCHEME_MLDSA44:
            signature = pq_sign_hash(self.seed, digest, pq_ctx)
            if len(signature) != PQ_SIG_BYTES:
                raise RuntimeError("bad signature length")
            raw = preimage + _u16(len(self.pq_pubkey)) + self.pq_pubkey + _u16(len(signature)) + signature
            return raw.hex(), digest.hex()
        signature = self.private.sign(digest)
        if len(signature) != 64:
            raise RuntimeError("bad signature length")
        Ed25519PublicKey.from_public_bytes(self.public).verify(signature, digest)
        raw = preimage + signature
        return raw.hex(), digest.hex()

    def transfer_weight_hint(self) -> int:
        return MLDSA_TRANSFER_WEIGHT if self.scheme == SCHEME_MLDSA44 else ED25519_TRANSFER_WEIGHT
