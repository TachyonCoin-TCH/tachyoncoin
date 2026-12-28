#include "tachyoncoin/common.hpp"

#include <openssl/bn.h>
#include <openssl/sha.h>
extern "C" {
#include "api.h"
}
#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <mutex>
#include <sstream>

namespace tachyoncoin {
namespace {

struct SodiumInit {
    SodiumInit() {
        if (sodium_init() < 0) throw Error("libsodium init failed");
    }
};
SodiumInit g_sodium;

}  // namespace

bool sha256_accel();
void sha256_accel_hash(const uint8_t* data, size_t n, uint8_t out[32]);
void sha256_accel_node(const uint8_t left[32], const uint8_t right[32], uint8_t out[32]);

Hash sha256(const uint8_t* data, size_t n) {
    Hash out{};
    if (sha256_accel()) sha256_accel_hash(data, n, out.data());
    else SHA256(data, n, out.data());
    return out;
}
Hash sha256_node(const Hash& left, const Hash& right) {
    if (sha256_accel()) {
        Hash out{};
        sha256_accel_node(left.data(), right.data(), out.data());
        return out;
    }
    uint8_t buf[76];
    std::memcpy(buf, "TACH.node.v1", 12);
    std::memcpy(buf + 12, left.data(), 32);
    std::memcpy(buf + 44, right.data(), 32);
    return sha256(buf, sizeof(buf));
}
Hash sha256(const std::vector<uint8_t>& data) { return sha256(data.data(), data.size()); }
Hash sha256(std::string_view data) { return sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size()); }

Hash sha256d(const uint8_t* data, size_t n) {
    auto first = sha256(data, n);
    return sha256(first.data(), first.size());
}

// Compact RIPEMD-160 (Bitcoin hash160).
void ripemd160(const uint8_t* data, size_t n, uint8_t out[20]) {
    static constexpr uint32_t K1[5] = {0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E};
    static constexpr uint32_t K2[5] = {0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000};
    static constexpr int R1[80] = {0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
                                   10, 6,  15, 3,  12, 0,  9,  5,  2,  14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
                                   2,  7,  0,  6,  13, 11, 5,  12, 1,  9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
                                   14, 5,  6,  2,  4,  0,  5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
    static constexpr int R2[80] = {5,  14, 7,  0,  9,  2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12, 6,  11, 3,  7,
                                   0,  13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,  15, 5,  1,  3,  7,  14, 6,  9,
                                   11, 8,  12, 2,  10, 0,  4,  13, 8,  6,  4,  1,  3,  11, 15, 0,  5,  12, 2,  13,
                                   9,  7,  10, 14, 12, 15, 10, 4,  1,  5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11};
    static constexpr int S1[80] = {11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
                                   11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
                                   14, 8,  13, 6,  5,  12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
                                   8,  6,  5,  12, 9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
    static constexpr int S2[80] = {8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
                                   12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
                                   12, 13, 5,  14, 13, 13, 7,  5,  15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
                                   12, 5,  15, 8,  8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
    auto rotl = [](uint32_t x, int s) { return (x << s) | (x >> (32 - s)); };
    auto f = [](int j, uint32_t x, uint32_t y, uint32_t z) {
        if (j < 16) return x ^ y ^ z;
        if (j < 32) return (x & y) | (~x & z);
        if (j < 48) return (x | ~y) ^ z;
        if (j < 64) return (x & z) | (y & ~z);
        return x ^ (y | ~z);
    };
    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    std::vector<uint8_t> msg(data, data + n);
    uint64_t bitlen = static_cast<uint64_t>(n) * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>(bitlen >> (8 * i)));
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t x[16];
        for (int i = 0; i < 16; ++i) {
            x[i] = static_cast<uint32_t>(msg[off + i * 4]) | (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 8) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 16) | (static_cast<uint32_t>(msg[off + i * 4 + 3]) << 24);
        }
        uint32_t a1 = h0, b1 = h1, c1 = h2, d1 = h3, e1 = h4;
        uint32_t a2 = h0, b2 = h1, c2 = h2, d2 = h3, e2 = h4;
        for (int j = 0; j < 80; ++j) {
            uint32_t t = rotl(a1 + f(j, b1, c1, d1) + x[R1[j]] + K1[j / 16], S1[j]) + e1;
            a1 = e1;
            e1 = d1;
            d1 = rotl(c1, 10);
            c1 = b1;
            b1 = t;
            t = rotl(a2 + f(79 - j, b2, c2, d2) + x[R2[j]] + K2[j / 16], S2[j]) + e2;
            a2 = e2;
            e2 = d2;
            d2 = rotl(c2, 10);
            c2 = b2;
            b2 = t;
        }
        uint32_t t = h1 + c1 + d2;
        h1 = h2 + d1 + e2;
        h2 = h3 + e1 + a2;
        h3 = h4 + a1 + b2;
        h4 = h0 + b1 + c2;
        h0 = t;
    }
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4] = static_cast<uint8_t>(hs[i]);
        out[i * 4 + 1] = static_cast<uint8_t>(hs[i] >> 8);
        out[i * 4 + 2] = static_cast<uint8_t>(hs[i] >> 16);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] >> 24);
    }
}

std::string hex_encode(const uint8_t* data, size_t n) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        s[i * 2] = kHex[data[i] >> 4];
        s[i * 2 + 1] = kHex[data[i] & 0xf];
    }
    return s;
}
std::string hex_encode(const Hash& h) { return hex_encode(h.data(), h.size()); }

std::vector<uint8_t> hex_decode(std::string_view s) {
    if (s.size() % 2) throw Error("bad hex");
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = nibble(s[i * 2]);
        int lo = nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) throw Error("bad hex");
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

Hash parse_hash(std::string_view s) {
    auto raw = hex_decode(s);
    if (raw.size() != 32) throw Error("expected 32 bytes");
    Hash h{};
    std::memcpy(h.data(), raw.data(), 32);
    return h;
}

std::string format_amount(uint64_t base) {
    std::ostringstream os;
    os << (base / kDecimals) << '.' << std::setw(8) << std::setfill('0') << (base % kDecimals);
    return os.str();
}

uint64_t parse_decimal_amount(std::string_view in) {
    while (!in.empty() && (in.front() == ' ' || in.front() == '\t')) in.remove_prefix(1);
    while (!in.empty() && (in.back() == ' ' || in.back() == '\t')) in.remove_suffix(1);
    if (in.empty()) throw Error("empty amount");
    auto dot = in.find('.');
    std::string whole;
    std::string frac = "00000000";
    if (dot == std::string_view::npos) {
        whole = std::string(in);
    } else {
        if (in.size() - dot - 1 > 8) throw Error("at most 8 decimal places");
        whole = std::string(in.substr(0, dot));
        frac = std::string(in.substr(dot + 1));
        if (frac.empty() && whole.empty()) throw Error("at most 8 decimal places");
        while (frac.size() < 8) frac.push_back('0');
    }
    if (whole.empty() || !std::all_of(whole.begin(), whole.end(), ::isdigit) ||
        !std::all_of(frac.begin(), frac.end(), ::isdigit)) {
        throw Error("bad amount");
    }
    uint64_t w = std::stoull(whole);
    uint64_t f = std::stoull(frac);
    if (w > UINT64_MAX / kDecimals) throw Error("amount overflow");
    uint64_t v = w * kDecimals;
    if (v > UINT64_MAX - f) throw Error("amount overflow");
    return v + f;
}

void append_u16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v));
    out.push_back(static_cast<uint8_t>(v >> 8));
}
void append_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void append_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void append_str(std::vector<uint8_t>& out, std::string_view s) {
    if (s.size() > 65535) throw Error("string too long");
    append_u16(out, static_cast<uint16_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

const uint8_t* Reader::take(size_t n) {
    if (i_ + n > n_) throw Error("malformed bytes: short read");
    const uint8_t* p = data_ + i_;
    i_ += n;
    return p;
}
void Reader::expect(std::string_view magic) {
    auto b = take(magic.size());
    if (std::memcmp(b, magic.data(), magic.size()) != 0) throw Error("malformed bytes: magic");
}
uint8_t Reader::u8() { return take(1)[0]; }
uint16_t Reader::u16() {
    auto b = take(2);
    return static_cast<uint16_t>(b[0] | (b[1] << 8));
}
uint32_t Reader::u32() {
    auto b = take(4);
    return static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) | (static_cast<uint32_t>(b[2]) << 16) |
           (static_cast<uint32_t>(b[3]) << 24);
}
uint64_t Reader::u64() {
    auto b = take(8);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[i]) << (8 * i);
    return v;
}
Id20 Reader::arr20() {
    Id20 out{};
    std::memcpy(out.data(), take(20), 20);
    return out;
}
Hash Reader::arr32() {
    Hash h{};
    std::memcpy(h.data(), take(32), 32);
    return h;
}
Sig Reader::arr64() {
    Sig s{};
    std::memcpy(s.data(), take(64), 64);
    return s;
}
std::string Reader::str() {
    auto n = u16();
    if (n > 1024) throw Error("malformed bytes: string too long");
    auto b = take(n);
    return std::string(reinterpret_cast<const char*>(b), n);
}
std::vector<uint8_t> Reader::bytes(size_t n) {
    auto b = take(n);
    return std::vector<uint8_t>(b, b + n);
}

Keypair Keypair::from_secret(const std::array<uint8_t, 32>& secret) {
    Keypair k;
    k.secret = secret;
    unsigned char sk[64];
    if (crypto_sign_seed_keypair(k.public_key.data(), sk, secret.data()) != 0) throw Error("bad ed25519 seed");
    return k;
}
Keypair Keypair::generate() {
    std::array<uint8_t, 32> secret{};
    randombytes_buf(secret.data(), secret.size());
    return from_secret(secret);
}
Keypair Keypair::from_secret_hex(std::string_view hex) {
    auto raw = hex_decode(hex);
    if (raw.size() != 32) throw Error("secret length");
    std::array<uint8_t, 32> secret{};
    std::memcpy(secret.data(), raw.data(), 32);
    return from_secret(secret);
}
Sig Keypair::sign_hash(const Hash& hash) const {
    unsigned char sk[64];
    unsigned char pk[32];
    crypto_sign_seed_keypair(pk, sk, secret.data());
    Sig sig{};
    crypto_sign_detached(sig.data(), nullptr, hash.data(), hash.size(), sk);
    return sig;
}
std::string Keypair::address() const { return encode_address(public_key); }

namespace {

// Successful (message hash, signature, pubkey) triples. A preconfirmation
// verifies the transaction; block inclusion finds the same triple here and
// does not run Ed25519 again. A triple that was never checked still is.
constexpr size_t kSigSlots = 1024;
struct SigHit {
    uint32_t epoch = 0;
    Hash hash{};
    Sig sig{};
    Pubkey pub{};
};
SigHit g_sig_slots[kSigSlots];
uint32_t g_sig_epoch = 1;
std::mutex g_sig_mu;

size_t sig_slot(const Hash& hash) {
    uint64_t x = 0;
    std::memcpy(&x, hash.data(), sizeof(x));
    return static_cast<size_t>(x) & (kSigSlots - 1);
}

bool sig_cached(const Pubkey& pub, const Hash& hash, const Sig& sig) {
    std::lock_guard lock(g_sig_mu);
    const SigHit& hit = g_sig_slots[sig_slot(hash)];
    return hit.epoch == g_sig_epoch && hit.hash == hash && hit.sig == sig && hit.pub == pub;
}

void sig_store(const Pubkey& pub, const Hash& hash, const Sig& sig) {
    std::lock_guard lock(g_sig_mu);
    g_sig_slots[sig_slot(hash)] = SigHit{g_sig_epoch, hash, sig, pub};
}

}  // namespace

namespace {

struct PqSigHit {
    uint32_t epoch = 0;
    Hash hash{};
    Hash pub_hash{};
    Hash sig_hash{};
    Hash ctx_hash{};
};
PqSigHit g_pq_sig_slots[kSigSlots];

Hash pq_ctx_hash(std::string_view ctx) {
    if (ctx.empty()) return Hash{};
    return sha256(ctx);
}

bool pq_sig_cached(const Hash& pub_hash, const Hash& hash, const Hash& sig_hash, const Hash& ctx_hash) {
    std::lock_guard lock(g_sig_mu);
    const PqSigHit& hit = g_pq_sig_slots[sig_slot(hash)];
    return hit.epoch == g_sig_epoch && hit.hash == hash && hit.pub_hash == pub_hash && hit.sig_hash == sig_hash &&
           hit.ctx_hash == ctx_hash;
}

void pq_sig_store(const Hash& pub_hash, const Hash& hash, const Hash& sig_hash, const Hash& ctx_hash) {
    std::lock_guard lock(g_sig_mu);
    g_pq_sig_slots[sig_slot(hash)] = PqSigHit{g_sig_epoch, hash, pub_hash, sig_hash, ctx_hash};
}

}  // namespace

void clear_signature_cache() {
    std::lock_guard lock(g_sig_mu);
    ++g_sig_epoch;
    if (g_sig_epoch == 0) {
        std::memset(g_sig_slots, 0, sizeof(g_sig_slots));
        std::memset(g_pq_sig_slots, 0, sizeof(g_pq_sig_slots));
        g_sig_epoch = 1;
    }
}

void verify_hash(const Pubkey& pub, const Hash& hash, const Sig& sig) {
    if (sig_cached(pub, hash, sig)) return;
    // crypto_sign_verify_detached rejects a public key that is not a point.
    if (crypto_sign_verify_detached(sig.data(), hash.data(), hash.size(), pub.data()) != 0) {
        throw Error("bad signature");
    }
    sig_store(pub, hash, sig);
}

bool ed25519_point_ok(const Pubkey& pub) { return crypto_core_ed25519_is_valid_point(pub.data()) == 1; }

bool ed25519_on_curve(const Pubkey& pub) {
    // Canonical Edwards25519 curve membership test (RFC 8032):
    // p = 2^255 - 19, d = -121665 * 121666^(-1) mod p.
    // A 32-byte little-endian string encodes a curve point iff y < p and
    // x^2 = (y^2 - 1) / (d*y^2 + 1) mod p is a quadratic residue (and if x == 0, sign bit == 0).
    static const char* kP = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
    static const char* kD = "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3";
    static const char* kExp = "3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6";  // (p - 1) / 2

    struct BnGuard {
        BN_CTX* ctx = BN_CTX_new();
        ~BnGuard() { if (ctx) BN_CTX_free(ctx); }
    } guard;
    if (!guard.ctx) throw Error("BN_CTX_new failed");
    BN_CTX_start(guard.ctx);
    auto finish = [&](bool r) {
        BN_CTX_end(guard.ctx);
        return r;
    };

    BIGNUM* p = BN_CTX_get(guard.ctx);
    BIGNUM* d = BN_CTX_get(guard.ctx);
    BIGNUM* exp = BN_CTX_get(guard.ctx);
    BIGNUM* y = BN_CTX_get(guard.ctx);
    BIGNUM* y2 = BN_CTX_get(guard.ctx);
    BIGNUM* u = BN_CTX_get(guard.ctx);
    BIGNUM* v = BN_CTX_get(guard.ctx);
    BIGNUM* vinv = BN_CTX_get(guard.ctx);
    BIGNUM* w = BN_CTX_get(guard.ctx);
    BIGNUM* leg = BN_CTX_get(guard.ctx);
    if (!leg) throw Error("BN_CTX_get failed");

    BN_hex2bn(&p, kP);
    BN_hex2bn(&d, kD);
    BN_hex2bn(&exp, kExp);

    uint8_t le[32];
    std::memcpy(le, pub.data(), 32);
    int sign_bit = (le[31] >> 7) & 1;
    le[31] &= 0x7f;
    BN_lebin2bn(le, 32, y);

    if (BN_cmp(y, p) >= 0) return finish(false);

    BN_mod_sqr(y2, y, p, guard.ctx);
    // u = (y2 - 1) mod p
    if (BN_is_zero(y2)) {
        BN_sub(u, p, BN_value_one());
    } else {
        BN_sub(u, y2, BN_value_one());
    }
    if (BN_is_zero(u)) {
        return finish(sign_bit == 0);
    }

    // v = (d * y2 + 1) mod p
    BN_mod_mul(v, d, y2, p, guard.ctx);
    BN_add(v, v, BN_value_one());
    if (BN_cmp(v, p) >= 0) BN_sub(v, v, p);
    if (!BN_mod_inverse(vinv, v, p, guard.ctx)) return finish(false);

    BN_mod_mul(w, u, vinv, p, guard.ctx);
    BN_mod_exp(leg, w, exp, p, guard.ctx);
    return finish(BN_is_one(leg) == 1);
}

bool is_pq_account(const Pubkey& id) { return !ed25519_on_curve(id); }

Pubkey pq_account_id(const std::vector<uint8_t>& pq_pubkey) {
    if (pq_pubkey.size() != kPqPubkeyBytes) throw Error("invalid ML-DSA-44 public key length");
    static constexpr char kDomain[] = "TACH.pq.addr.v1";
    std::vector<uint8_t> buf;
    buf.reserve(15 + 4 + kPqPubkeyBytes);
    buf.insert(buf.end(), kDomain, kDomain + 15);
    buf.resize(15 + 4);
    buf.insert(buf.end(), pq_pubkey.begin(), pq_pubkey.end());
    for (uint32_t counter = 0; counter < 1'000'000; ++counter) {
        buf[15] = static_cast<uint8_t>(counter);
        buf[16] = static_cast<uint8_t>(counter >> 8);
        buf[17] = static_cast<uint8_t>(counter >> 16);
        buf[18] = static_cast<uint8_t>(counter >> 24);
        Hash id = sha256(buf);
        if (!ed25519_on_curve(id)) return id;
    }
    throw Error("failed to derive PQ account id");
}

PqKeypair PqKeypair::from_seed(const std::array<uint8_t, kPqSeedBytes>& seed) {
    PqKeypair k;
    k.seed = seed;
    k.public_key.resize(kPqPubkeyBytes);
    k.secret_key.resize(kPqSecretKeyBytes);
    if (pqcrystals_dilithium2_ref_keypair_from_seed(k.public_key.data(), k.secret_key.data(), seed.data()) != 0) {
        throw Error("ML-DSA-44 keygen failed");
    }
    k.account_id = pq_account_id(k.public_key);
    return k;
}

PqKeypair PqKeypair::generate() {
    std::array<uint8_t, kPqSeedBytes> seed{};
    randombytes_buf(seed.data(), seed.size());
    return from_seed(seed);
}

PqKeypair PqKeypair::from_seed_hex(std::string_view hex) {
    auto raw = hex_decode(hex);
    if (raw.size() != kPqSeedBytes) throw Error("PQ seed length");
    std::array<uint8_t, kPqSeedBytes> seed{};
    std::memcpy(seed.data(), raw.data(), kPqSeedBytes);
    return from_seed(seed);
}

std::vector<uint8_t> PqKeypair::sign_hash(const Hash& hash) const { return sign_hash(hash, {}); }

std::vector<uint8_t> PqKeypair::sign_hash(const Hash& hash, std::string_view ctx) const {
    if (secret_key.size() != kPqSecretKeyBytes) throw Error("invalid ML-DSA-44 secret key length");
    if (ctx.size() > 255) throw Error("ML-DSA-44 context longer than 255 bytes");
    std::vector<uint8_t> sig(kPqSigBytes);
    size_t siglen = 0;
    const uint8_t* ctx_ptr = ctx.empty() ? nullptr : reinterpret_cast<const uint8_t*>(ctx.data());
    if (pqcrystals_dilithium2_ref_signature(sig.data(), &siglen, hash.data(), hash.size(), ctx_ptr, ctx.size(),
                                            secret_key.data()) != 0 ||
        siglen != kPqSigBytes) {
        throw Error("ML-DSA-44 signing failed");
    }
    return sig;
}

std::string PqKeypair::address() const { return encode_address(account_id); }

void verify_pq_hash(const std::vector<uint8_t>& pq_pubkey, const Hash& hash, const std::vector<uint8_t>& pq_sig) {
    verify_pq_hash(pq_pubkey, hash, pq_sig, {});
}

void verify_pq_hash(const std::vector<uint8_t>& pq_pubkey, const Hash& hash, const std::vector<uint8_t>& pq_sig,
                    std::string_view ctx) {
    if (pq_pubkey.size() != kPqPubkeyBytes || pq_sig.size() != kPqSigBytes) {
        throw Error("bad signature");
    }
    if (ctx.size() > 255) throw Error("bad signature");
    Hash pub_hash = sha256(pq_pubkey);
    Hash sig_hash = sha256(pq_sig);
    Hash ctx_hash = pq_ctx_hash(ctx);
    if (pq_sig_cached(pub_hash, hash, sig_hash, ctx_hash)) return;
    const uint8_t* ctx_ptr = ctx.empty() ? nullptr : reinterpret_cast<const uint8_t*>(ctx.data());
    if (pqcrystals_dilithium2_ref_verify(pq_sig.data(), pq_sig.size(), hash.data(), hash.size(), ctx_ptr, ctx.size(),
                                         pq_pubkey.data()) != 0) {
        throw Error("bad signature");
    }
    pq_sig_store(pub_hash, hash, sig_hash, ctx_hash);
}

std::string encode_address(const Pubkey& pub) {
    auto c = sha256d(pub.data(), pub.size());
    const char* prefix = is_pq_account(pub) ? kPqAddressPrefix : kAddressPrefix;
    return std::string(prefix) + hex_encode(pub) + hex_encode(c.data(), 4);
}
Pubkey decode_address(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    std::string_view prefix;
    bool pq = false;
    if (s.rfind("ttchq1", 0) == 0) { prefix = "ttchq1"; pq = true; }
    else if (s.rfind("rtchq1", 0) == 0) { prefix = "rtchq1"; pq = true; }
    else if (s.rfind("tchq1", 0) == 0) { prefix = "tchq1"; pq = true; }
    else if (s.rfind("ttch1", 0) == 0) prefix = "ttch1";
    else if (s.rfind("rtch1", 0) == 0) prefix = "rtch1";
    else if (s.rfind("tch1", 0) == 0) prefix = "tch1";
    else throw Error("bad address");
    auto rest = s.substr(prefix.size());
    if (rest.size() != 64 + 8) throw Error("bad address");
    auto pk = parse_hash(rest.substr(0, 64));
    auto given = hex_decode(rest.substr(64));
    auto checksum = sha256d(pk.data(), pk.size());
    if (given.size() != 4 || std::memcmp(given.data(), checksum.data(), 4) != 0) throw Error("bad address");
    if (pq) {
        if (!is_pq_account(pk)) throw Error("invalid post-quantum address");
    } else {
        if (!ed25519_point_ok(pk)) throw Error("invalid public key");
    }
    return pk;
}

std::string encode_id20(std::string_view prefix, const Id20& id) {
    return std::string(prefix) + hex_encode(id.data(), id.size());
}

Id20 decode_id20(std::string_view prefix, std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    if (s.size() != prefix.size() + 40 || s.rfind(prefix, 0) != 0) {
        throw Error("bad identifier: expected prefix " + std::string(prefix));
    }
    auto raw = hex_decode(s.substr(prefix.size()));
    if (raw.size() != 20) throw Error("bad identifier length");
    Id20 out{};
    std::memcpy(out.data(), raw.data(), 20);
    return out;
}

Id20 derive_id20(std::string_view domain, const uint8_t* data, size_t n) {
    std::vector<uint8_t> buf;
    buf.reserve(domain.size() + n);
    buf.insert(buf.end(), domain.begin(), domain.end());
    buf.insert(buf.end(), data, data + n);
    Hash h = sha256(buf);
    Id20 out{};
    std::memcpy(out.data(), h.data(), 20);
    return out;
}

std::string encode_vault_id(const Id20& id) { return encode_id20(kVaultIdPrefix, id); }
Id20 decode_vault_id(std::string_view s) { return decode_id20(kVaultIdPrefix, s); }
std::string encode_token_ca(const Id20& id) { return encode_id20(kTokenCaPrefix, id); }
Id20 decode_token_ca(std::string_view s) { return decode_id20(kTokenCaPrefix, s); }
std::string encode_pool_id(const Id20& id) { return encode_id20(kPoolIdPrefix, id); }
Id20 decode_pool_id(std::string_view s) { return decode_id20(kPoolIdPrefix, s); }
std::string encode_rollup_id(const Id20& id) { return encode_id20(kRollupIdPrefix, id); }
Id20 decode_rollup_id(std::string_view s) { return decode_id20(kRollupIdPrefix, s); }

uint64_t isqrt_u128(u128 x) {
    if (x == 0) return 0;
    uint64_t lo = 1;
    uint64_t hi = UINT64_MAX;
    uint64_t ans = 1;
    while (lo <= hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        u128 sq = static_cast<u128>(mid) * static_cast<u128>(mid);
        if (sq == x) return mid;
        if (sq < x) {
            ans = mid;
            if (mid == UINT64_MAX) break;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return ans;
}

uint64_t now_ms() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

void log_line(const char* level, const std::string& msg) {
    std::fprintf(stderr, "[tachyoncoin %s] %s\n", level, msg.c_str());
}

}  // namespace tachyoncoin
