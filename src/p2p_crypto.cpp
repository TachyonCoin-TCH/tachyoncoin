#include "tachyoncoin/p2p_crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <sodium.h>

extern "C" {
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(uint8_t* pk, uint8_t* sk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(uint8_t* ct, uint8_t* ss, const uint8_t* pk);
int PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(uint8_t* ss, const uint8_t* ct, const uint8_t* sk);
}

#include <cstring>
#include <fstream>
#include <stdexcept>

namespace tachyoncoin {
namespace {

void ensure_sodium() {
    if (sodium_init() < 0) throw Error("libsodium init failed");
}

uint32_t load_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint64_t load_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

Hash hmac_sha256(const uint8_t* key, size_t key_n, const uint8_t* data, size_t n) {
    Hash out{};
    unsigned int len = 32;
    if (!HMAC(EVP_sha256(), key, static_cast<int>(key_n), data, n, out.data(), &len) || len != 32)
        throw Error("hmac-sha256 failed");
    return out;
}

Hash hkdf_extract(const uint8_t* salt, size_t salt_n, const uint8_t* ikm, size_t ikm_n) {
    uint8_t zeros[32]{};
    if (!salt || salt_n == 0) return hmac_sha256(zeros, 32, ikm, ikm_n);
    return hmac_sha256(salt, salt_n, ikm, ikm_n);
}

std::vector<uint8_t> hkdf_expand(const Hash& prk, std::string_view info, size_t out_n) {
    std::vector<uint8_t> out;
    out.reserve(out_n);
    uint8_t block[32]{};
    uint8_t counter = 1;
    size_t produced = 0;
    std::vector<uint8_t> prev;
    while (produced < out_n) {
        std::vector<uint8_t> msg = prev;
        msg.insert(msg.end(), info.begin(), info.end());
        msg.push_back(counter++);
        Hash h = hmac_sha256(prk.data(), prk.size(), msg.data(), msg.size());
        size_t take = std::min<size_t>(32, out_n - produced);
        out.insert(out.end(), h.begin(), h.begin() + static_cast<std::ptrdiff_t>(take));
        prev.assign(h.begin(), h.end());
        produced += take;
        (void)block;
    }
    return out;
}

void nonce12(uint64_t counter, uint8_t out[12]) {
    std::memset(out, 0, 4);
    for (int i = 0; i < 8; ++i) out[4 + i] = static_cast<uint8_t>(counter >> (8 * i));
}

Hash version_sig_hash(const std::array<uint8_t, 4>& magic, const P2pVersionAd& ad) {
    std::vector<uint8_t> buf;
    const char* tag = "TACH.p2p.v4";
    buf.insert(buf.end(), tag, tag + 11);
    buf.insert(buf.end(), magic.begin(), magic.end());
    append_u32(buf, ad.version);
    append_u64(buf, ad.services);
    append_u64(buf, ad.time);
    append_u64(buf, ad.height);
    append_u32(buf, ad.features);
    append_u64(buf, ad.nonce);
    buf.push_back(ad.enc_mode);
    buf.insert(buf.end(), ad.identity.begin(), ad.identity.end());
    buf.insert(buf.end(), ad.genesis.begin(), ad.genesis.end());
    return sha256(buf);
}

}  // namespace

P2pEncryptionMode parse_p2p_encryption(std::string_view text) {
    if (text.empty() || text == "prefer") return P2pEncryptionMode::Prefer;
    if (text == "require") return P2pEncryptionMode::Require;
    if (text == "off") return P2pEncryptionMode::Off;
    throw Error("p2p_encryption must be prefer, require, or off");
}

const char* p2p_encryption_name(P2pEncryptionMode mode) {
    switch (mode) {
        case P2pEncryptionMode::Require: return "require";
        case P2pEncryptionMode::Off: return "off";
        case P2pEncryptionMode::Prefer: return "prefer";
    }
    return "prefer";
}

uint8_t p2p_encryption_code(P2pEncryptionMode mode) {
    switch (mode) {
        case P2pEncryptionMode::Require: return kP2pEncRequire;
        case P2pEncryptionMode::Off: return kP2pEncOff;
        case P2pEncryptionMode::Prefer: return kP2pEncPrefer;
    }
    return kP2pEncPrefer;
}

P2pIdentity P2pIdentity::from_seed(const std::array<uint8_t, 32>& seed) {
    ensure_sodium();
    P2pIdentity id;
    id.seed = seed;
    uint8_t sk[64];
    crypto_sign_seed_keypair(id.public_key.data(), sk, seed.data());
    sodium_memzero(sk, sizeof(sk));
    return id;
}

P2pIdentity P2pIdentity::generate() {
    ensure_sodium();
    std::array<uint8_t, 32> seed{};
    randombytes_buf(seed.data(), seed.size());
    return from_seed(seed);
}

P2pIdentity P2pIdentity::load_or_create(const std::string& path) {
    if (!path.empty()) {
        std::ifstream in(path, std::ios::binary);
        if (in) {
            std::array<uint8_t, 32> seed{};
            in.read(reinterpret_cast<char*>(seed.data()), 32);
            if (in.gcount() == 32) return from_seed(seed);
        }
    }
    auto id = generate();
    if (!path.empty()) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (out) {
            out.write(reinterpret_cast<const char*>(id.seed.data()), 32);
        }
    }
    return id;
}

Sig P2pIdentity::sign(const Hash& hash) const {
    ensure_sodium();
    uint8_t pk[32];
    uint8_t sk[64];
    crypto_sign_seed_keypair(pk, sk, seed.data());
    Sig sig{};
    crypto_sign_detached(sig.data(), nullptr, hash.data(), hash.size(), sk);
    sodium_memzero(sk, sizeof(sk));
    return sig;
}

std::vector<uint8_t> encode_p2p_version(const P2pVersionAd& ad, const std::array<uint8_t, 4>& magic,
                                        const P2pIdentity* identity) {
    P2pVersionAd copy = ad;
    std::vector<uint8_t> out;
    append_u32(out, copy.version);
    append_u64(out, copy.services);
    append_u64(out, copy.time);
    append_u64(out, copy.height);
    if (copy.version >= 4) {
        if (identity) {
            copy.identity = identity->public_key;
            copy.signature = identity->sign(version_sig_hash(magic, copy));
        }
        append_u32(out, copy.features);
        append_u64(out, copy.nonce);
        out.push_back(copy.enc_mode);
        out.insert(out.end(), copy.identity.begin(), copy.identity.end());
        out.insert(out.end(), copy.signature.begin(), copy.signature.end());
    }
    // Genesis stays last so protocol v3 nodes, which read the tail, still accept the message.
    out.insert(out.end(), copy.genesis.begin(), copy.genesis.end());
    return out;
}

std::optional<P2pVersionAd> decode_p2p_version(const std::vector<uint8_t>& payload,
                                               const std::array<uint8_t, 4>& magic) {
    if (payload.size() < 4 + 8 + 8 + 8 + 32) return std::nullopt;
    P2pVersionAd ad;
    ad.raw = payload;
    ad.version = load_u32(payload.data());
    ad.services = load_u64(payload.data() + 4);
    ad.time = load_u64(payload.data() + 12);
    ad.height = load_u64(payload.data() + 20);
    std::memcpy(ad.genesis.data(), payload.data() + payload.size() - 32, 32);
    constexpr size_t kV4Extra = 4 + 8 + 1 + 32 + 64;
    if (ad.version >= 4 && payload.size() >= 28 + kV4Extra + 32) {
        const uint8_t* p = payload.data() + 28;
        ad.features = load_u32(p);
        ad.nonce = load_u64(p + 4);
        ad.enc_mode = p[12];
        std::memcpy(ad.identity.data(), p + 13, 32);
        std::memcpy(ad.signature.data(), p + 45, 64);
        ad.v4 = true;
        ad.encrypt = (ad.features & kP2pFeatureEncrypt) != 0 && ad.enc_mode != kP2pEncOff;
        Hash expect = version_sig_hash(magic, ad);
        if (crypto_sign_verify_detached(ad.signature.data(), expect.data(), expect.size(), ad.identity.data()) != 0)
            return std::nullopt;
        // Trailing bytes after the signed v4 body and genesis are rejected.
        if (payload.size() != 28 + kV4Extra + 32) return std::nullopt;
    }
    return ad;
}

P2pHybridInitiator p2p_hybrid_begin() {
    ensure_sodium();
    P2pHybridInitiator init;
    init.kem_pk.resize(kMlKem768PublicKeyBytes);
    init.kem_sk.resize(kMlKem768SecretKeyBytes);
    randombytes_buf(init.x_sk.data(), init.x_sk.size());
    if (crypto_scalarmult_base(init.x_pk.data(), init.x_sk.data()) != 0) throw Error("x25519 keygen failed");
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(init.kem_pk.data(), init.kem_sk.data()) != 0)
        throw Error("ml-kem-768 keygen failed");
    init.hello.assign(init.x_pk.begin(), init.x_pk.end());
    init.hello.insert(init.hello.end(), init.kem_pk.begin(), init.kem_pk.end());
    return init;
}

std::optional<P2pHybridResponder> p2p_hybrid_respond(const std::vector<uint8_t>& hello) {
    ensure_sodium();
    if (hello.size() != 32 + kMlKem768PublicKeyBytes) return std::nullopt;
    P2pHybridResponder resp;
    resp.kem_ct.resize(kMlKem768CiphertextBytes);
    randombytes_buf(resp.x_sk.data(), resp.x_sk.size());
    if (crypto_scalarmult_base(resp.x_pk.data(), resp.x_sk.data()) != 0) return std::nullopt;
    if (crypto_scalarmult(resp.x_ss.data(), resp.x_sk.data(), hello.data()) != 0) return std::nullopt;
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(resp.kem_ct.data(), resp.kem_ss.data(), hello.data() + 32) != 0)
        return std::nullopt;
    resp.reply.assign(resp.x_pk.begin(), resp.x_pk.end());
    resp.reply.insert(resp.reply.end(), resp.kem_ct.begin(), resp.kem_ct.end());
    return resp;
}

static std::optional<P2pHybridKeys> derive_keys(const std::array<uint8_t, 32>& x_ss,
                                                const std::array<uint8_t, 32>& kem_ss,
                                                const std::vector<uint8_t>& transcript,
                                                bool initiator_sends_first, bool local_is_initiator) {
    std::vector<uint8_t> ikm;
    ikm.insert(ikm.end(), x_ss.begin(), x_ss.end());
    ikm.insert(ikm.end(), kem_ss.begin(), kem_ss.end());
    Hash salt = sha256(transcript);
    Hash prk = hkdf_extract(salt.data(), salt.size(), ikm.data(), ikm.size());
    auto k_i2r = hkdf_expand(prk, "TACH.p2p.i2r.v1", 32);
    auto k_r2i = hkdf_expand(prk, "TACH.p2p.r2i.v1", 32);
    auto sid = hkdf_expand(prk, "TACH.p2p.sid.v1", 32);
    P2pHybridKeys keys;
    std::memcpy(keys.session_id.data(), sid.data(), 32);
    const auto& send = (local_is_initiator == initiator_sends_first) ? k_i2r : k_r2i;
    const auto& recv = (local_is_initiator == initiator_sends_first) ? k_r2i : k_i2r;
    // initiator_sends_first is always true in this protocol: the TCP dialer sends first.
    (void)initiator_sends_first;
    if (local_is_initiator) {
        std::memcpy(keys.send.data(), k_i2r.data(), 32);
        std::memcpy(keys.recv.data(), k_r2i.data(), 32);
    } else {
        std::memcpy(keys.send.data(), k_r2i.data(), 32);
        std::memcpy(keys.recv.data(), k_i2r.data(), 32);
    }
    (void)send;
    (void)recv;
    sodium_memzero(ikm.data(), ikm.size());
    return keys;
}

std::optional<P2pHybridKeys> p2p_hybrid_finish_initiator(const P2pHybridInitiator& init,
                                                         const std::vector<uint8_t>& reply,
                                                         const std::vector<uint8_t>& transcript,
                                                         bool initiator_sends_first) {
    if (reply.size() != 32 + kMlKem768CiphertextBytes) return std::nullopt;
    std::array<uint8_t, 32> x_ss{};
    std::array<uint8_t, 32> kem_ss{};
    if (crypto_scalarmult(x_ss.data(), init.x_sk.data(), reply.data()) != 0) return std::nullopt;
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(kem_ss.data(), reply.data() + 32, init.kem_sk.data()) != 0)
        return std::nullopt;
    auto keys = derive_keys(x_ss, kem_ss, transcript, initiator_sends_first, true);
    sodium_memzero(x_ss.data(), x_ss.size());
    sodium_memzero(kem_ss.data(), kem_ss.size());
    return keys;
}

std::optional<P2pHybridKeys> p2p_hybrid_finish_responder(const P2pHybridResponder& resp,
                                                         const std::vector<uint8_t>& hello,
                                                         const std::vector<uint8_t>& transcript,
                                                         bool initiator_sends_first) {
    (void)hello;
    return derive_keys(resp.x_ss, resp.kem_ss, transcript, initiator_sends_first, false);
}

std::vector<uint8_t> p2p_handshake_transcript(const std::array<uint8_t, 4>& magic,
                                              const std::vector<uint8_t>& initiator_version,
                                              const std::vector<uint8_t>& responder_version,
                                              const std::vector<uint8_t>& hello,
                                              const std::vector<uint8_t>& reply) {
    std::vector<uint8_t> buf;
    const char* tag = "TACH.p2p.hybrid.v1";
    buf.insert(buf.end(), tag, tag + 18);
    buf.insert(buf.end(), magic.begin(), magic.end());
    append_u32(buf, static_cast<uint32_t>(initiator_version.size()));
    buf.insert(buf.end(), initiator_version.begin(), initiator_version.end());
    append_u32(buf, static_cast<uint32_t>(responder_version.size()));
    buf.insert(buf.end(), responder_version.begin(), responder_version.end());
    append_u32(buf, static_cast<uint32_t>(hello.size()));
    buf.insert(buf.end(), hello.begin(), hello.end());
    append_u32(buf, static_cast<uint32_t>(reply.size()));
    buf.insert(buf.end(), reply.begin(), reply.end());
    Hash h = sha256(buf);
    return std::vector<uint8_t>(h.begin(), h.end());
}

std::vector<uint8_t> p2p_aead_seal(const std::array<uint8_t, 32>& key, uint64_t nonce,
                                   const uint8_t* plain, size_t n) {
    ensure_sodium();
    uint8_t npub[12];
    nonce12(nonce, npub);
    std::vector<uint8_t> out(n + kP2pEncTagBytes);
    unsigned long long out_n = 0;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &out_n, plain, n, nullptr, 0, nullptr, npub,
                                                  key.data()) != 0)
        throw Error("aead seal failed");
    out.resize(static_cast<size_t>(out_n));
    return out;
}

std::optional<std::vector<uint8_t>> p2p_aead_open(const std::array<uint8_t, 32>& key, uint64_t nonce,
                                                 const uint8_t* boxed, size_t n) {
    ensure_sodium();
    if (n < kP2pEncTagBytes) return std::nullopt;
    uint8_t npub[12];
    nonce12(nonce, npub);
    std::vector<uint8_t> out(n - kP2pEncTagBytes);
    unsigned long long out_n = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &out_n, nullptr, boxed, n, nullptr, 0, npub,
                                                  key.data()) != 0)
        return std::nullopt;
    out.resize(static_cast<size_t>(out_n));
    return out;
}

void p2p_rekey(std::array<uint8_t, 32>& key, uint64_t counter) {
    std::vector<uint8_t> info;
    const char* tag = "TACH.p2p.rekey.v1";
    info.insert(info.end(), tag, tag + 16);
    append_u64(info, counter);
    Hash next = hmac_sha256(key.data(), key.size(), info.data(), info.size());
    sodium_memzero(key.data(), key.size());
    key = next;
}

bool p2p_const_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    return sodium_memcmp(a, b, n) == 0;
}

static P2pDecodedFrame parse_plain_bytes(const std::vector<uint8_t>& frame, const std::array<uint8_t, 4>& magic,
                                         size_t max_payload) {
    P2pDecodedFrame out;
    if (frame.size() < 24) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    if (!p2p_const_equal(frame.data(), magic.data(), 4)) {
        out.status = P2pFrameStatus::BadMagic;
        return out;
    }
    uint32_t len = load_u32(frame.data() + 16);
    if (len > max_payload) {
        out.status = P2pFrameStatus::Oversized;
        return out;
    }
    if (frame.size() < 24ull + len) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    Hash sum = sha256d(frame.data() + 24, len);
    if (!p2p_const_equal(sum.data(), frame.data() + 20, 4)) {
        out.status = P2pFrameStatus::BadChecksum;
        return out;
    }
    char cmd[13]{};
    std::memcpy(cmd, frame.data() + 4, 12);
    out.command = cmd;
    out.payload.assign(frame.begin() + 24, frame.begin() + 24 + len);
    out.consumed = 24 + len;
    out.status = P2pFrameStatus::Ok;
    return out;
}

P2pDecodedFrame p2p_decode_plain_frame(const uint8_t* data, size_t n, const std::array<uint8_t, 4>& magic,
                                       size_t max_payload) {
    P2pDecodedFrame out;
    if (n < 24) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    uint32_t len = load_u32(data + 16);
    if (len > max_payload) {
        out.status = P2pFrameStatus::Oversized;
        out.consumed = 24;
        return out;
    }
    if (n < 24ull + len) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    std::vector<uint8_t> frame(data, data + 24 + len);
    auto parsed = parse_plain_bytes(frame, magic, max_payload);
    parsed.consumed = 24 + len;
    return parsed;
}

P2pDecodedFrame p2p_decode_encrypted_frame(const uint8_t* data, size_t n, const std::array<uint8_t, 32>& key,
                                           uint64_t nonce, const std::array<uint8_t, 4>& magic,
                                           size_t max_payload) {
    P2pDecodedFrame out;
    if (n < 4) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    uint32_t len = load_u32(data);
    if (len > max_payload || len < kP2pEncTagBytes + 24) {
        out.status = P2pFrameStatus::Oversized;
        out.consumed = 4;
        return out;
    }
    if (n < 4ull + len) {
        out.status = P2pFrameStatus::Truncated;
        return out;
    }
    auto plain = p2p_aead_open(key, nonce, data + 4, len);
    if (!plain) {
        out.status = P2pFrameStatus::DecryptFailed;
        out.consumed = 4 + len;
        return out;
    }
    auto parsed = parse_plain_bytes(*plain, magic, 2'000'000);
    parsed.consumed = 4 + len;
    return parsed;
}

}  // namespace tachyoncoin
