#include "tachyoncoin/common.hpp"
#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

extern "C" {

int tachyon_pow_hash(const uint8_t* header, size_t header_len, int is_randomx,
                     const uint8_t* rx_seed32, uint8_t* out_hash32) {
    if (!header || header_len == 0 || !out_hash32) return -1;
    try {
        tachyoncoin::Hash h{};
        if (is_randomx) {
            if (!rx_seed32) return -2;
            tachyoncoin::Hash seed{};
            std::memcpy(seed.data(), rx_seed32, 32);
            h = tachyoncoin::randomx_hash(seed, header, header_len);
        } else {
            h = tachyoncoin::sha256d(header, header_len);
        }
        std::memcpy(out_hash32, h.data(), 32);
        return 0;
    } catch (...) {
        return -3;
    }
}

int tachyon_pow_meets_target(const uint8_t* hash32, const uint8_t* target32) {
    if (!hash32 || !target32) return 0;
    tachyoncoin::Hash h{}, t{};
    std::memcpy(h.data(), hash32, 32);
    std::memcpy(t.data(), target32, 32);
    return tachyoncoin::hash_meets_target(h, t) ? 1 : 0;
}

void tachyon_compact_to_target(uint32_t bits, uint8_t* out_target32) {
    if (!out_target32) return;
    auto t = tachyoncoin::compact_to_target(bits);
    std::memcpy(out_target32, t.data(), 32);
}

void tachyon_pow_set_randomx_mode(int fast) {
    tachyoncoin::randomx_set_mode(fast ? tachyoncoin::RandomXMode::Fast : tachyoncoin::RandomXMode::Light);
}

// ML-DSA-44 helpers for the Python wallet. Seeds stay in the caller; this
// library never writes a key file and never logs secret bytes.
int tachyon_pq_from_seed(const uint8_t* seed32, uint8_t* pubkey_out, size_t pubkey_cap, uint8_t* account_out32) {
    if (!seed32 || !pubkey_out || !account_out32) return -1;
    if (pubkey_cap < tachyoncoin::kPqPubkeyBytes) return -2;
    try {
        std::array<uint8_t, tachyoncoin::kPqSeedBytes> seed{};
        std::memcpy(seed.data(), seed32, seed.size());
        auto key = tachyoncoin::PqKeypair::from_seed(seed);
        if (key.public_key.size() != tachyoncoin::kPqPubkeyBytes) return -3;
        std::memcpy(pubkey_out, key.public_key.data(), key.public_key.size());
        std::memcpy(account_out32, key.account_id.data(), 32);
        return 0;
    } catch (...) {
        return -4;
    }
}

int tachyon_pq_sign_hash(const uint8_t* seed32, const uint8_t* hash32, uint8_t* sig_out, size_t sig_cap) {
    if (!seed32 || !hash32 || !sig_out) return -1;
    if (sig_cap < tachyoncoin::kPqSigBytes) return -2;
    try {
        std::array<uint8_t, tachyoncoin::kPqSeedBytes> seed{};
        std::memcpy(seed.data(), seed32, seed.size());
        auto key = tachyoncoin::PqKeypair::from_seed(seed);
        tachyoncoin::Hash hash{};
        std::memcpy(hash.data(), hash32, 32);
        auto sig = key.sign_hash(hash);
        if (sig.size() != tachyoncoin::kPqSigBytes) return -3;
        std::memcpy(sig_out, sig.data(), sig.size());
        return 0;
    } catch (...) {
        return -4;
    }
}

// Same as tachyon_pq_sign_hash, with an explicit FIPS 204 context. Pass
// ctx_len = 0 for the historical empty context. After
// kStarkPiMldsaCtxActivationHeight, wallets must pass "TachyonCoin/tx/v6".
int tachyon_pq_sign_hash_ctx(const uint8_t* seed32, const uint8_t* hash32, const uint8_t* ctx, size_t ctx_len,
                             uint8_t* sig_out, size_t sig_cap) {
    if (!seed32 || !hash32 || !sig_out) return -1;
    if (sig_cap < tachyoncoin::kPqSigBytes) return -2;
    if (ctx_len > 255) return -5;
    if (ctx_len > 0 && !ctx) return -1;
    try {
        std::array<uint8_t, tachyoncoin::kPqSeedBytes> seed{};
        std::memcpy(seed.data(), seed32, seed.size());
        auto key = tachyoncoin::PqKeypair::from_seed(seed);
        tachyoncoin::Hash hash{};
        std::memcpy(hash.data(), hash32, 32);
        std::string_view ctx_view;
        if (ctx_len > 0) ctx_view = std::string_view(reinterpret_cast<const char*>(ctx), ctx_len);
        auto sig = key.sign_hash(hash, ctx_view);
        if (sig.size() != tachyoncoin::kPqSigBytes) return -3;
        std::memcpy(sig_out, sig.data(), sig.size());
        return 0;
    } catch (...) {
        return -4;
    }
}

}  // extern "C"
