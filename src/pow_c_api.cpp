#include "tachyoncoin/common.hpp"
#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/types.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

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

}  // extern "C"
