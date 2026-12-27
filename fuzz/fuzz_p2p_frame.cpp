#include "tachyoncoin/p2p_crypto.hpp"

#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    const std::array<uint8_t, 4> magic{0x54, 0x43, 0x48, 0x52};
    (void)tachyoncoin::p2p_decode_plain_frame(data, size, magic);
    std::array<uint8_t, 32> key{};
    if (size >= 32) {
        for (int i = 0; i < 32; ++i) key[i] = data[i];
        (void)tachyoncoin::p2p_decode_encrypted_frame(data + 32, size - 32, key, 0, magic);
        if (size > 36) {
            uint64_t nonce = data[0];
            (void)tachyoncoin::p2p_decode_encrypted_frame(data, size, key, nonce, magic);
        }
    } else {
        (void)tachyoncoin::p2p_decode_encrypted_frame(data, size, key, 0, magic);
    }
    if (size > 0) {
        std::vector<uint8_t> payload(data, data + size);
        (void)tachyoncoin::decode_p2p_version(payload, magic);
    }
    return 0;
}
