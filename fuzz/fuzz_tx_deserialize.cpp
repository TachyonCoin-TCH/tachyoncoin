#include "tachyoncoin/state.hpp"

#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    try {
        std::vector<uint8_t> bytes(data, data + size);
        auto tx = tachyoncoin::Transaction::from_bytes(bytes);
        try {
            tx.verify_signature();
        } catch (const tachyoncoin::Error&) {
        }
        try {
            tachyoncoin::static_check(tx, tx.chain_id, 0, tx.sender);
        } catch (const tachyoncoin::Error&) {
        }
    } catch (const tachyoncoin::Error&) {
    } catch (const std::exception&) {
    }
    return 0;
}
