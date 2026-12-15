#include "tachyoncoin/anchor.hpp"

#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 16)) return 0;
    try {
        (void)tachyoncoin::AnchorCommitment::decode(data, size);
    } catch (const tachyoncoin::Error&) {
    }
    try {
        (void)tachyoncoin::DepositMarker::decode(data, size);
    } catch (const tachyoncoin::Error&) {
    }
    try {
        auto payload = tachyoncoin::opreturn_payload(data, size);
        if (payload) {
            try {
                (void)tachyoncoin::AnchorCommitment::decode(payload->data(), payload->size());
            } catch (const tachyoncoin::Error&) {
            }
            try {
                (void)tachyoncoin::DepositMarker::decode(payload->data(), payload->size());
            } catch (const tachyoncoin::Error&) {
            }
        }
    } catch (const std::exception&) {
    }
    return 0;
}
