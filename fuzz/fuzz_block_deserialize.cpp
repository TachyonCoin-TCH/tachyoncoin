#include "tachyoncoin/types.hpp"

#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 20)) return 0;
    try {
        std::vector<uint8_t> bytes(data, data + size);
        auto block = tachyoncoin::Block::from_bytes(bytes);
        auto header = block.pow_header();
        (void)tachyoncoin::header_meets(header.data(), header.size(), block.bits);
        (void)block.meets_pow();
        (void)block.hash();
        try {
            block.verify_signature(block.miner);
        } catch (const tachyoncoin::Error&) {
        }
        for (const auto& tx : block.txs) {
            try {
                tx.verify_signature();
            } catch (const tachyoncoin::Error&) {
            }
        }
        tachyoncoin::EmissionParams emission;
        (void)emission.subsidy_at(block.height);
        (void)tachyoncoin::minted_amount(block.coinbase, 0);
    } catch (const tachyoncoin::Error&) {
    } catch (const std::exception&) {
    }
    return 0;
}
