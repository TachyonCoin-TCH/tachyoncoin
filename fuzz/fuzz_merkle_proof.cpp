#include "tachyoncoin/state.hpp"

#include <cstdint>
#include <cstring>
#include <map>

namespace {

uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    using namespace tachyoncoin;
    if (size >= 32 + 24 + 32 + 256 * 32 + 32) {
        MerkleProof proof;
        std::memcpy(proof.address.data(), data, 32);
        proof.balance = read_u64(data + 32);
        proof.xsat = read_u64(data + 40);
        proof.nonce = read_u64(data + 48);
        std::memcpy(proof.leaf.data(), data + 56, 32);
        for (size_t i = 0; i < proof.siblings.size(); ++i) {
            std::memcpy(proof.siblings[i].data(), data + 88 + i * 32, 32);
        }
        std::memcpy(proof.root.data(), data + 88 + 256 * 32, 32);
        (void)proof.verify();
    }
    State state;
    size_t off = 0;
    for (int n = 0; n < 4 && off + 32 + 16 <= size; ++n) {
        Pubkey key{};
        std::memcpy(key.data(), data + off, 32);
        Account acct;
        acct.balance = read_u64(data + off + 32);
        acct.xsat = off + 48 <= size ? read_u64(data + off + 40) : 0;
        if (!acct.empty() && key != kSystemDepositsKey) state.accounts[key] = acct;
        off += 48;
    }
    try {
        Pubkey which{};
        if (size >= 32) std::memcpy(which.data(), data, 32);
        auto proof = state.prove(which);
        if (!proof.verify()) __builtin_trap();
        if (proof.root != state.root()) __builtin_trap();
    } catch (const std::exception&) {
    }
    return 0;
}
