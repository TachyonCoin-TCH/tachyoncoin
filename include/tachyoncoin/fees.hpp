#pragma once

#include "tachyoncoin/state.hpp"
#include "tachyoncoin/types.hpp"

#include <cstdint>
#include <vector>

namespace tachyoncoin {

inline constexpr uint64_t kBaseMinFee = 4;
inline constexpr uint64_t kMaxBlockWeight = 1'000'000;
inline constexpr uint64_t kMaxBlockBytes = 1'048'576;
inline constexpr uint64_t kFeeAdjustWindow = 8;
inline constexpr uint64_t kMaxDynamicMinFee = 1'000'000;
inline constexpr uint64_t kCongestionFillBps = 9000;  // 90%
inline constexpr uint64_t kRelaxFillBps = 5000;       // 50%

// Serialized transaction size. ML-DSA-44 pubkeys and signatures count in full.
uint64_t tx_weight(const Transaction& tx);
uint64_t block_weight(const Block& block);

// Next-nonce transactions first, then highest fee per weight unit.
// Later nonces of the same sender stay behind that sender's earlier nonce.
std::vector<Transaction> select_fee_rate_txs(const State& state, std::vector<Transaction> pool, size_t max_txs,
                                             uint64_t max_weight);

// Floor after applying the last `kFeeAdjustWindow` post-activation block weights.
// `weights` is every post-activation block already on the chain, oldest first.
uint64_t dynamic_min_fee(uint64_t base_fee, uint64_t max_weight, const std::vector<uint64_t>& weights);

uint64_t recommended_fee(uint64_t min_fee, uint64_t tx_weight_bytes, uint64_t median_fee_rate_milli);

}  // namespace tachyoncoin
