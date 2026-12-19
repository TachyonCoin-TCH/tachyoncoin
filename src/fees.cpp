#include "tachyoncoin/fees.hpp"

#include <algorithm>
#include <map>

namespace tachyoncoin {

uint64_t tx_weight(const Transaction& tx) { return tx.to_bytes().size(); }

uint64_t block_weight(const Block& block) {
    uint64_t w = 0;
    for (const auto& tx : block.txs) w += tx_weight(tx);
    return w;
}

namespace {

bool better_feerate(const Transaction& a, const Transaction& b) {
    const uint64_t wa = std::max<uint64_t>(tx_weight(a), 1);
    const uint64_t wb = std::max<uint64_t>(tx_weight(b), 1);
    // a.fee / wa > b.fee / wb  <=>  a.fee * wb > b.fee * wa
    const unsigned __int128 left = static_cast<unsigned __int128>(a.fee) * wb;
    const unsigned __int128 right = static_cast<unsigned __int128>(b.fee) * wa;
    if (left != right) return left > right;
    if (a.fee != b.fee) return a.fee > b.fee;
    return a.hash() < b.hash();
}

}  // namespace

std::vector<Transaction> select_fee_rate_txs(const State& state, std::vector<Transaction> pool, size_t max_txs,
                                             uint64_t max_weight) {
    std::map<Pubkey, std::vector<Transaction>> by_sender;
    for (auto& tx : pool) by_sender[tx.sender].push_back(std::move(tx));
    for (auto& [sender, txs] : by_sender) {
        std::sort(txs.begin(), txs.end(), [](const Transaction& a, const Transaction& b) {
            if (a.nonce != b.nonce) return a.nonce < b.nonce;
            return a.hash() < b.hash();
        });
        (void)sender;
    }

    std::map<Pubkey, size_t> cursor;
    std::map<Pubkey, uint64_t> expect;
    for (const auto& [sender, txs] : by_sender) {
        cursor[sender] = 0;
        expect[sender] = state.account(sender).nonce;
        (void)txs;
    }

    std::vector<Transaction> selected;
    uint64_t used = 0;
    while (selected.size() < max_txs) {
        const Transaction* best = nullptr;
        Pubkey best_sender{};
        for (auto& [sender, txs] : by_sender) {
            size_t i = cursor[sender];
            while (i < txs.size() && txs[i].nonce < expect[sender]) ++i;
            cursor[sender] = i;
            if (i >= txs.size()) continue;
            if (txs[i].nonce != expect[sender]) continue;
            if (!best || better_feerate(txs[i], *best)) {
                best = &txs[i];
                best_sender = sender;
            }
        }
        if (!best) break;
        const uint64_t w = tx_weight(*best);
        if (w > max_weight || used + w > max_weight) {
            // This sender cannot enter; skip the rest of its nonce chain.
            cursor[best_sender] = by_sender[best_sender].size();
            continue;
        }
        selected.push_back(*best);
        used += w;
        expect[best_sender] = best->nonce + 1;
        cursor[best_sender] += 1;
    }
    return selected;
}

uint64_t dynamic_min_fee(uint64_t base_fee, uint64_t max_weight, const std::vector<uint64_t>& weights) {
    if (base_fee == 0) base_fee = kBaseMinFee;
    if (max_weight == 0) max_weight = kMaxBlockWeight;
    uint64_t floor = base_fee;
    std::vector<uint64_t> window;
    window.reserve(kFeeAdjustWindow);
    for (uint64_t w : weights) {
        window.push_back(w);
        if (window.size() > kFeeAdjustWindow) window.erase(window.begin());
        if (window.size() < kFeeAdjustWindow) continue;
        uint64_t sum = 0;
        for (uint64_t x : window) sum += x;
        const uint64_t fill_bps = (sum * 10000) / (kFeeAdjustWindow * max_weight);
        if (fill_bps >= kCongestionFillBps) {
            uint64_t next = floor + std::max<uint64_t>(1, floor / 8);
            floor = next > kMaxDynamicMinFee ? kMaxDynamicMinFee : next;
        } else if (fill_bps <= kRelaxFillBps) {
            uint64_t step = std::max<uint64_t>(1, floor / 8);
            floor = floor > base_fee + step ? floor - step : base_fee;
        }
    }
    return floor;
}

uint64_t recommended_fee(uint64_t min_fee, uint64_t tx_weight_bytes, uint64_t median_fee_rate_milli) {
    if (tx_weight_bytes == 0) tx_weight_bytes = 1;
    // fee_rate_milli is base units per 1000 weight units.
    uint64_t rated = (median_fee_rate_milli * tx_weight_bytes + 999) / 1000;
    return std::max(min_fee, rated);
}

}  // namespace tachyoncoin
