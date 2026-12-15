#include "tachyoncoin/state.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <optional>
#include <set>

namespace {

constexpr uint64_t kFund = 1'000'000'000'000ull;

void fail(const char* why) {
    std::fprintf(stderr, "state divergence: %s\n", why);
    std::abort();
}

uint64_t read_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void check_supply(const tachyoncoin::State& state) {
    if (state.tch_minted > tachyoncoin::kMaxSupplyBase) fail("TCH supply exceeded 30,000,000");
    tachyoncoin::u128 sum = 0;
    tachyoncoin::u128 xsat = 0;
    for (const auto& [addr, acct] : state.accounts) {
        (void)addr;
        sum += acct.balance;
        xsat += acct.xsat;
        if (sum > (static_cast<tachyoncoin::u128>(kFund) << 20) || xsat > (static_cast<tachyoncoin::u128>(kFund) << 20)) {
            fail("balance wrapped");
        }
    }
}

void compare(const tachyoncoin::State& a, const tachyoncoin::State& b) {
    if (a.root() != b.root()) fail("parallel and sequential state roots differ");
    if (a.tch_minted != b.tch_minted) fail("minted supply differs");
    if (a.deposits != b.deposits) fail("deposit sets differ");
    std::set<tachyoncoin::Pubkey> keys;
    for (const auto& [k, v] : a.accounts) {
        (void)v;
        keys.insert(k);
    }
    for (const auto& [k, v] : b.accounts) {
        (void)v;
        keys.insert(k);
    }
    for (const auto& key : keys) {
        if (a.account(key).balance != b.account(key).balance || a.account(key).xsat != b.account(key).xsat ||
            a.account(key).nonce != b.account(key).nonce) {
            fail("account balances differ");
        }
    }
    check_supply(a);
    check_supply(b);
}

tachyoncoin::State funded(const std::vector<tachyoncoin::Transaction>& txs) {
    tachyoncoin::State state;
    std::map<tachyoncoin::Pubkey, uint64_t> nonce;
    for (const auto& tx : txs) {
        auto it = nonce.find(tx.sender);
        if (it == nonce.end() || tx.nonce < it->second) nonce[tx.sender] = tx.nonce;
    }
    for (const auto& tx : txs) {
        auto& sender = state.accounts[tx.sender];
        sender.balance = kFund;
        sender.xsat = kFund;
        sender.nonce = nonce[tx.sender];
        if (!state.accounts.count(tx.receiver)) {
            state.accounts[tx.receiver] = tachyoncoin::Account{kFund, kFund, 0};
        }
    }
    state.accounts.erase(tachyoncoin::kSystemDepositsKey);
    return state;
}

void run_pair(const tachyoncoin::State& seed, const std::vector<tachyoncoin::Transaction>& canonical, const std::string& chain,
              const tachyoncoin::Pubkey& federation, uint64_t coinbase, const tachyoncoin::Pubkey& miner, uint64_t height,
              bool do_coinbase) {
    using namespace tachyoncoin;
    State parallel_state;
    State sequential_state;
    bool parallel_ok = false;
    bool sequential_ok = false;
    try {
        parallel_state = execute(seed, canonical, chain, 0, federation).state;
        parallel_ok = true;
    } catch (const std::exception&) {
    }
    try {
        sequential_state = execute_sequential(seed, canonical, chain, 0, federation).state;
        sequential_ok = true;
    } catch (const std::exception&) {
    }
    if (parallel_ok != sequential_ok) fail("one executor accepted a list the other rejected");
    if (!parallel_ok) return;
    if (do_coinbase) {
        uint64_t fees = 0;
        for (const auto& tx : canonical) fees += tx.fee;
        EmissionParams emission = EmissionParams::production();
        bool coin_ok_a = false;
        bool coin_ok_b = false;
        try {
            parallel_state = apply_coinbase(parallel_state, miner, coinbase, fees, height, emission);
            coin_ok_a = true;
        } catch (const std::exception&) {
        }
        try {
            sequential_state = apply_coinbase(sequential_state, miner, coinbase, fees, height, emission);
            coin_ok_b = true;
        } catch (const std::exception&) {
        }
        if (coin_ok_a != coin_ok_b) fail("coinbase acceptance differs");
    }
    compare(parallel_state, sequential_state);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    using namespace tachyoncoin;
    if (size > (1u << 16)) return 0;
    std::vector<Transaction> txs;
    std::optional<Block> block;
    try {
        block = Block::from_bytes(std::vector<uint8_t>(data, data + size));
        txs = block->txs;
    } catch (const std::exception&) {
        block.reset();
        size_t i = 0;
        while (i + 4 <= size && txs.size() < 8) {
            uint32_t len = read_u32(data + i);
            i += 4;
            if (len == 0 || i + len > size || len > 100000) break;
            try {
                txs.push_back(Transaction::from_bytes(std::vector<uint8_t>(data + i, data + i + len)));
            } catch (const std::exception&) {
            }
            i += len;
        }
        if (txs.empty()) {
            try {
                txs.push_back(Transaction::from_bytes(std::vector<uint8_t>(data, data + size)));
            } catch (const std::exception&) {
                return 0;
            }
        }
    }
    if (txs.size() > 8) txs.resize(8);
    std::vector<Transaction> kept;
    for (auto& tx : txs) {
        try {
            tx.verify_signature();
            static_check(tx, tx.chain_id, 0, tx.sender);
            kept.push_back(std::move(tx));
        } catch (const std::exception&) {
        }
    }
    if (kept.empty()) return 0;
    const std::string chain = kept.front().chain_id;
    std::vector<Transaction> same_chain;
    for (auto& tx : kept)
        if (tx.chain_id == chain) same_chain.push_back(std::move(tx));
    State seed = funded(same_chain);
    Schedule sched = schedule(seed, same_chain, chain, 0, same_chain.front().sender);
    std::vector<Transaction> canonical;
    for (const auto& wave : sched.waves)
        for (const auto& tx : wave) canonical.push_back(tx);
    if (canonical.empty()) return 0;
    Pubkey miner = block ? block->miner : canonical.front().sender;
    uint64_t coinbase = block ? block->coinbase : 0;
    uint64_t height = block ? block->height : 1;
    run_pair(seed, canonical, chain, canonical.front().sender, coinbase, miner, height, block.has_value());
    return 0;
}
