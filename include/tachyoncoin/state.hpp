#pragma once

#include "tachyoncoin/types.hpp"

#include <map>
#include <set>

namespace tachyoncoin {

inline const Pubkey kSystemDepositsKey = {0x54, 0x41, 0x43, 0x48, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

struct Account {
    uint64_t balance = 0;
    uint64_t xsat = 0;
    uint64_t nonce = 0;
    bool empty() const { return balance == 0 && xsat == 0 && nonce == 0; }
    bool operator==(const Account& o) const { return balance == o.balance && xsat == o.xsat && nonce == o.nonce; }
};

struct MerkleProof {
    Pubkey address{};
    uint64_t balance = 0;
    uint64_t xsat = 0;
    uint64_t nonce = 0;
    Hash leaf{};
    std::array<Hash, 256> siblings{};
    Hash root{};
    bool verify() const;
};

Hash account_leaf(const Pubkey& addr, uint64_t balance, uint64_t xsat, uint64_t nonce);
Hash deposits_leaf(const std::set<Hash>& deposits, uint64_t tch_minted);

struct State {
    std::map<Pubkey, Account> accounts;
    std::set<Hash> deposits;
    uint64_t tch_minted = 0;
    static State apply_genesis(const std::vector<std::pair<Pubkey, uint64_t>>& allocations);
    Account account(const Pubkey& addr) const;
    Hash root() const;
    std::map<Pubkey, Hash> leaves() const;
    MerkleProof prove(const Pubkey& addr) const;

private:
    // Leaf hashes are the whole input to the root. A second root() on the same
    // accounts, deposits, and minted supply returns this instead of walking.
    mutable bool root_memo_ok_ = false;
    mutable Hash root_memo_{};
    mutable std::map<Pubkey, Hash> root_leaves_;
};

struct BatchPolicy {
    uint64_t max_blocks = 30;
    uint64_t max_txs = 4096;
    uint64_t max_interval_ms = 60000;
};
bool should_seal(uint64_t blocks, uint64_t txs, uint64_t elapsed_ms, const BatchPolicy& policy);

void static_check(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation, bool pq_active = true);

struct Schedule {
    std::vector<std::vector<Transaction>> waves;
    std::vector<std::pair<Transaction, std::string>> rejected;
    std::vector<Transaction> deferred;
};
Schedule schedule(const State& state, std::vector<Transaction> txs, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active = true);

struct ExecResult {
    State state;
    uint32_t waves = 0;
};
ExecResult execute(const State& state, const std::vector<Transaction>& txs, const std::string& chain_id,
                   uint64_t min_fee, const Pubkey& federation, bool pq_active = true);
// Apply `txs` one at a time, in the order given. Used to check that the
// parallel wave executor reaches the same state.
ExecResult execute_sequential(const State& state, const std::vector<Transaction>& txs, const std::string& chain_id,
                              uint64_t min_fee, const Pubkey& federation, bool pq_active = true);

State apply_coinbase(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t height,
                     const EmissionParams& emission);
uint64_t subsidy_coinbase(const State& state, uint64_t fees, uint64_t height, const EmissionParams& emission);

struct PreparedBlock {
    std::vector<Transaction> txs;
    State state;
    uint32_t waves = 0;
    std::vector<std::pair<Hash, std::string>> rejected;
    std::vector<Transaction> deferred;
};
PreparedBlock prepare_block(const State& state, std::vector<Transaction> pool, const std::string& chain_id,
                            uint64_t min_fee, const Pubkey& federation, size_t max_txs, bool pq_active = true);

}  // namespace tachyoncoin
