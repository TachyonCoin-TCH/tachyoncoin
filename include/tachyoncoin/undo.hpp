#pragma once

#include "tachyoncoin/fees.hpp"
#include "tachyoncoin/state.hpp"
#include "tachyoncoin/types.hpp"

#include <map>
#include <set>
#include <utility>
#include <vector>

namespace tachyoncoin {

// Compact, deterministic delta that restores the pre-block state. Captures
// prior values and existence for every consensus state domain so a reorg can
// roll back O(disconnected) blocks instead of replaying from genesis.
struct AccountDelta {
    Pubkey address{};
    bool existed = false;
    Account prior{};
};
struct DepositDelta {
    std::vector<Hash> added;
    std::vector<Hash> removed;
};
struct CovenantDelta {
    Id20 id{};
    bool existed = false;
    Covenant prior{};
};
struct TokenDelta {
    Id20 ca{};
    bool existed = false;
    Token prior{};
};
struct TokenBalanceDelta {
    Id20 ca{};
    Pubkey owner{};
    bool existed = false;
    uint64_t prior = 0;
};
struct DexPoolDelta {
    Id20 pool_id{};
    bool existed = false;
    DexPool prior{};
};
struct LpBalanceDelta {
    Id20 pool_id{};
    Pubkey owner{};
    bool existed = false;
    uint64_t prior = 0;
};
struct RollupDelta {
    Id20 id{};
    bool existed = false;
    RollupInstance prior{};
};
struct U64SetDelta {
    std::vector<uint64_t> added;
    std::vector<uint64_t> removed;
};
struct RollupNullifierDelta {
    std::vector<std::pair<Id20, uint64_t>> added;
    std::vector<std::pair<Id20, uint64_t>> removed;
};

struct BlockUndo {
    Hash block_hash{};
    Hash prev_tip{};
    Hash prev_state_root{};
    Hash prev_virtual_tip{};
    uint64_t prev_height = 0;
    uint64_t prev_tch_minted = 0;
    uint64_t prev_tch_burned = 0;
    uint64_t prev_shielded_escrow = 0;
    uint64_t prev_shielded_leaves = 0;
    uint64_t prev_fee_floor = 0;
    uint64_t prev_block_weight = 0;
    uint64_t applied_block_weight = 0;
    std::vector<Hash> prev_dag_tips;
    std::vector<Hash> executed_added;
    std::vector<AccountDelta> accounts;
    DepositDelta deposits;
    std::vector<CovenantDelta> covenants;
    std::vector<TokenDelta> tokens;
    std::vector<TokenBalanceDelta> token_balances;
    std::vector<DexPoolDelta> dex_pools;
    std::vector<LpBalanceDelta> lp_balances;
    std::vector<RollupDelta> rollups;
    U64SetDelta shielded_roots;
    U64SetDelta shielded_nullifiers;
    RollupNullifierDelta rollup_nullifiers;

    std::vector<uint8_t> to_bytes() const;
    static BlockUndo from_bytes(const std::vector<uint8_t>& bytes);
};

// Diff `before` -> `after` and record the prior values needed to restore `before`.
BlockUndo capture_undo(const State& before, const State& after, const Hash& block_hash, const Hash& prev_tip,
                       uint64_t prev_height, const Hash& prev_virtual_tip, const std::vector<Hash>& prev_dag_tips,
                       uint64_t prev_fee_floor, uint64_t prev_block_weight, uint64_t applied_block_weight,
                       const std::vector<Hash>& executed_added);

// Restore `state` to the pre-block snapshot described by `undo`.
// `verify_root` recomputes the sparse Merkle root after the restore. Snapshot
// bootstrap walks the whole selected chain and checks the tip and genesis roots
// once at the end, so it skips the per-block walk.
void apply_undo(State& state, const BlockUndo& undo, bool verify_root = true);

}  // namespace tachyoncoin
