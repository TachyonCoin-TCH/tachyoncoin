#pragma once

#include "tachyoncoin/types.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <vector>

namespace tachyoncoin {

// Phase 4: GHOSTDAG (PHANTOM) BlockDAG. Mainnet/testnet activate on the same
// fork block as Phase 2 RandomX and Phase 3 STARK. Override with
// consensus.dag_activation_height.
inline constexpr uint64_t kDagActivationHeight = 14700;
inline constexpr uint64_t kDagNever = ~uint64_t{0};
inline constexpr uint32_t kGhostdagK = 18;
inline constexpr size_t kMaxDagParents = 10;
inline constexpr uint64_t kDagTargetBlockTimeMs = 1000;
inline constexpr uint64_t kDagEmissionScale = 600;
inline constexpr uint64_t kDagDaaWindow = 144;
inline constexpr uint64_t kDagMaxMergeset = 512;
inline constexpr uint64_t kDagDaaMinStepMs = 1;
inline constexpr uint64_t kDagDaaMaxStepMs = 6000;

struct GhostdagData {
    Hash selected_parent{};
    uint64_t blue_score = 0;
    Hash blue_work{};
    std::vector<Hash> mergeset_blues;
    std::vector<Hash> mergeset_reds;
    std::vector<Hash> parent_hashes;
    bool is_blue = true;

    std::vector<uint8_t> to_bytes() const;
    static GhostdagData from_bytes(const std::vector<uint8_t>& bytes);
};

struct DagBlockRef {
    Hash hash{};
    std::vector<Hash> parents;
    uint32_t bits = 0;
    uint64_t timestamp_ms = 0;
    uint64_t height = 0;
};

// Read-only view of the DAG used by GHOSTDAG, DAA, and ordering.
struct DagView {
    std::function<std::optional<DagBlockRef>(const Hash&)> block;
    std::function<std::optional<GhostdagData>(const Hash&)> ghostdag;
    // Optional inclusive past (the block plus every ancestor). When present and
    // returning a set, GHOSTDAG uses it instead of walking back to genesis.
    std::function<std::shared_ptr<const std::set<Hash>>(const Hash&)> inclusive_past;
};

Hash selected_parent_hash(const DagView& view, const std::vector<Hash>& parents);
std::set<Hash> dag_past(const DagView& view, const Hash& start, bool include_self);
bool dag_is_ancestor(const DagView& view, const Hash& ancestor, const Hash& descendant);
bool dag_in_anticone(const DagView& view, const Hash& a, const Hash& b);
// Mergeset cardinality for these parents. Does not throw when the set exceeds
// kDagMaxMergeset; mining uses this to skip tips that would make a template invalid.
size_t dag_mergeset_size(const DagView& view, const std::vector<Hash>& parents);

// Mergeset of `parents` relative to `selected`. Single-parent lists return empty.
// `mergeset_blocks_full` always walks dag_past to genesis and is the reference
// implementation used to check the cached / bounded path.
std::vector<Hash> mergeset_blocks(const DagView& view, const Hash& selected, const std::vector<Hash>& parents);
std::vector<Hash> mergeset_blocks_full(const DagView& view, const Hash& selected, const std::vector<Hash>& parents);

// Genuine GHOSTDAG: selected parent by blue work, mergeset coloring with
// parameter k, blue_score and blue_work as in the PHANTOM/GHOSTDAG papers.
GhostdagData ghostdag_run(const DagView& view, const std::vector<Hash>& parents, uint32_t k,
                          bool full_blue_k_cluster = true);

// Deterministic total order of past(tip) ∪ {tip}: selected-parent chain with
// each block's mergeset expanded in GHOSTDAG order.
std::vector<Hash> ghostdag_order(const DagView& view, const Hash& tip);

// dag_parents_commitment / dag_tx_root live in types.hpp so block hashing can
// bind parents without a circular include.

// LWMA over the selected-parent chain. Solve times and the per-block target
// step are clamped so a spike or a stall cannot oscillate the difficulty.
uint32_t dag_next_bits(const DagView& view, const Hash& parent, uint32_t parent_bits, uint32_t pow_limit_bits,
                       uint64_t window = kDagDaaWindow, uint64_t target_ms = kDagTargetBlockTimeMs);
// scale_bits is declared in types.hpp.

// Pre-activation subsidy is unchanged. After activation each blue block pays
// subsidy_at(mapped_height) / 600 so 600 one-second blues mint the same TCH as
// one former 10-minute block. Red blocks mint nothing.
uint64_t dag_mapped_height(uint64_t blue_score, uint64_t activation_height);
uint64_t dag_blue_subsidy(const EmissionParams& emission, uint64_t blue_score, uint64_t activation_height,
                          uint64_t already_minted, bool is_blue);

std::vector<Hash> normalize_parents(std::vector<Hash> parents);

}  // namespace tachyoncoin
