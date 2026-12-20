#pragma once

#include "tachyoncoin/dag.hpp"
#include "tachyoncoin/state.hpp"

#include <cstdint>
#include <vector>

namespace tachyoncoin {

inline constexpr uint64_t kStateSnapshotInterval = 1000;
inline constexpr size_t kStateSnapshotsKept = 3;

// Durable consensus snapshot written to LevelDB. A restart loads the newest
// valid snapshot and replays only the tail. Missing or corrupt snapshots fall
// back to a full genesis replay; the result is consensus-identical either way.
struct ChainSnapshot {
    uint64_t height = 0;
    Hash tip_hash{};
    Hash state_root{};
    Hash virtual_tip{};
    Hash genesis_hash{};
    State state;
    std::vector<Hash> dag_tips;
    std::vector<std::pair<Hash, State>> tip_states;

    std::vector<uint8_t> to_bytes() const;
    static ChainSnapshot from_bytes(const std::vector<uint8_t>& bytes);
};

}  // namespace tachyoncoin
