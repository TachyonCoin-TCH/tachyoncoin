#pragma once

#include "tachyoncoin/dag.hpp"
#include "tachyoncoin/fees.hpp"
#include "tachyoncoin/network.hpp"
#include "tachyoncoin/state.hpp"
#include "tachyoncoin/undo.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace tachyoncoin {

inline constexpr uint64_t kStateSnapshotInterval = 1000;
inline constexpr size_t kStateSnapshotsKept = 3;

// Phase 2 portable chain snapshots (TACH.snap.v2).
inline constexpr uint64_t kSnapshotInterval = 10000;
inline constexpr size_t kSnapshotsKept = 2;
inline constexpr uint64_t kSnapshotRecentWindow = 2048;
inline constexpr uint32_t kSnapshotFormatVersion = 2;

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

struct SnapshotTipEntry {
    Hash hash{};
    GhostdagData ghostdag;
    Hash cumulative_work{};
    State state;
    uint64_t fee_floor = kBaseMinFee;
    std::vector<uint64_t> fee_window;
};

struct SnapshotBlockEntry {
    Hash hash{};
    Block block;
    GhostdagData ghostdag;
    Hash cumulative_work{};
    std::optional<BlockUndo> undo;
};

// Portable, deterministic snapshot (TACH.snap.v2) excluding wallets, node
// identity, config, and peers. Trailing 32 bytes carry SHA-256 over the body.
struct ChainSnapshotV2 {
    uint32_t version = kSnapshotFormatVersion;
    NetworkKind network = NetworkKind::Regtest;
    Hash genesis_hash{};
    uint64_t height = 0;
    Hash block_hash{};
    Hash state_root{};
    Hash virtual_tip{};

    State state;
    uint64_t fee_floor = kBaseMinFee;
    std::vector<uint64_t> fee_window;

    bool has_randomx_seed = false;
    uint64_t randomx_seed_height = 0;
    Hash randomx_seed_hash{};
    std::optional<Block> randomx_seed_block;

    std::vector<SnapshotTipEntry> tips;
    std::vector<SnapshotBlockEntry> recent_blocks;
    std::vector<Hash> past_tx_hashes;

    std::vector<uint8_t> to_bytes() const;
    static ChainSnapshotV2 from_bytes(const std::vector<uint8_t>& bytes);
    static Hash file_sha256(const std::vector<uint8_t>& bytes);
};

// Metadata persisted in LevelDB for a datadir bootstrapped from a v2 snapshot.
// Prevents silent fallback to missing history on subsequent restarts.
struct SnapshotBaseMeta {
    uint64_t snapshot_height = 0;
    uint64_t base_height = 0;
    Hash snapshot_hash{};
    Hash state_root{};
    uint64_t fee_floor = kBaseMinFee;
    std::vector<uint64_t> fee_window;
    bool has_randomx_seed = false;
    uint64_t randomx_seed_height = 0;
    Hash randomx_seed_hash{};
    struct TipFee {
        Hash hash{};
        uint64_t fee_floor = kBaseMinFee;
        std::vector<uint64_t> fee_window;
    };
    std::vector<TipFee> tip_fees;
    std::vector<Hash> past_tx_hashes;

    std::vector<uint8_t> to_bytes() const;
    static SnapshotBaseMeta from_bytes(const std::vector<uint8_t>& bytes);
};

// Atomically write snapshot bytes via a sibling temp file and rename.
void write_snapshot_file_atomic(const std::string& path, const std::vector<uint8_t>& bytes);
std::vector<uint8_t> read_snapshot_file(const std::string& path);
// Fetch snapshot bytes from a local file path or http:// / https:// URL.
std::vector<uint8_t> fetch_snapshot_bytes(const std::string& source);
// List snapshot heights in `dir` (matching snapshot-<height>.tachsnap) sorted ascending.
std::vector<uint64_t> list_snapshot_file_heights(const std::string& dir);
std::string snapshot_file_path(const std::string& dir, uint64_t height);
// Keep at most `keep` newest snapshot-<height>.tachsnap files in `dir`.
void prune_snapshot_files(const std::string& dir, size_t keep = kSnapshotsKept);

}  // namespace tachyoncoin
