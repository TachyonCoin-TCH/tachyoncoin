#pragma once

#include "tachyoncoin/common.hpp"
#include "tachyoncoin/network.hpp"
#include "tachyoncoin/snapshot.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace tachyoncoin {

inline constexpr uint8_t kSnapshotSyncWireVersion = 1;
inline constexpr uint32_t kSnapshotChunkSize = 256 * 1024;           // 256 KiB default chunk size
inline constexpr uint32_t kMinSnapshotChunkSize = 256;               // allows small multi-chunk tests
inline constexpr uint32_t kMaxSnapshotChunkSize = 1024 * 1024;       // 1 MiB (well under 2 MB P2P frame cap)
inline constexpr uint32_t kMaxAdvertisedSnapshots = 8;
inline constexpr uint32_t kMaxSnapshotChunks = 32768;                // 32768 * 32B = 1 MiB manifest
inline constexpr uint64_t kDefaultMaxSnapshotSyncBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr size_t kDefaultMaxConcurrentChunks = 8;
inline constexpr size_t kDefaultMaxChunksPerPeer = 2;
inline constexpr int64_t kDefaultSnapshotChunkTimeoutMs = 8000;
inline constexpr int64_t kDefaultSnapshotManifestTimeoutMs = 8000;

struct SnapshotAdEntry {
    uint64_t height = 0;
    uint64_t file_size = 0;
    uint32_t chunk_size = kSnapshotChunkSize;
    Hash file_sha256{};
    Hash manifest_root{};

    bool operator==(const SnapshotAdEntry& o) const {
        return height == o.height && file_size == o.file_size && chunk_size == o.chunk_size &&
               file_sha256 == o.file_sha256 && manifest_root == o.manifest_root;
    }
};

struct SnapshotAdvertisement {
    uint8_t version = kSnapshotSyncWireVersion;
    uint64_t earliest_height = 0;  // 0 = full archive from genesis; >0 = snapshot-imported floor
    std::vector<SnapshotAdEntry> snapshots;

    std::vector<uint8_t> to_bytes() const;
    static SnapshotAdvertisement from_bytes(const std::vector<uint8_t>& raw);
};

struct SnapshotManifest {
    uint8_t version = kSnapshotSyncWireVersion;
    Hash file_sha256{};
    uint64_t height = 0;
    uint64_t file_size = 0;
    uint32_t chunk_size = kSnapshotChunkSize;
    std::vector<Hash> chunk_hashes;

    Hash manifest_root() const;
    uint32_t expected_chunk_size(uint32_t chunk_index) const;
    void validate(uint64_t max_bytes = kDefaultMaxSnapshotSyncBytes) const;

    std::vector<uint8_t> to_bytes() const;
    static SnapshotManifest from_bytes(const std::vector<uint8_t>& raw,
                                       uint64_t max_bytes = kDefaultMaxSnapshotSyncBytes);
};

struct SnapshotManifestRequest {
    Hash file_sha256{};

    std::vector<uint8_t> to_bytes() const;
    static SnapshotManifestRequest from_bytes(const std::vector<uint8_t>& raw);
};

struct SnapshotChunkRequest {
    Hash file_sha256{};
    uint32_t chunk_index = 0;

    std::vector<uint8_t> to_bytes() const;
    static SnapshotChunkRequest from_bytes(const std::vector<uint8_t>& raw);
};

struct SnapshotChunkResponse {
    Hash file_sha256{};
    uint32_t chunk_index = 0;
    std::vector<uint8_t> data;

    std::vector<uint8_t> to_bytes() const;
    static SnapshotChunkResponse from_bytes(const std::vector<uint8_t>& raw);
};

// Built-in release table of trusted snapshot hashes (empty until release heights are pinned).
struct TrustedSnapshotEntry {
    NetworkKind network = NetworkKind::Mainnet;
    uint64_t height = 0;
    std::string sha256_hex;
};

std::vector<TrustedSnapshotEntry> builtin_trusted_snapshots(NetworkKind network);

struct SnapshotTrustPolicy {
    NetworkKind network = NetworkKind::Mainnet;
    std::optional<Hash> user_hash;
    std::optional<uint64_t> user_height;
    std::vector<std::pair<uint64_t, Hash>> extra_trusted;

    bool has_any_trusted() const;
    bool is_trusted(uint64_t height, const Hash& file_sha256) const;
};

// Build a manifest directly from a snapshot file on disk without loading the whole file into RAM.
SnapshotManifest build_snapshot_manifest_from_file(const std::string& path,
                                                   uint64_t height,
                                                   uint32_t chunk_size = kSnapshotChunkSize);

// Scans <data_dir>/snapshots/snapshot-*.tachsnap and serves advertisements, manifests, and chunks.
class SnapshotCatalog {
public:
    SnapshotCatalog() = default;
    void configure(std::string data_dir, uint32_t chunk_size = kSnapshotChunkSize);
    void refresh();

    SnapshotAdvertisement advertisement(uint64_t earliest_height) const;
    std::optional<SnapshotManifest> manifest(const Hash& file_sha256) const;
    std::optional<std::vector<uint8_t>> read_chunk(const Hash& file_sha256, uint32_t chunk_index) const;

private:
    struct Item {
        std::string path;
        SnapshotManifest manifest;
        Hash manifest_root{};
    };

    mutable std::mutex mu_;
    std::string data_dir_;
    uint32_t chunk_size_ = kSnapshotChunkSize;
    std::map<Hash, Item> by_hash_;
};

struct SnapshotDownloaderConfig {
    SnapshotTrustPolicy trust;
    std::string output_path;  // if non-empty, verified chunks are written to this staging file
    size_t max_concurrent_requests = kDefaultMaxConcurrentChunks;
    size_t max_in_flight_per_peer = kDefaultMaxChunksPerPeer;
    uint64_t max_memory_bytes = kDefaultMaxSnapshotSyncBytes;
    int64_t chunk_timeout_ms = kDefaultSnapshotChunkTimeoutMs;
    int64_t manifest_timeout_ms = kDefaultSnapshotManifestTimeoutMs;

    std::function<bool(uint64_t peer_id, const Hash& file_sha256)> send_get_manifest;
    std::function<bool(uint64_t peer_id, const Hash& file_sha256, uint32_t chunk_index)> send_get_chunk;
    std::function<void(uint64_t peer_id, int points, const std::string& reason)> on_bad_peer;
};

struct SnapshotDownloadStats {
    uint64_t height = 0;
    Hash file_sha256{};
    uint64_t file_size = 0;
    uint32_t total_chunks = 0;
    uint32_t completed_chunks = 0;
    uint32_t rejected_chunks = 0;
    std::map<uint64_t, uint32_t> chunks_by_peer;
    std::set<uint64_t> blacklisted_peers;
};

enum class SnapshotDownloadState {
    WaitingForPeers,
    FetchingManifest,
    FetchingChunks,
    Completed,
    Failed,
};

// Coordinates parallel multi-peer snapshot chunk downloads with per-chunk and full-file SHA-256 verification.
class SnapshotDownloader {
public:
    explicit SnapshotDownloader(SnapshotDownloaderConfig cfg);
    ~SnapshotDownloader();

    void on_peer_advertisement(uint64_t peer_id, const SnapshotAdvertisement& ad, int64_t now_ms);
    void on_peer_disconnected(uint64_t peer_id);
    void on_manifest(uint64_t peer_id, const SnapshotManifest& manifest, int64_t now_ms);
    void on_chunk(uint64_t peer_id, const SnapshotChunkResponse& chunk, int64_t now_ms);
    void tick(int64_t now_ms);

    SnapshotDownloadState state() const;
    std::string error() const;
    SnapshotDownloadStats stats() const;
    std::vector<uint8_t> completed_bytes() const;  // populated when output_path is empty

private:
    struct InFlightChunk {
        uint64_t peer_id = 0;
        int64_t sent_ms = 0;
    };

    void select_target_locked(int64_t now_ms);
    void dispatch_manifest_locked(int64_t now_ms);
    void dispatch_chunks_locked(int64_t now_ms);
    void finalize_locked(int64_t now_ms);
    void reset_manifest_locked();
    void blacklist_peer_locked(uint64_t peer_id, int points, const std::string& reason,
                               std::vector<std::tuple<uint64_t, int, std::string>>& penalties);
    std::vector<uint64_t> eligible_peers_locked(const Hash& file_sha256) const;

    SnapshotDownloaderConfig cfg_;
    mutable std::mutex mu_;
    SnapshotDownloadState state_ = SnapshotDownloadState::WaitingForPeers;
    std::string error_;

    // Advertisements received per peer.
    std::map<uint64_t, SnapshotAdvertisement> peer_ads_;
    std::set<uint64_t> blacklisted_peers_;

    // Selected trusted target snapshot.
    std::optional<SnapshotAdEntry> target_;
    uint64_t manifest_peer_ = 0;
    int64_t manifest_sent_ms_ = 0;
    std::optional<SnapshotManifest> manifest_;

    // Chunk tracking.
    std::vector<bool> chunk_done_;
    std::deque<uint32_t> pending_chunks_;
    std::map<uint32_t, InFlightChunk> in_flight_;
    std::map<uint64_t, size_t> peer_in_flight_;
    size_t rr_peer_cursor_ = 0;

    // Assembly buffer (used when output_path is empty) and stats.
    std::vector<uint8_t> buffer_;
    uint32_t completed_chunks_ = 0;
    uint32_t rejected_chunks_ = 0;
    std::map<uint64_t, uint32_t> chunks_by_peer_;
};

}  // namespace tachyoncoin
