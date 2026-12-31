// Fuzzes the snapshot loader and the P2P snapshot sync parsers:
// ChainSnapshot (v1), ChainSnapshotV2 (the portable .tachsnap file),
// SnapshotBaseMeta, and the advertisement, manifest, and chunk messages.
#include "tachyoncoin/snapshot.hpp"
#include "tachyoncoin/snapshot_sync.hpp"

#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    using namespace tachyoncoin;
    if (size > (4u << 20)) return 0;
    std::vector<uint8_t> bytes(data, data + size);

    try {
        auto snap = ChainSnapshotV2::from_bytes(bytes);
        (void)snap.to_bytes();
        (void)ChainSnapshotV2::file_sha256(bytes);
    } catch (const std::exception&) {
    }
    try {
        auto snap = ChainSnapshot::from_bytes(bytes);
        (void)snap.to_bytes();
    } catch (const std::exception&) {
    }
    try {
        auto meta = SnapshotBaseMeta::from_bytes(bytes);
        (void)meta.to_bytes();
    } catch (const std::exception&) {
    }
    try {
        auto ad = SnapshotAdvertisement::from_bytes(bytes);
        (void)ad.to_bytes();
    } catch (const std::exception&) {
    }
    try {
        auto manifest = SnapshotManifest::from_bytes(bytes);
        (void)manifest.manifest_root();
        if (!manifest.chunk_hashes.empty()) {
            (void)manifest.expected_chunk_size(0);
            (void)manifest.expected_chunk_size(static_cast<uint32_t>(manifest.chunk_hashes.size() - 1));
        }
        (void)manifest.to_bytes();
    } catch (const std::exception&) {
    }
    try {
        (void)SnapshotManifestRequest::from_bytes(bytes);
    } catch (const std::exception&) {
    }
    try {
        (void)SnapshotChunkRequest::from_bytes(bytes);
    } catch (const std::exception&) {
    }
    try {
        auto chunk = SnapshotChunkResponse::from_bytes(bytes);
        (void)chunk.to_bytes();
    } catch (const std::exception&) {
    }
    return 0;
}
