#include "tachyoncoin/snapshot_sync.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <tuple>

namespace tachyoncoin {
namespace {

namespace fs = std::filesystem;

struct Sha256Stream {
    EVP_MD_CTX* ctx = nullptr;
    Sha256Stream() : ctx(EVP_MD_CTX_new()) {
        if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
            if (ctx) EVP_MD_CTX_free(ctx);
            throw Error("failed to initialize SHA-256 context");
        }
    }
    ~Sha256Stream() {
        if (ctx) EVP_MD_CTX_free(ctx);
    }
    void update(const uint8_t* data, size_t len) {
        if (EVP_DigestUpdate(ctx, data, len) != 1) throw Error("SHA-256 update failed");
    }
    Hash finish() {
        Hash out{};
        unsigned int out_len = 0;
        if (EVP_DigestFinal_ex(ctx, out.data(), &out_len) != 1 || out_len != 32) {
            throw Error("SHA-256 final failed");
        }
        return out;
    }
};

Hash sha256_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw Error("cannot open snapshot file for hashing: " + path);
    Sha256Stream st;
    std::vector<uint8_t> buf(64 * 1024);
    while (in) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        auto got = in.gcount();
        if (got > 0) st.update(buf.data(), static_cast<size_t>(got));
    }
    return st.finish();
}

Hash parse_hash_hex(const std::string& hex) {
    auto raw = hex_decode(hex);
    if (raw.size() != 32) throw Error("expected 32-byte hex hash");
    Hash out{};
    std::memcpy(out.data(), raw.data(), 32);
    return out;
}

std::optional<uint64_t> parse_snapshot_filename_height(const std::string& filename) {
    const std::string prefix = "snapshot-";
    const std::string suffix = ".tachsnap";
    if (filename.size() <= prefix.size() + suffix.size()) return std::nullopt;
    if (filename.rfind(prefix, 0) != 0) return std::nullopt;
    if (filename.compare(filename.size() - suffix.size(), suffix.size(), suffix) != 0) return std::nullopt;
    std::string num = filename.substr(prefix.size(), filename.size() - prefix.size() - suffix.size());
    if (num.empty()) return std::nullopt;
    for (char c : num) {
        if (c < '0' || c > '9') return std::nullopt;
    }
    try {
        return std::stoull(num);
    } catch (...) {
        return std::nullopt;
    }
}

}  // namespace

std::vector<uint8_t> SnapshotAdvertisement::to_bytes() const {
    if (snapshots.size() > kMaxAdvertisedSnapshots) {
        throw Error("too many snapshots in advertisement");
    }
    std::vector<uint8_t> out;
    out.push_back(version);
    append_u64(out, earliest_height);
    append_u32(out, static_cast<uint32_t>(snapshots.size()));
    for (const auto& s : snapshots) {
        append_u64(out, s.height);
        append_u64(out, s.file_size);
        append_u32(out, s.chunk_size);
        out.insert(out.end(), s.file_sha256.begin(), s.file_sha256.end());
        out.insert(out.end(), s.manifest_root.begin(), s.manifest_root.end());
    }
    return out;
}

SnapshotAdvertisement SnapshotAdvertisement::from_bytes(const std::vector<uint8_t>& raw) {
    Reader r(raw);
    SnapshotAdvertisement ad;
    ad.version = r.u8();
    if (ad.version != kSnapshotSyncWireVersion) {
        throw Error("unsupported snapshot advertisement version");
    }
    ad.earliest_height = r.u64();
    uint32_t count = r.u32();
    if (count > kMaxAdvertisedSnapshots) {
        throw Error("snapshot advertisement exceeds max entries");
    }
    ad.snapshots.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        SnapshotAdEntry e;
        e.height = r.u64();
        e.file_size = r.u64();
        e.chunk_size = r.u32();
        e.file_sha256 = r.arr32();
        e.manifest_root = r.arr32();
        if (e.file_size == 0 || e.file_size > kDefaultMaxSnapshotSyncBytes) {
            throw Error("snapshot advertisement has invalid file size");
        }
        if (e.chunk_size < kMinSnapshotChunkSize || e.chunk_size > kMaxSnapshotChunkSize) {
            throw Error("snapshot advertisement has invalid chunk size");
        }
        ad.snapshots.push_back(e);
    }
    if (!r.done()) throw Error("trailing bytes in snapshot advertisement");
    return ad;
}

Hash SnapshotManifest::manifest_root() const {
    Sha256Stream st;
    for (const auto& h : chunk_hashes) {
        st.update(h.data(), h.size());
    }
    return st.finish();
}

uint32_t SnapshotManifest::expected_chunk_size(uint32_t chunk_index) const {
    if (chunk_index >= chunk_hashes.size()) {
        throw Error("snapshot chunk index out of range");
    }
    uint64_t offset = static_cast<uint64_t>(chunk_index) * static_cast<uint64_t>(chunk_size);
    if (offset >= file_size) throw Error("snapshot chunk offset out of range");
    uint64_t rem = file_size - offset;
    return static_cast<uint32_t>(std::min<uint64_t>(rem, chunk_size));
}

void SnapshotManifest::validate(uint64_t max_bytes) const {
    if (version != kSnapshotSyncWireVersion) {
        throw Error("unsupported snapshot manifest version");
    }
    if (file_size == 0 || file_size > max_bytes) {
        throw Error("snapshot manifest file_size out of bounds");
    }
    if (chunk_size < kMinSnapshotChunkSize || chunk_size > kMaxSnapshotChunkSize) {
        throw Error("snapshot manifest chunk_size out of bounds");
    }
    uint64_t expected_chunks = (file_size + chunk_size - 1) / chunk_size;
    if (expected_chunks == 0 || expected_chunks > kMaxSnapshotChunks) {
        throw Error("snapshot manifest chunk_count out of bounds");
    }
    if (chunk_hashes.size() != expected_chunks) {
        throw Error("snapshot manifest chunk_count mismatch");
    }
}

std::vector<uint8_t> SnapshotManifest::to_bytes() const {
    validate();
    std::vector<uint8_t> out;
    out.push_back(version);
    out.insert(out.end(), file_sha256.begin(), file_sha256.end());
    append_u64(out, height);
    append_u64(out, file_size);
    append_u32(out, chunk_size);
    append_u32(out, static_cast<uint32_t>(chunk_hashes.size()));
    for (const auto& h : chunk_hashes) {
        out.insert(out.end(), h.begin(), h.end());
    }
    return out;
}

SnapshotManifest SnapshotManifest::from_bytes(const std::vector<uint8_t>& raw, uint64_t max_bytes) {
    Reader r(raw);
    SnapshotManifest m;
    m.version = r.u8();
    m.file_sha256 = r.arr32();
    m.height = r.u64();
    m.file_size = r.u64();
    m.chunk_size = r.u32();
    uint32_t n = r.u32();
    if (n == 0 || n > kMaxSnapshotChunks) {
        throw Error("snapshot manifest chunk_count out of bounds");
    }
    m.chunk_hashes.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
        m.chunk_hashes.push_back(r.arr32());
    }
    if (!r.done()) throw Error("trailing bytes in snapshot manifest");
    m.validate(max_bytes);
    return m;
}

std::vector<uint8_t> SnapshotManifestRequest::to_bytes() const {
    return std::vector<uint8_t>(file_sha256.begin(), file_sha256.end());
}

SnapshotManifestRequest SnapshotManifestRequest::from_bytes(const std::vector<uint8_t>& raw) {
    Reader r(raw);
    SnapshotManifestRequest req;
    req.file_sha256 = r.arr32();
    if (!r.done()) throw Error("trailing bytes in getsnapman");
    return req;
}

std::vector<uint8_t> SnapshotChunkRequest::to_bytes() const {
    std::vector<uint8_t> out;
    out.insert(out.end(), file_sha256.begin(), file_sha256.end());
    append_u32(out, chunk_index);
    return out;
}

SnapshotChunkRequest SnapshotChunkRequest::from_bytes(const std::vector<uint8_t>& raw) {
    Reader r(raw);
    SnapshotChunkRequest req;
    req.file_sha256 = r.arr32();
    req.chunk_index = r.u32();
    if (!r.done()) throw Error("trailing bytes in getsnapchk");
    return req;
}

std::vector<uint8_t> SnapshotChunkResponse::to_bytes() const {
    if (data.empty() || data.size() > kMaxSnapshotChunkSize) {
        throw Error("snapshot chunk payload size out of bounds");
    }
    std::vector<uint8_t> out;
    out.reserve(32 + 4 + 4 + data.size());
    out.insert(out.end(), file_sha256.begin(), file_sha256.end());
    append_u32(out, chunk_index);
    append_u32(out, static_cast<uint32_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

SnapshotChunkResponse SnapshotChunkResponse::from_bytes(const std::vector<uint8_t>& raw) {
    Reader r(raw);
    SnapshotChunkResponse resp;
    resp.file_sha256 = r.arr32();
    resp.chunk_index = r.u32();
    uint32_t len = r.u32();
    if (len == 0 || len > kMaxSnapshotChunkSize) {
        throw Error("snapshot chunk response length out of bounds");
    }
    resp.data = r.bytes(len);
    if (!r.done()) throw Error("trailing bytes in snapchk");
    return resp;
}

std::vector<TrustedSnapshotEntry> builtin_trusted_snapshots(NetworkKind network) {
    // Built-in release table of pinned snapshot hashes. Nodes never trust
    // peer-advertised hashes without an entry here or an explicit user-supplied hash.
    //
    // Mainnet 180000: TACH.snap.v2 written automatically at height 180000 by two
    // independent full nodes that synced the chain from the bootstrap copy; both files
    // were byte-identical.
    static const std::vector<TrustedSnapshotEntry> table = {
        {NetworkKind::Mainnet, 180000,
         "b4ede450b454c61e8309e6f576f0cfce13ba5ec229e01f7bd39373f7514e5fb0"},
    };
    std::vector<TrustedSnapshotEntry> out;
    for (const auto& e : table)
        if (e.network == network) out.push_back(e);
    return out;
}

bool SnapshotTrustPolicy::has_any_trusted() const {
    if (user_hash.has_value()) return true;
    if (!extra_trusted.empty()) return true;
    return !builtin_trusted_snapshots(network).empty();
}

bool SnapshotTrustPolicy::is_trusted(uint64_t height, const Hash& file_sha256) const {
    if (user_hash.has_value()) {
        if (file_sha256 != *user_hash) return false;
        if (user_height.has_value() && height != *user_height) return false;
        return true;
    }
    for (const auto& [h, digest] : extra_trusted) {
        if (h == height && digest == file_sha256) return true;
    }
    for (const auto& entry : builtin_trusted_snapshots(network)) {
        if (entry.network != network || entry.height != height) continue;
        try {
            if (parse_hash_hex(entry.sha256_hex) == file_sha256) return true;
        } catch (...) {
        }
    }
    return false;
}

SnapshotManifest build_snapshot_manifest_from_file(const std::string& path,
                                                   uint64_t height,
                                                   uint32_t chunk_size) {
    if (chunk_size < kMinSnapshotChunkSize || chunk_size > kMaxSnapshotChunkSize) {
        throw Error("invalid snapshot chunk size");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) throw Error("cannot open snapshot file: " + path);
    in.seekg(0, std::ios::end);
    auto sz = in.tellg();
    if (sz <= 0) throw Error("snapshot file is empty: " + path);
    uint64_t file_size = static_cast<uint64_t>(sz);
    if (file_size > kDefaultMaxSnapshotSyncBytes) {
        throw Error("snapshot file exceeds maximum sync size");
    }
    in.seekg(0, std::ios::beg);

    SnapshotManifest m;
    m.version = kSnapshotSyncWireVersion;
    m.height = height;
    m.file_size = file_size;
    m.chunk_size = chunk_size;

    Sha256Stream full_st;
    std::vector<uint8_t> buf(chunk_size);
    uint64_t remaining = file_size;
    while (remaining > 0) {
        size_t want = static_cast<size_t>(std::min<uint64_t>(remaining, chunk_size));
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
        if (static_cast<size_t>(in.gcount()) != want) {
            throw Error("short read while building snapshot manifest");
        }
        full_st.update(buf.data(), want);
        m.chunk_hashes.push_back(sha256(buf.data(), want));
        remaining -= want;
    }
    m.file_sha256 = full_st.finish();
    m.validate();
    return m;
}

void SnapshotCatalog::configure(std::string data_dir, uint32_t chunk_size) {
    std::lock_guard lock(mu_);
    data_dir_ = std::move(data_dir);
    chunk_size_ = std::clamp(chunk_size, kMinSnapshotChunkSize, kMaxSnapshotChunkSize);
}

void SnapshotCatalog::refresh() {
    std::string dir;
    uint32_t chunk_size = kSnapshotChunkSize;
    {
        std::lock_guard lock(mu_);
        dir = data_dir_;
        chunk_size = chunk_size_;
    }
    std::map<Hash, Item> rebuilt;
    if (!dir.empty()) {
        fs::path snap_dir = fs::path(dir) / "snapshots";
        std::error_code ec;
        if (fs::exists(snap_dir, ec) && fs::is_directory(snap_dir, ec)) {
            std::vector<std::pair<uint64_t, fs::path>> candidates;
            for (const auto& entry : fs::directory_iterator(snap_dir, ec)) {
                if (!entry.is_regular_file(ec)) continue;
                auto h = parse_snapshot_filename_height(entry.path().filename().string());
                if (h) candidates.emplace_back(*h, entry.path());
            }
            std::sort(candidates.begin(), candidates.end(),
                      [](const auto& a, const auto& b) { return a.first > b.first; });
            for (const auto& [height, path] : candidates) {
                if (rebuilt.size() >= kMaxAdvertisedSnapshots) break;
                try {
                    auto manifest = build_snapshot_manifest_from_file(path.string(), height, chunk_size);
                    Item item;
                    item.path = path.string();
                    item.manifest_root = manifest.manifest_root();
                    item.manifest = std::move(manifest);
                    rebuilt[item.manifest.file_sha256] = std::move(item);
                } catch (...) {
                    // Ignore incomplete or corrupt files in the snapshots directory.
                }
            }
        }
    }
    std::lock_guard lock(mu_);
    by_hash_ = std::move(rebuilt);
}

SnapshotAdvertisement SnapshotCatalog::advertisement(uint64_t earliest_height) const {
    std::lock_guard lock(mu_);
    SnapshotAdvertisement ad;
    ad.version = kSnapshotSyncWireVersion;
    ad.earliest_height = earliest_height;
    for (const auto& [_, item] : by_hash_) {
        SnapshotAdEntry e;
        e.height = item.manifest.height;
        e.file_size = item.manifest.file_size;
        e.chunk_size = item.manifest.chunk_size;
        e.file_sha256 = item.manifest.file_sha256;
        e.manifest_root = item.manifest_root;
        ad.snapshots.push_back(e);
    }
    std::sort(ad.snapshots.begin(), ad.snapshots.end(),
              [](const SnapshotAdEntry& a, const SnapshotAdEntry& b) { return a.height > b.height; });
    if (ad.snapshots.size() > kMaxAdvertisedSnapshots) {
        ad.snapshots.resize(kMaxAdvertisedSnapshots);
    }
    return ad;
}

std::optional<SnapshotManifest> SnapshotCatalog::manifest(const Hash& file_sha256) const {
    std::lock_guard lock(mu_);
    auto it = by_hash_.find(file_sha256);
    if (it == by_hash_.end()) return std::nullopt;
    return it->second.manifest;
}

std::optional<std::vector<uint8_t>> SnapshotCatalog::read_chunk(const Hash& file_sha256,
                                                                uint32_t chunk_index) const {
    std::string path;
    uint64_t offset = 0;
    uint32_t want = 0;
    {
        std::lock_guard lock(mu_);
        auto it = by_hash_.find(file_sha256);
        if (it == by_hash_.end()) return std::nullopt;
        if (chunk_index >= it->second.manifest.chunk_hashes.size()) return std::nullopt;
        path = it->second.path;
        offset = static_cast<uint64_t>(chunk_index) * static_cast<uint64_t>(it->second.manifest.chunk_size);
        want = it->second.manifest.expected_chunk_size(chunk_index);
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    std::vector<uint8_t> out(want);
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(want));
    if (static_cast<size_t>(in.gcount()) != want) return std::nullopt;
    return out;
}

SnapshotDownloader::SnapshotDownloader(SnapshotDownloaderConfig cfg) : cfg_(std::move(cfg)) {
    if (cfg_.max_concurrent_requests == 0) cfg_.max_concurrent_requests = 1;
    if (cfg_.max_in_flight_per_peer == 0) cfg_.max_in_flight_per_peer = 1;
    if (cfg_.max_memory_bytes == 0) cfg_.max_memory_bytes = kDefaultMaxSnapshotSyncBytes;
    if (!cfg_.trust.has_any_trusted()) {
        state_ = SnapshotDownloadState::Failed;
        error_ = "snapshot sync refused: no trusted snapshot hash configured";
    }
}

SnapshotDownloader::~SnapshotDownloader() = default;

std::vector<uint64_t> SnapshotDownloader::eligible_peers_locked(const Hash& file_sha256) const {
    std::vector<uint64_t> out;
    for (const auto& [peer_id, ad] : peer_ads_) {
        if (blacklisted_peers_.count(peer_id)) continue;
        for (const auto& s : ad.snapshots) {
            if (s.file_sha256 == file_sha256) {
                out.push_back(peer_id);
                break;
            }
        }
    }
    return out;
}

void SnapshotDownloader::blacklist_peer_locked(
    uint64_t peer_id, int points, const std::string& reason,
    std::vector<std::tuple<uint64_t, int, std::string>>& penalties) {
    blacklisted_peers_.insert(peer_id);
    if (cfg_.on_bad_peer && points > 0) {
        penalties.emplace_back(peer_id, points, reason);
    }
    // Requeue any chunks currently assigned to this peer.
    for (auto it = in_flight_.begin(); it != in_flight_.end();) {
        if (it->second.peer_id == peer_id) {
            pending_chunks_.push_front(it->first);
            it = in_flight_.erase(it);
        } else {
            ++it;
        }
    }
    peer_in_flight_.erase(peer_id);
}

void SnapshotDownloader::reset_manifest_locked() {
    manifest_.reset();
    manifest_peer_ = 0;
    manifest_sent_ms_ = 0;
    chunk_done_.clear();
    pending_chunks_.clear();
    in_flight_.clear();
    peer_in_flight_.clear();
    buffer_.clear();
    completed_chunks_ = 0;
}

void SnapshotDownloader::select_target_locked(int64_t now_ms) {
    if (state_ != SnapshotDownloadState::WaitingForPeers) return;
    std::optional<SnapshotAdEntry> best;
    for (const auto& [peer_id, ad] : peer_ads_) {
        if (blacklisted_peers_.count(peer_id)) continue;
        for (const auto& s : ad.snapshots) {
            if (s.file_size == 0 || s.file_size > cfg_.max_memory_bytes) continue;
            if (!cfg_.trust.is_trusted(s.height, s.file_sha256)) continue;
            if (!best || s.height > best->height) {
                best = s;
            }
        }
    }
    if (!best) return;
    target_ = *best;
    state_ = SnapshotDownloadState::FetchingManifest;
    dispatch_manifest_locked(now_ms);
}

void SnapshotDownloader::dispatch_manifest_locked(int64_t now_ms) {
    if (state_ != SnapshotDownloadState::FetchingManifest || !target_) return;
    auto peers = eligible_peers_locked(target_->file_sha256);
    if (peers.empty()) return;
    if (manifest_peer_ != 0 && now_ms - manifest_sent_ms_ < cfg_.manifest_timeout_ms) return;
    uint64_t chosen = peers[rr_peer_cursor_ % peers.size()];
    ++rr_peer_cursor_;
    if (cfg_.send_get_manifest) {
        if (!cfg_.send_get_manifest(chosen, target_->file_sha256)) return;
    }
    manifest_peer_ = chosen;
    manifest_sent_ms_ = now_ms;
}

void SnapshotDownloader::dispatch_chunks_locked(int64_t now_ms) {
    if (state_ != SnapshotDownloadState::FetchingChunks || !manifest_ || !target_) return;
    auto peers = eligible_peers_locked(target_->file_sha256);
    if (peers.empty()) return;

    while (!pending_chunks_.empty() && in_flight_.size() < cfg_.max_concurrent_requests) {
        uint64_t chosen = 0;
        for (size_t i = 0; i < peers.size(); ++i) {
            uint64_t cand = peers[(rr_peer_cursor_ + i) % peers.size()];
            if (peer_in_flight_[cand] < cfg_.max_in_flight_per_peer) {
                chosen = cand;
                rr_peer_cursor_ = (rr_peer_cursor_ + i + 1) % peers.size();
                break;
            }
        }
        if (chosen == 0) break;
        uint32_t idx = pending_chunks_.front();
        pending_chunks_.pop_front();
        in_flight_[idx] = InFlightChunk{chosen, now_ms};
        ++peer_in_flight_[chosen];
        if (cfg_.send_get_chunk) {
            if (!cfg_.send_get_chunk(chosen, target_->file_sha256, idx)) {
                in_flight_.erase(idx);
                if (peer_in_flight_[chosen] > 0) --peer_in_flight_[chosen];
                pending_chunks_.push_front(idx);
                break;
            }
        }
    }
}

void SnapshotDownloader::on_peer_advertisement(uint64_t peer_id, const SnapshotAdvertisement& ad, int64_t now_ms) {
    std::lock_guard lock(mu_);
    if (state_ == SnapshotDownloadState::Completed || state_ == SnapshotDownloadState::Failed) return;
    peer_ads_[peer_id] = ad;
    if (state_ == SnapshotDownloadState::WaitingForPeers) {
        select_target_locked(now_ms);
    } else if (state_ == SnapshotDownloadState::FetchingManifest) {
        dispatch_manifest_locked(now_ms);
    } else if (state_ == SnapshotDownloadState::FetchingChunks) {
        dispatch_chunks_locked(now_ms);
    }
}

void SnapshotDownloader::on_peer_disconnected(uint64_t peer_id) {
    std::lock_guard lock(mu_);
    peer_ads_.erase(peer_id);
    if (manifest_peer_ == peer_id) {
        manifest_peer_ = 0;
        manifest_sent_ms_ = 0;
    }
    for (auto it = in_flight_.begin(); it != in_flight_.end();) {
        if (it->second.peer_id == peer_id) {
            pending_chunks_.push_front(it->first);
            it = in_flight_.erase(it);
        } else {
            ++it;
        }
    }
    peer_in_flight_.erase(peer_id);
}

void SnapshotDownloader::on_manifest(uint64_t peer_id, const SnapshotManifest& manifest, int64_t now_ms) {
    std::vector<std::tuple<uint64_t, int, std::string>> penalties;
    {
        std::lock_guard lock(mu_);
        if (state_ != SnapshotDownloadState::FetchingManifest || !target_) return;
        if (blacklisted_peers_.count(peer_id)) return;
        if (manifest.file_sha256 != target_->file_sha256) return;

        bool valid = true;
        try {
            manifest.validate(cfg_.max_memory_bytes);
            if (manifest.height != target_->height || manifest.file_size != target_->file_size ||
                manifest.chunk_size != target_->chunk_size) {
                valid = false;
            }
            if (target_->manifest_root != Hash{} && manifest.manifest_root() != target_->manifest_root) {
                valid = false;
            }
        } catch (...) {
            valid = false;
        }
        if (!valid) {
            blacklist_peer_locked(peer_id, 50, "invalid snapshot manifest", penalties);
            manifest_peer_ = 0;
            manifest_sent_ms_ = 0;
            dispatch_manifest_locked(now_ms);
        } else {
            manifest_ = manifest;
            manifest_peer_ = peer_id;
            const size_t n = manifest_->chunk_hashes.size();
            chunk_done_.assign(n, false);
            pending_chunks_.clear();
            for (uint32_t i = 0; i < n; ++i) pending_chunks_.push_back(i);
            in_flight_.clear();
            peer_in_flight_.clear();
            completed_chunks_ = 0;

            if (!cfg_.output_path.empty()) {
                std::ofstream out(cfg_.output_path, std::ios::binary | std::ios::trunc);
                if (!out) {
                    state_ = SnapshotDownloadState::Failed;
                    error_ = "cannot create snapshot staging file: " + cfg_.output_path;
                } else {
                    // Pre-size file so chunks can be written at their exact offsets.
                    out.seekp(static_cast<std::streamoff>(manifest_->file_size - 1), std::ios::beg);
                    char zero = 0;
                    out.write(&zero, 1);
                    if (!out) {
                        state_ = SnapshotDownloadState::Failed;
                        error_ = "failed to size snapshot staging file: " + cfg_.output_path;
                    }
                }
            } else {
                buffer_.assign(static_cast<size_t>(manifest_->file_size), 0);
            }

            if (state_ != SnapshotDownloadState::Failed) {
                state_ = SnapshotDownloadState::FetchingChunks;
                dispatch_chunks_locked(now_ms);
            }
        }
    }
    for (const auto& [pid, pts, why] : penalties) cfg_.on_bad_peer(pid, pts, why);
}

void SnapshotDownloader::on_chunk(uint64_t peer_id, const SnapshotChunkResponse& chunk, int64_t now_ms) {
    std::vector<std::tuple<uint64_t, int, std::string>> penalties;
    {
        std::lock_guard lock(mu_);
        if (state_ != SnapshotDownloadState::FetchingChunks || !manifest_ || !target_) return;
        if (blacklisted_peers_.count(peer_id)) return;
        if (chunk.file_sha256 != target_->file_sha256) return;
        if (chunk.chunk_index >= manifest_->chunk_hashes.size()) {
            blacklist_peer_locked(peer_id, 50, "out-of-range snapshot chunk", penalties);
            dispatch_chunks_locked(now_ms);
            goto invoke_penalties;
        }
        if (chunk_done_[chunk.chunk_index]) return;

        // Release in-flight accounting if this peer had the chunk assigned.
        auto it = in_flight_.find(chunk.chunk_index);
        if (it != in_flight_.end() && it->second.peer_id == peer_id) {
            in_flight_.erase(it);
            if (peer_in_flight_[peer_id] > 0) --peer_in_flight_[peer_id];
        }

        uint32_t expected_len = manifest_->expected_chunk_size(chunk.chunk_index);
        Hash actual_hash = sha256(chunk.data);
        if (chunk.data.size() != expected_len || actual_hash != manifest_->chunk_hashes[chunk.chunk_index]) {
            ++rejected_chunks_;
            blacklist_peer_locked(peer_id, 50, "corrupt snapshot chunk", penalties);
            // Make sure this chunk is queued for refetch if not already pending or in-flight.
            if (!chunk_done_[chunk.chunk_index] && !in_flight_.count(chunk.chunk_index)) {
                if (std::find(pending_chunks_.begin(), pending_chunks_.end(), chunk.chunk_index) ==
                    pending_chunks_.end()) {
                    pending_chunks_.push_front(chunk.chunk_index);
                }
            }
            dispatch_chunks_locked(now_ms);
            goto invoke_penalties;
        }

        // Write verified chunk at its exact offset.
        uint64_t offset = static_cast<uint64_t>(chunk.chunk_index) * static_cast<uint64_t>(manifest_->chunk_size);
        if (!cfg_.output_path.empty()) {
            std::fstream out(cfg_.output_path, std::ios::binary | std::ios::in | std::ios::out);
            if (!out) {
                state_ = SnapshotDownloadState::Failed;
                error_ = "cannot write snapshot staging file: " + cfg_.output_path;
                goto invoke_penalties;
            }
            out.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
            out.write(reinterpret_cast<const char*>(chunk.data.data()),
                      static_cast<std::streamsize>(chunk.data.size()));
            if (!out) {
                state_ = SnapshotDownloadState::Failed;
                error_ = "short write to snapshot staging file: " + cfg_.output_path;
                goto invoke_penalties;
            }
        } else {
            std::memcpy(buffer_.data() + offset, chunk.data.data(), chunk.data.size());
        }

        chunk_done_[chunk.chunk_index] = true;
        ++completed_chunks_;
        ++chunks_by_peer_[peer_id];

        // If another peer also had this chunk in flight, drop that slot.
        if (auto dup = in_flight_.find(chunk.chunk_index); dup != in_flight_.end()) {
            if (peer_in_flight_[dup->second.peer_id] > 0) --peer_in_flight_[dup->second.peer_id];
            in_flight_.erase(dup);
        }

        if (completed_chunks_ == manifest_->chunk_hashes.size()) {
            finalize_locked(now_ms);
        } else {
            dispatch_chunks_locked(now_ms);
        }
    }
invoke_penalties:
    for (const auto& [pid, pts, why] : penalties) cfg_.on_bad_peer(pid, pts, why);
}

void SnapshotDownloader::finalize_locked(int64_t now_ms) {
    Hash full_hash{};
    try {
        full_hash = cfg_.output_path.empty() ? sha256(buffer_) : sha256_file(cfg_.output_path);
    } catch (const std::exception& e) {
        state_ = SnapshotDownloadState::Failed;
        error_ = e.what();
        return;
    }
    if (full_hash != target_->file_sha256 || !cfg_.trust.is_trusted(target_->height, full_hash)) {
        // The manifest provider supplied chunk hashes that did not assemble to the trusted file hash.
        uint64_t bad_manifest_peer = manifest_peer_;
        if (bad_manifest_peer != 0) {
            blacklisted_peers_.insert(bad_manifest_peer);
            if (cfg_.on_bad_peer) {
                cfg_.on_bad_peer(bad_manifest_peer, 100, "snapshot full-file hash mismatch");
            }
        }
        reset_manifest_locked();
        if (!eligible_peers_locked(target_->file_sha256).empty()) {
            state_ = SnapshotDownloadState::FetchingManifest;
            dispatch_manifest_locked(now_ms);
        } else {
            state_ = SnapshotDownloadState::Failed;
            error_ = "assembled snapshot SHA-256 did not match trusted hash";
        }
        return;
    }
    state_ = SnapshotDownloadState::Completed;
}

void SnapshotDownloader::tick(int64_t now_ms) {
    std::lock_guard lock(mu_);
    if (state_ == SnapshotDownloadState::Completed || state_ == SnapshotDownloadState::Failed) return;
    if (state_ == SnapshotDownloadState::WaitingForPeers) {
        select_target_locked(now_ms);
        return;
    }
    if (state_ == SnapshotDownloadState::FetchingManifest) {
        if (manifest_peer_ != 0 && now_ms - manifest_sent_ms_ >= cfg_.manifest_timeout_ms) {
            manifest_peer_ = 0;
            manifest_sent_ms_ = 0;
        }
        dispatch_manifest_locked(now_ms);
        return;
    }
    if (state_ == SnapshotDownloadState::FetchingChunks) {
        for (auto it = in_flight_.begin(); it != in_flight_.end();) {
            if (now_ms - it->second.sent_ms >= cfg_.chunk_timeout_ms) {
                if (peer_in_flight_[it->second.peer_id] > 0) --peer_in_flight_[it->second.peer_id];
                pending_chunks_.push_front(it->first);
                it = in_flight_.erase(it);
            } else {
                ++it;
            }
        }
        dispatch_chunks_locked(now_ms);
    }
}

SnapshotDownloadState SnapshotDownloader::state() const {
    std::lock_guard lock(mu_);
    return state_;
}

std::string SnapshotDownloader::error() const {
    std::lock_guard lock(mu_);
    return error_;
}

SnapshotDownloadStats SnapshotDownloader::stats() const {
    std::lock_guard lock(mu_);
    SnapshotDownloadStats s;
    if (target_) {
        s.height = target_->height;
        s.file_sha256 = target_->file_sha256;
        s.file_size = target_->file_size;
    }
    if (manifest_) s.total_chunks = static_cast<uint32_t>(manifest_->chunk_hashes.size());
    s.completed_chunks = completed_chunks_;
    s.rejected_chunks = rejected_chunks_;
    s.chunks_by_peer = chunks_by_peer_;
    s.blacklisted_peers = blacklisted_peers_;
    return s;
}

std::vector<uint8_t> SnapshotDownloader::completed_bytes() const {
    std::lock_guard lock(mu_);
    return buffer_;
}

}  // namespace tachyoncoin
