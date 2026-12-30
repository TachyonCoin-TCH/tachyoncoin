#pragma once

#include "tachyoncoin/network.hpp"
#include "tachyoncoin/p2p_crypto.hpp"
#include "tachyoncoin/snapshot_sync.hpp"
#include "tachyoncoin/types.hpp"

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace tachyoncoin {

// P2P protocol versions (relay layer only; consensus never depends on these).
//   1 = original: version/verack, getblocks/inv/getdata/block, getaddr/addr, raw "tx" push.
//   2 = adds "hello2" (node nonce + listening port), "txinv"/"gettx" announcements.
//   3 = persistent sessions with ping/pong, compact blocks (cmpctblock/getblocktxn/blocktxn),
//       and DAG-tip inventory. Old nodes ignore commands they do not know, so a v3 node talks
//       to a v1/v2 node using only the messages that peer understands.
//   4 = optional hybrid X25519+ML-KEM-768 session encryption. The version payload keeps the
//       genesis hash last so v3 nodes still accept it. Encryption is negotiated after version.
inline constexpr uint32_t kP2pProtocolVersion = 4;

enum class TxVerdict {
    Accepted,     // new valid tx, added to the mempool: relay it
    Known,        // already in the mempool or a block: do nothing
    Rejected,     // valid signature but not admissible now (stale nonce, mempool full): do not relay
    Invalid,      // malformed / bad signature / bad fee: do not relay, penalize the sender
    ConflictNew,  // signed double-spend of a pending (sender, nonce): not admitted, relayed once
    Deferred,     // mempool STARK budget exhausted: do not relay, do not mark bad, do not penalize
};
// BadBody: the txs do not match the header (mutated or wrong merkle root). Penalize the sender, but the
// block hash is NOT marked invalid, because the genuine block has the same hash.
enum class BlockVerdict { Ok, Orphan, Invalid, BadBody };

struct PeerInfo {
    uint64_t id = 0;
    std::string addr;
    bool inbound = false;
    uint32_t version = 0;
    bool ready = false;
    uint16_t listen_port = 0;
    int ban_score = 0;
    uint64_t connected_ms = 0;
    uint64_t txs_received = 0;
    uint64_t blocks_received = 0;
    uint64_t height = 0;  // best estimate of the peer's chain height (from its version message); RPC info only
    bool encrypted = false;
    std::string session_id;     // hex of the handshake transcript KDF output; empty if plaintext
    std::string peer_identity;  // hex Ed25519 identity advertised in a v4 version message
    uint64_t earliest_height = 0;  // lowest block height this peer serves (0 = full archive)
    std::vector<SnapshotAdEntry> snapshots;  // snapshots advertised by this peer
};

// Select up to max_select candidate IPv4 addresses while capping non-loopback
// outbound peers to at most max_per_slash16 per /16 subnet and preferring new /16s.
inline constexpr int kMaxOutboundPerSlash16 = 2;
std::vector<std::string> select_diverse_outbound_ips(const std::vector<std::string>& existing_outbound_ips,
                                                     const std::vector<std::string>& candidate_ips,
                                                     size_t max_select,
                                                     int max_per_slash16 = kMaxOutboundPerSlash16);

// Lower median of ready peer heights. A single outlier cannot raise the estimate,
// so one forked or lying peer cannot pause mining for a node that is otherwise caught up.
inline std::optional<uint64_t> median_ready_peer_height(const std::vector<PeerInfo>& peers) {
    std::vector<uint64_t> heights;
    heights.reserve(peers.size());
    for (const auto& p : peers) {
        if (p.ready) heights.push_back(p.height);
    }
    if (heights.empty()) return std::nullopt;
    std::sort(heights.begin(), heights.end());
    return heights[(heights.size() - 1) / 2];
}

struct P2pStats {
    size_t known_addresses = 0;
    size_t banned = 0;
    int inbound = 0;
    int outbound = 0;
    size_t tx_requests_in_flight = 0;
    std::vector<std::string> seeds;
    size_t persistent_peers = 0;
    uint64_t compact_blocks_sent = 0;
    uint64_t compact_blocks_received = 0;
    uint64_t mempool_hit_count = 0;
    uint64_t missing_tx_recoveries = 0;
    size_t orphan_pool = 0;
    size_t parent_asks = 0;
};

struct P2pConfig {
    std::array<uint8_t, 4> magic{};
    std::string bind_host = "127.0.0.1";
    uint16_t bind_port = 0;
    Hash genesis{};
    uint16_t default_port = 0;
    std::vector<std::string> addnode;
    std::vector<std::string> connect;
    std::vector<std::string> dns_seeds;   // hostnames (optionally host:port); every A record becomes a candidate
    std::vector<std::string> seed_nodes;  // host:port, always kept connected with backoff
    std::string peers_file;               // persisted address book; empty = memory only
    size_t target_outbound = 8;
    uint64_t max_reorg_depth = 100;
    std::function<uint64_t()> height;
    std::function<std::vector<Hash>(uint64_t have_height)> hashes_after;
    std::function<std::optional<std::vector<uint8_t>>(const Hash&)> block_bytes;
    std::function<bool(const Hash&)> have_block;  // optional; falls back to block_bytes when unset
    std::function<BlockVerdict(const std::vector<uint8_t>&)> on_block;
    // Optional unlocked PoW pre-verification run on worker threads during IBD.
    std::function<void(const std::vector<uint8_t>&)> preverify_block;
    // Validate and admit a raw tx a peer sent. Must set hash_out when the bytes parse.
    std::function<TxVerdict(const std::vector<uint8_t>& raw, uint64_t peer_id, Hash& hash_out)> on_tx;
    std::function<bool(const Hash&)> have_tx;
    std::function<std::optional<std::vector<uint8_t>>(const Hash&)> tx_bytes;
    std::function<void(const Hash&, uint64_t peer_id)> tx_seen;
    // Mempool hashes; bool = submitted to this node directly (rebroadcast more often).
    std::function<std::vector<std::pair<Hash, bool>>()> relay_candidates;
    std::function<Hash()> tip_hash;
    std::function<std::optional<uint64_t>(const Hash&)> block_height;  // height of a block on our best chain
    std::function<std::vector<Hash>()> dag_tips;
    std::function<std::vector<Transaction>()> mempool_txs;
    P2pEncryptionMode encryption = P2pEncryptionMode::Prefer;
    std::string identity_file;            // 32-byte seed; created if missing
    std::vector<std::string> identity_pins;  // hex identity, or host:port=hex
    // Phase 3 snapshot sync & history backfill callbacks (optional; backward-compatible).
    std::function<SnapshotAdvertisement()> snapshot_advertisement;
    std::function<std::optional<SnapshotManifest>(const Hash&)> snapshot_manifest;
    std::function<std::optional<std::vector<uint8_t>>(const Hash&, uint32_t)> snapshot_chunk;
    std::function<void(uint64_t peer_id, const SnapshotAdvertisement&)> on_snapshot_ad;
    std::function<void(uint64_t peer_id, const SnapshotManifest&)> on_snapshot_manifest;
    std::function<void(uint64_t peer_id, const SnapshotChunkResponse&)> on_snapshot_chunk;
    std::function<void(uint64_t peer_id)> on_peer_disconnected;
    std::function<bool(const std::vector<uint8_t>& raw)> on_backfill_block;
};

class P2pNode {
public:
    explicit P2pNode(P2pConfig cfg);
    ~P2pNode();
    P2pNode(const P2pNode&) = delete;
    P2pNode& operator=(const P2pNode&) = delete;
    void start();
    void stop();
    // Queue an accepted tx for announcement to every peer except from_peer (0 = local).
    // Never blocks on the network, so it is safe to call while holding the node lock.
    void announce_tx(const Hash& hash, uint64_t from_peer = 0);
    void announce_block(const Hash& hash);
    std::vector<PeerInfo> peers() const;
    P2pStats stats() const;
    std::string bound() const;
    void testing_rebroadcast_now();
    // Test-only: finish the handshake and advertise height, but do not download blocks.
    void testing_hold_block_sync(bool hold);
    void broadcast_snapshot_advertisement();
    bool send_get_snapshot_manifest(uint64_t peer_id, const Hash& file_sha256);
    bool send_get_snapshot_chunk(uint64_t peer_id, const Hash& file_sha256, uint32_t chunk_index);
    void penalize_peer(uint64_t peer_id, int points, const std::string& reason);
    // Request a historical block by hash from a ready peer whose earliest_height <= target_height.
    bool request_backfill_block(uint64_t target_height, const Hash& hash);
    bool is_ibd_active() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace tachyoncoin
