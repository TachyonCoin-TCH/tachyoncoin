#pragma once

#include "tachyoncoin/network.hpp"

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
// Old nodes ignore commands they do not know, so a v2 node talks to a v1 node using only
// v1 messages (it pushes raw "tx" to v1 peers instead of announcing with "txinv").
inline constexpr uint32_t kP2pProtocolVersion = 2;

enum class TxVerdict {
    Accepted,     // new valid tx, added to the mempool: relay it
    Known,        // already in the mempool or a block: do nothing
    Rejected,     // valid signature but not admissible now (stale nonce, mempool full): do not relay
    Invalid,      // malformed / bad signature / bad fee: do not relay, penalize the sender
    ConflictNew,  // signed double-spend of a pending (sender, nonce): not admitted, relayed once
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
};

struct P2pStats {
    size_t known_addresses = 0;
    size_t banned = 0;
    int inbound = 0;
    int outbound = 0;
    size_t tx_requests_in_flight = 0;
    std::vector<std::string> seeds;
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
    std::function<BlockVerdict(const std::vector<uint8_t>&)> on_block;
    // Validate and admit a raw tx a peer sent. Must set hash_out when the bytes parse.
    std::function<TxVerdict(const std::vector<uint8_t>& raw, uint64_t peer_id, Hash& hash_out)> on_tx;
    std::function<bool(const Hash&)> have_tx;
    std::function<std::optional<std::vector<uint8_t>>(const Hash&)> tx_bytes;
    std::function<void(const Hash&, uint64_t peer_id)> tx_seen;
    // Mempool hashes; bool = submitted to this node directly (rebroadcast more often).
    std::function<std::vector<std::pair<Hash, bool>>()> relay_candidates;
    std::function<Hash()> tip_hash;
    std::function<std::optional<uint64_t>(const Hash&)> block_height;  // height of a block on our best chain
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
    std::vector<PeerInfo> peers() const;
    P2pStats stats() const;
    std::string bound() const;
    void testing_rebroadcast_now();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace tachyoncoin
