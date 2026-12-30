#pragma once

#include "tachyoncoin/btc.hpp"
#include "tachyoncoin/dag.hpp"
#include "tachyoncoin/fees.hpp"
#include "tachyoncoin/network.hpp"
#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/stark.hpp"
#include "tachyoncoin/state.hpp"
#include "tachyoncoin/block_cache.hpp"
#include "tachyoncoin/snapshot.hpp"
#include "tachyoncoin/p2p.hpp"
#include "tachyoncoin/snapshot_sync.hpp"
#include "tachyoncoin/store.hpp"

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace tachyoncoin {

struct FeeConfig {
    uint64_t execution_fee = 1;
    uint64_t anchor_vbytes = 202;
    uint64_t sat_per_vb = 50;
    uint64_t spread_txs = 4096;
    FeeSchedule schedule() const { return {execution_fee, anchor_vbytes, sat_per_vb, spread_txs}; }
};

// Mempool admission policy only. Block validation ignores these limits and still
// verifies every STARK proof in full.
struct MempoolPolicy {
    size_t max_stark_proof_bytes = kMaxStarkProofBytes;
    uint32_t stark_verify_global_budget = 32;
    uint32_t stark_verify_peer_budget = 8;
    uint32_t stark_verify_local_reserve = 8;
    uint64_t stark_verify_window_ms = 1000;
};

struct ConsensusConfig {
    uint64_t halving_interval = kHalvingInterval;
    uint64_t initial_subsidy = kInitialSubsidy;
    uint64_t max_supply = kMaxSupplyBase;
    uint64_t retarget_interval = kRetargetInterval;
    uint64_t target_spacing_secs = kTargetSpacingSecs;
    uint64_t fork1_height = kFork1Height;  // per-network: height where H-2/L-3/C-2 rules activate
    uint64_t pq_activation_height = kPqActivationHeight;  // height where ML-DSA-44 (tchq1...) activates
    uint64_t defi_activation_height = kDefiActivationHeight;  // height where TACH.tx.v4 (covenants/tokens/DEX) activates
    uint64_t randomx_activation_height = kRandomXActivationHeight;  // Phase 2: RandomX PoW and fee market
    uint64_t stark_activation_height = kStarkActivationHeight;  // Phase 3: native STARK verifier, rollups, shielded pool
    uint64_t dag_activation_height = kDagActivationHeight;  // Phase 4: GHOSTDAG BlockDAG
    // Security v2 hardening (full-blue-set GHOSTDAG k-cluster, canonical DAG parent lists,
    // 15-minute future timestamp cap). Mainnet activates at 38435 so historical blocks replay cleanly;
    // regtest/unit tests default to 1.
    uint64_t security_v2_activation_height = kMainnetSecurityV2Height;
    // STARK public-input v2 + ML-DSA-44 ctx "TachyonCoin/tx/v6".
    // See kStarkPiMldsaCtxActivationHeight.
    uint64_t stark_pi_mldsa_ctx_activation_height = kStarkPiMldsaCtxActivationHeight;
    uint32_t ghostdag_k = kGhostdagK;
    uint32_t randomx_start_bits = 0;  // 0 = network default (easy on regtest, calibrated on mainnet)
    uint32_t randomx_pow_limit_bits = 0;  // 0 = network default
    std::string randomx_mode = "light";  // light (~256 MB) or fast (~2 GB dataset)
    uint64_t max_block_weight = kMaxBlockWeight;
    uint64_t max_block_bytes = kMaxBlockBytes;
    uint32_t pow_limit_bits = kRegtestPowLimitBits;
    bool mine = false;
    bool force_pow_limit = false;
    EmissionParams emission() const { return {max_supply, initial_subsidy, halving_interval}; }
    PowParams pow() const { return {retarget_interval, target_spacing_secs, pow_limit_bits}; }
};

struct Allocation {
    std::string address;
    uint64_t amount = 0;
};
struct GenesisConfig {
    std::string sequencer, prover, faucet, federation, fee_collector;
    std::vector<Allocation> allocations;
};
struct KeysConfig {
    std::string sequencer_secret, prover_secret, faucet_secret, federation_secret;
};
struct BatchConfig {
    uint64_t max_blocks = 30;
    uint64_t max_txs = 4096;
    uint64_t max_interval_ms = 60000;
};
struct BitcoinConfig {
    bool enable = false;
    bool allow_mainnet = false;
    std::string network, rpc_url, rpc_user, rpc_password, anchor_wallet;
};
struct BridgeConfig {
    bool enable = false;
    uint8_t threshold = 2;
    std::vector<std::string> pubkey_hex;
    std::string redeem_script_hex;
    std::string address;
    std::vector<std::string> sign_wifs;
    uint64_t miner_fee_sats = 10000;
};

struct NodeConfig {
    NetworkKind network = NetworkKind::Regtest;
    std::string chain_id;
    std::string data_dir;
    std::string listen = "127.0.0.1:0";
    std::string p2p_listen;
    bool p2p_enabled = false;
    std::string p2p_encryption = "prefer";  // prefer | require | off
    // Mainnet pauses mining with zero ready peers unless this is set.
    // Testnet and regtest default to allowing isolated mining.
    bool allow_isolated_mining = false;
    bool allow_isolated_mining_set = false;
    // Payment confirmation guidance. Not a consensus rule.
    uint64_t payment_confirmations = 6;
    uint64_t large_payment_confirmations = 16;
    uint64_t large_payment_threshold = 10000 * kDecimals;
    std::vector<std::string> p2p_pins;
    std::vector<std::string> addnode;
    std::vector<std::string> connect_peers;
    std::vector<std::string> dns_seeds;
    std::vector<std::string> seed_nodes;
    std::optional<Pubkey> miner_payout;
    std::string mode = "leader";
    std::string rpc_token;  // M-3: gate admin RPC methods
    std::string peer_url;
    uint64_t slot_ms = 400;
    size_t max_txs_per_slot = 512;
    uint64_t finality_confirmations = 6;
    bool enable_faucet = true;
    uint64_t display_btc_price_usd = 100000;
    uint64_t genesis_timestamp_ms = 0;
    std::optional<std::string> genesis_block_hex;
    GenesisConfig genesis;
    KeysConfig keys;
    FeeConfig fees;
    BatchConfig batch;
    MempoolPolicy mempool;
    ConsensusConfig consensus;
    std::optional<BitcoinConfig> bitcoin;
    std::optional<BridgeConfig> bridge;
    bool is_leader() const;
    uint64_t snapshot_interval = kSnapshotInterval;  // 0 disables automatic v2 file snapshots
    uint64_t snapshot_recent_window = kSnapshotRecentWindow;
    bool snapshot_sync = false;          // fetch trusted snapshot over P2P into an empty data_dir
    std::string snapshot_hash;           // user-supplied trusted snapshot SHA-256 hex
    std::optional<uint64_t> snapshot_height;  // optional height constraint for --snapshot-hash
    bool backfill_history = false;       // optional background backfill of pre-snapshot blocks
    uint32_t snapshot_chunk_size = kSnapshotChunkSize;
    uint64_t snapshot_sync_timeout_ms = 30000;
    uint64_t backfill_interval_ms = 250;
    bool testing_hold_block_sync = false;  // test-only: handshake without downloading blocks
    std::map<uint64_t, Hash> testing_checkpoints;  // test-only: extra checkpoints by height
    static NodeConfig from_toml(const std::string& text);
};

struct HeadView {
    uint64_t height = 0;
    Hash state_root{};
    Hash block_hash{};
    Hash genesis_hash{};
    std::string chain_id;
};
struct BlockSummary {
    uint64_t height = 0;
    Hash hash{};
    uint32_t waves = 0;
    size_t tx_count = 0;
    Hash state_root{};
    Hash parent{};
};
struct SubmitResult {
    Hash tx_hash{};
    uint64_t block_height = 0;
    Hash block_hash{};
    Hash state_root{};
    uint64_t latency_ms = 0;
    Sig preconf_signature{};
    Pubkey sequencer{};
};

Block build_genesis(const NodeConfig& cfg, const Keypair& sequencer);

class Handle {
public:
    Handle() = default;
    ~Handle();
    Handle(Handle&& other) noexcept;
    Handle& operator=(Handle&& other) noexcept;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    std::string rpc_url() const;
    HeadView head() const;
    Account account(const Pubkey& address) const;
    uint64_t min_fee() const;
    FeeSchedule fee_schedule() const;
    uint64_t display_btc_price_usd() const;
    std::tuple<uint64_t, uint64_t, uint64_t> supply() const;
    std::optional<BlockSummary> block_summary(uint64_t height) const;
    Hash admit(Transaction tx);
    // Test-only: admit as a peer or local RPC caller. Returns the admission error, or empty on accept.
    std::string testing_admit(Transaction tx, uint64_t peer, bool local);
    SubmitResult wait_tx(Hash hash, uint64_t timeout_ms);
    SubmitResult submit(Transaction tx);
    SubmitResult faucet(Pubkey to, uint64_t amount);
    void stop();
    State state() const;
    Block tip() const;
    Block genesis() const;
    void testing_force_mine(uint64_t now);
    // "extended" if this block is the new tip, "stored" if it is a lighter side chain.
    std::string testing_accept(Block block);
    Hash tip_work() const;
    Hash work_of(const Hash& block_hash) const;
    Pubkey sequencer_pubkey() const;
    std::string p2p_bound() const;
    void testing_drop_undo(const Hash& block_hash);
    void testing_ignore_peer_txs(bool ignore);
    void testing_hold_block_sync(bool hold);
    void testing_set_mining_sync_stall_ms(int64_t ms);
    uint64_t undo_reorgs_count() const;
    uint64_t fallback_replay_reorgs_count() const;
    Hash export_snapshot(const std::string& output_path) const;
    uint64_t earliest_available_height() const;
    std::vector<PeerInfo> p2p_peers() const;
    void refresh_snapshot_catalog();
    struct MemoryStats {
        size_t all_blocks = 0;
        size_t known_blocks = 0;
        size_t dag_states = 0;
        size_t snapshots = 0;
        size_t undos = 0;
        size_t past_index = 0;
        size_t past_hashes = 0;
        uint64_t rss_kb = 0;
    };
    MemoryStats memory_stats() const;

    struct Shared;
    std::shared_ptr<Shared> shared;
    std::vector<std::thread> threads;
    std::atomic<bool> stopped{false};
};

struct SnapshotExportResult {
    uint64_t height = 0;
    Hash block_hash{};
    Hash state_root{};
    Hash file_sha256{};
    size_t bytes = 0;
};

struct SnapshotImportResult {
    uint64_t height = 0;
    Hash block_hash{};
    Hash state_root{};
    Hash file_sha256{};
    uint64_t base_height = 0;
    size_t bytes = 0;
};

SnapshotExportResult export_snapshot(NodeConfig cfg, const std::string& output_path);
SnapshotImportResult import_snapshot(NodeConfig cfg, const std::string& source);

Handle start(NodeConfig cfg);

nlohmann::json l2_call(const std::string& url, const std::string& method, const nlohmann::json& params);

// Run one JSON-RPC request against a process-lifetime in-memory leader.
// Malformed requests return an error object. This does not wait for inclusion.
std::string handle_rpc_request(std::string_view body);

}  // namespace tachyoncoin
