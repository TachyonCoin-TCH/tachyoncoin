#include "tachyoncoin/node.hpp"
#include "tachyoncoin/fees.hpp"
#include "tachyoncoin/hashstats.hpp"
#include "tachyoncoin/netcompat.hpp"
#include "tachyoncoin/p2p.hpp"
#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/snapshot.hpp"
#include "tachyoncoin/undo.hpp"

#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_set>
#include <vector>
#include <cctype>

namespace tachyoncoin {
namespace detail {
static constexpr size_t kMaxMempool = 10000;  // bound the mempool (M-1)
static constexpr uint64_t kMempoolExpiryMs = 72ULL * 3600 * 1000;  // unmined txs are dropped after 72 h
static constexpr size_t kMaxSeenTxs = 50000;       // soft-receipt tracking entries
static constexpr size_t kMaxSeenPeers = 64;        // distinct peers remembered per tx
static constexpr size_t kMaxConflictSlots = 2000;  // (sender, nonce) slots with competing txs
static constexpr size_t kMaxPerConflictSlot = 4;

enum class AdmitCode { Accepted, Known, Rejected, Invalid, ConflictNew, ConflictKnown, Deferred };
struct AdmitResult {
    AdmitCode code = AdmitCode::Invalid;
    Hash hash{};
    std::string error;
};
// Relay-only bookkeeping for soft receipts. None of it touches consensus.
struct TxSeen {
    uint64_t first_seen_ms = 0;
    std::set<uint64_t> peers;
    bool local = false;
};

std::string trim(std::string s) {
    auto a = s.find_first_not_of(" \t\r");
    if (a == std::string::npos) return "";
    auto b = s.find_last_not_of(" \t\r");
    return s.substr(a, b - a + 1);
}

std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') return s.substr(1, s.size() - 2);
    return s;
}

uint64_t parse_u64(const std::string& s, uint64_t fallback) {
    if (s.empty()) return fallback;
    try {
        return std::stoull(s);
    } catch (...) {
        return fallback;
    }
}

struct MempoolTx {
    Transaction tx;
    uint64_t received_ms = 0;
};
struct Receipt {
    Hash tx_hash{};
    uint64_t block_height = 0;
    Hash block_hash{};
    Hash state_root{};
    uint64_t latency_ms = 0;
    std::optional<Sig> preconf;
};
struct Withdrawal {
    Hash tx_hash{};
    uint64_t amount = 0;
    std::string btc_address;
    uint64_t height = 0;
    std::optional<std::string> payout_txid;
    std::optional<std::string> error;
};
struct LiveBatch {
    BatchHeader header;
    Hash batch_hash{};
    Proof proof;
    std::optional<std::string> anchor_txid;
    uint64_t anchor_sent_ms = 0;
    Finality finality = Finality::Proven;
    int64_t confirmations = 0;
    std::vector<std::string> history;
};
struct PayoutJob {
    Hash tx_hash{};
    std::string btc_address;
    uint64_t amount = 0;
    std::vector<BridgeUtxo> inputs;
};
struct AnchorJob {
    uint64_t number = 0;
    std::array<uint8_t, 80> payload{};
};

nlohmann::json batch_json(const LiveBatch& b) {
    nlohmann::json j;
    j["chain_id"] = b.header.chain_id;
    j["number"] = b.header.number;
    j["first_height"] = b.header.first_height;
    j["last_height"] = b.header.last_height;
    j["prev_root"] = hex_encode(b.header.prev_root);
    j["new_root"] = hex_encode(b.header.new_root);
    j["tx_root"] = hex_encode(b.header.tx_root);
    j["da_commitment"] = hex_encode(b.header.da_commitment);
    j["batch_hash"] = hex_encode(b.batch_hash);
    j["proof_pubkey"] = hex_encode(b.proof.prover_pubkey);
    j["proof_sig"] = hex_encode(b.proof.signature.data(), 64);
    if (b.anchor_txid) j["anchor_txid"] = *b.anchor_txid;
    else j["anchor_txid"] = nullptr;
    j["anchor_sent_ms"] = b.anchor_sent_ms;
    j["finality"] = finality_str(b.finality);
    j["confirmations"] = b.confirmations;
    j["history"] = b.history;
    return j;
}

LiveBatch batch_from_json(const nlohmann::json& j) {
    LiveBatch b;
    b.header.chain_id = j.value("chain_id", "");
    b.header.number = j.value("number", 0);
    b.header.first_height = j.value("first_height", 0);
    b.header.last_height = j.value("last_height", 0);
    b.header.prev_root = parse_hash(j.value("prev_root", ""));
    b.header.new_root = parse_hash(j.value("new_root", ""));
    b.header.tx_root = parse_hash(j.value("tx_root", ""));
    b.header.da_commitment = parse_hash(j.value("da_commitment", ""));
    b.batch_hash = parse_hash(j.value("batch_hash", ""));
    b.proof.prover_pubkey = parse_hash(j.value("proof_pubkey", ""));
    auto sig = hex_decode(j.value("proof_sig", ""));
    if (sig.size() != 64) throw Error("bad proof signature length");
    std::memcpy(b.proof.signature.data(), sig.data(), 64);
    if (j.contains("anchor_txid") && j["anchor_txid"].is_string()) b.anchor_txid = j["anchor_txid"].get<std::string>();
    b.anchor_sent_ms = j.value("anchor_sent_ms", 0);
    b.finality = finality_from(j.value("finality", "soft"));
    b.confirmations = j.value("confirmations", 0);
    if (j.contains("history")) b.history = j["history"].get<std::vector<std::string>>();
    return b;
}

struct ParsedGenesis {
    Pubkey sequencer{}, prover{}, faucet{}, federation{}, fee_collector{};
    std::vector<std::pair<Pubkey, uint64_t>> allocations;
};

Pubkey parse_account(const std::string& s) {
    if (s.rfind("tch1", 0) == 0 || s.rfind("ttch1", 0) == 0 || s.rfind("rtch1", 0) == 0 ||
        s.rfind("tchq1", 0) == 0 || s.rfind("ttchq1", 0) == 0 || s.rfind("rtchq1", 0) == 0) {
        return decode_address(s);
    }
    return parse_hash(s);
}

ParsedGenesis parse_genesis(const GenesisConfig& g) {
    ParsedGenesis p;
    p.sequencer = parse_account(g.sequencer);
    p.prover = parse_account(g.prover);
    p.faucet = parse_account(g.faucet);
    p.federation = parse_account(g.federation);
    p.fee_collector = parse_account(g.fee_collector);
    for (const auto& a : g.allocations) p.allocations.emplace_back(parse_account(a.address), a.amount);
    return p;
}

std::optional<Keypair> optional_key(const std::string& hex) {
    if (trim(hex).empty()) return std::nullopt;
    return Keypair::from_secret_hex(hex);
}

void mine_block(Block& block) {
    auto pre = block.pow_preimage();
    auto nonce = mine_nonce(pre.data(), pre.size(), block.bits);
    if (!nonce) throw Error("no nonce satisfied the proof-of-work target");
    block.nonce = *nonce;
    if (!block.meets_pow()) throw Error("mined header does not meet the target");
}

void mine_block_randomx(Block& block, const Hash& seed) {
    auto pre = block.pow_preimage();
    randomx_prepare_fast(seed);
    auto nonce = mine_nonce_randomx(pre.data(), pre.size(), block.bits, seed);
    if (!nonce) throw Error("no nonce satisfied the RandomX proof-of-work target");
    block.nonce = *nonce;
    pre = block.pow_preimage();
    if (!randomx_header_meets(seed, pre.data(), pre.size(), block.bits))
        throw Error("mined RandomX header does not meet the target");
}

std::pair<State, uint64_t> genesis_state(const ParsedGenesis& parsed, const Pubkey& miner, const EmissionParams& emission) {
    State state = State::apply_genesis(parsed.allocations);
    uint64_t coinbase = subsidy_coinbase(state, 0, 0, emission);
    state = apply_coinbase(std::move(state), miner, coinbase, 0, 0, emission);
    return {state, coinbase};
}

class Node {
public:
    NodeConfig cfg;
    ParsedGenesis parsed;
    std::optional<Keypair> sequencer, faucet, federation, prover_key;
    uint64_t min_fee = 0;
    Store store;
    BlobStore da;
    State state;
    SelectedChainCache blocks;
    std::map<Hash, uint64_t> by_hash;
    BlockBodyCache all_blocks;
    std::map<Hash, Hash> work;
    std::map<Hash, GhostdagData> ghostdag;
    mutable std::map<Hash, State> dag_states;
    std::set<Hash> dag_tips;
    std::set<Hash> checkpoint_rejected;  // blocks whose selected chain misses a post-DAG checkpoint
    Hash virtual_tip{};
    Hash genesis_hash{};
    std::vector<MempoolTx> mempool;
    std::set<Hash> included;
    std::map<Hash, std::string> rejections;
    std::map<Hash, Receipt> receipts;
    mutable std::map<uint64_t, State> snapshots;
    std::vector<LiveBatch> batches;
    std::map<Hash, Withdrawal> withdrawals;
    std::set<Hash> inflight_payouts;
    std::optional<uint64_t> anchor_inflight;
    std::vector<BridgeUtxo> utxos;
    std::optional<uint64_t> last_slot;
    uint64_t last_seal_ms = 0;
    bool bridge_paused = false;
    std::optional<std::string> pause_reason;
    std::optional<std::string> sync_halted;
    std::optional<std::string> btc_fatal;
    // Soft-receipt tracking (relay layer only).
    std::map<Hash, TxSeen> seen_txs;
    std::map<std::pair<Pubkey, uint64_t>, std::set<Hash>> nonce_slots;
    std::deque<std::pair<Pubkey, uint64_t>> slot_order;
    std::map<Hash, std::pair<Pubkey, uint64_t>> conflicted;
    static constexpr size_t kMaxConflictTxs = 10000;
    std::map<Hash, Transaction> conflict_txs;  // signed competing txs we did not admit (served to peers once)
    Hash last_pruned_tip{};
    uint64_t last_prune_ms = 0;
    // Next-block STARK/ML-DSA rule version last applied to the mempool. Empty until the first re-check.
    std::optional<bool> last_mempool_rules_v3;
    mutable std::map<Hash, BlockUndo> undos;
    uint64_t undo_reorgs_count = 0;
    uint64_t fallback_replay_reorgs_count = 0;
    // Local DB replay already accepted these blocks. Linkage, bits, and state
    // roots are still checked; RandomX hashing is skipped for trusted headers.
    // Network blocks always take the hash check, off the node lock.
    bool replaying_local = false;
    bool persist_accept = true;
    uint64_t restored_snapshot_height = 0;
    bool snapshot_imported = false;
    uint64_t snapshot_base_height = 0;
    uint64_t snapshot_import_height = 0;
    bool snapshot_has_rx_seed = false;
    uint64_t snapshot_rx_seed_height = 0;
    Hash snapshot_rx_seed_hash{};
    std::set<Hash> snapshot_past_txs;
    std::optional<SnapshotBaseMeta> loaded_snapshot_meta;
    std::atomic<uint64_t> backfill_floor{0};
    std::function<void()> on_auto_snapshot_written;
    uint64_t earliest_available_height() const { return snapshot_imported ? backfill_floor.load() : 0; }
    Hash backfill_parent_hash(const Block& b) const {
        Hash bh = b.hash();
        if (auto git = ghostdag.find(bh); git != ghostdag.end() && git->second.selected_parent != Hash{}) {
            return git->second.selected_parent;
        }
        if (!b.parent_hashes.empty()) return b.parent_hashes.front();
        return b.parent;
    }
    std::optional<std::pair<uint64_t, Hash>> next_backfill_target() const {
        if (!snapshot_imported || backfill_floor <= 1) return std::nullopt;
        auto it = blocks.find(backfill_floor);
        if (it == blocks.end()) return std::nullopt;
        Hash ph = backfill_parent_hash(it->second);
        if (ph == Hash{}) return std::nullopt;
        return std::make_pair(backfill_floor - 1, ph);
    }
    bool accept_backfill_block(const Block& block) {
        if (!snapshot_imported || backfill_floor <= 1) return false;
        auto it = blocks.find(backfill_floor);
        if (it == blocks.end()) return false;
        if (block.height != backfill_floor - 1) return false;
        Hash h = block.hash();
        if (h != backfill_parent_hash(it->second)) return false;
        if (block.height == 1 && backfill_parent_hash(block) != genesis_hash) return false;
        std::vector<Hash> tx_hashes;
        tx_hashes.reserve(block.txs.size());
        for (const auto& tx : block.txs) tx_hashes.push_back(tx.hash());
        Hash expect_root = dag_active(block.height) ? dag_tx_root(block, tx_hashes)
                         : (block.height >= cfg.consensus.fork1_height ? fork1_tx_root(block, tx_hashes)
                                                                       : merkle_root(tx_hashes));
        if (block.tx_root != expect_root) return false;
        auto raw = block.to_bytes();
        store.put_block(block.height, raw);
        store.put_dag_block(h, raw);
        blocks[block.height] = block;
        all_blocks[h] = block;
        by_hash[h] = block.height;
        backfill_floor = (block.height <= 1) ? 0 : block.height;
        store.put_backfill_floor(backfill_floor);
        return true;
    }
    mutable std::map<Hash, std::shared_ptr<std::set<Hash>>> past_index;
    mutable std::map<Hash, std::shared_ptr<std::set<Hash>>> past_tx_index;
    struct FeeCursor {
        uint64_t floor = kBaseMinFee;
        std::vector<uint64_t> window;
    };
    mutable std::map<Hash, FeeCursor> fee_cursors;
    // Lower-median ready-peer height, or nullopt when no peer is ready. Used only to pause mining
    // while this node is still catching up; consensus never reads it.
    std::function<std::optional<uint64_t>()> network_peer_height;
    static constexpr uint64_t kMiningSyncTolerance = 2;
    static constexpr int64_t kMiningSyncStallMs = 120000;
    int64_t mining_sync_stall_ms = kMiningSyncStallMs;
    // Clock starts when this node first observes that ready peers are ahead. Only a
    // peer-delivered block that advances the tip refreshes it. Local/pool blocks must
    // not, or a forked peer can re-pause mining after every submitted template.
    int64_t mining_behind_since_ms = 0;
    int64_t last_p2p_sync_progress_ms = 0;
    int64_t mining_stall_latched_at_ms = 0;
    bool mining_sync_stall_latched = false;
    // Mempool-only STARK verification budget. Reset every window. Consensus never reads it.
    uint64_t stark_budget_window_start_ms = 0;
    uint32_t stark_budget_global_used = 0;
    uint32_t stark_budget_local_used = 0;
    std::map<uint64_t, uint32_t> stark_budget_peer_used;

    explicit Node(NodeConfig c)
        : cfg(std::move(c)),
          parsed(parse_genesis(cfg.genesis)),
          store(cfg.data_dir + "/chain.leveldb"),
          da(cfg.data_dir + "/da") {
        sequencer = optional_key(cfg.keys.sequencer_secret);
        prover_key = optional_key(cfg.keys.prover_secret);
        faucet = optional_key(cfg.keys.faucet_secret);
        federation = optional_key(cfg.keys.federation_secret);
        if (sequencer && sequencer->public_key != parsed.sequencer) throw Error("sequencer secret does not match genesis");
        if (prover_key && prover_key->public_key != parsed.prover) throw Error("prover secret does not match genesis");
        if (cfg.is_leader() && !sequencer) throw Error("leader requires keys.sequencer_secret");
        if (cfg.is_leader() && !prover_key) throw Error("leader requires keys.prover_secret");
        min_fee = quote_fee(cfg.fees.schedule(), cfg.display_btc_price_usd).total_sats;
        if (min_fee == 0) throw Error("fee schedule quoted a zero minimum fee");
        // Honor randomx_mode even when mine=false so tachyoncoin_generate can use
        // the fast dataset. Validation always stays on the light cache, and the
        // 2 GB dataset is allocated only when mining actually starts.
        randomx_set_mode(randomx_mode_from_name(cfg.consensus.randomx_mode));
        all_blocks.bind(&store);
        blocks.bind(&store);
        Block genesis = load_genesis();
        verify_genesis(genesis);
        bootstrap(std::move(genesis));
        last_seal_ms = now_ms();
    }

    Block load_genesis() {
        if (cfg.network == NetworkKind::Mainnet && (!cfg.genesis_block_hex || cfg.genesis_block_hex->empty())) {
            auto raw = mainnet_genesis_bytes();
            if (!raw) throw Error("mainnet genesis block is not installed");
            return Block::from_bytes(*raw);
        }
        if (cfg.genesis_block_hex && !cfg.genesis_block_hex->empty()) {
            return Block::from_bytes(hex_decode(*cfg.genesis_block_hex));
        }
        if (!sequencer) throw Error("genesis_block_hex is required when the sequencer secret is not configured");
        return build_genesis(cfg, *sequencer);
    }

    void verify_genesis(const Block& block) const {
        if (block.height != 0 || !block.txs.empty()) throw Error("bad genesis block");
        if (block.chain_id != cfg.chain_id || block.parent != Hash{}) throw Error("genesis parent or chain mismatch");
        if (!block.meets_pow()) throw Error("genesis proof of work is not valid");
        if (auto expect = checkpoint_hash(cfg.network, 0)) {
            if (block.hash() != *expect) throw Error("genesis does not match the checkpoint");
        }
        if (cfg.network == NetworkKind::Mainnet) {
            if (block.coinbase != 0) throw Error("mainnet genesis coinbase must be zero");
            if (block.coinbase_message != kMainnetGenesisMessage) throw Error("genesis message mismatch");
            block.verify_signature(block.miner);
            State st = apply_coinbase(State{}, block.miner, 0, 0, 0, cfg.consensus.emission());
            if (st.tch_minted != 0 || st.root() != block.state_root) throw Error("genesis coinbase or root mismatch");
            return;
        }
        block.verify_signature(parsed.sequencer);
        auto [st, coinbase] = genesis_state(parsed, block.miner, cfg.consensus.emission());
        if (block.coinbase != coinbase || st.root() != block.state_root) throw Error("genesis coinbase or root mismatch");
    }

    bool stored_block_matches(uint64_t height, const Hash& expect) const {
        auto raw = store.get_block(height);
        if (!raw) return false;
        try {
            return Block::from_bytes(*raw).hash() == expect;
        } catch (...) {
            return false;
        }
    }

    // Persist every selected-chain height that is new or was rewritten by a DAG
    // extension/reorg. commit_block() of the tip alone leaves holes when the
    // virtual tip jumps more than one height, and leaves stale bodies when a
    // reorg switches branches above the fork point.
    void persist_selected_chain_index(const std::vector<Hash>& drop_mempool = {}) {
        if (blocks.empty()) return;
        const uint64_t new_tip = tip().height;
        auto stored_tip = store.tip();
        const uint64_t old_tip = stored_tip.value_or(0);

        auto matches = [&](uint64_t h) {
            auto it = blocks.find(h);
            if (it == blocks.end()) return false;
            return stored_block_matches(h, it->second.hash());
        };

        const uint64_t floor_h = snapshot_imported ? snapshot_base_height : 0;
        uint64_t start = floor_h;
        if (matches(0)) {
            uint64_t h = stored_tip ? std::min(old_tip, new_tip) : floor_h;
            while (h > floor_h && !matches(h)) --h;
            start = matches(h) ? h + 1 : floor_h;
        }

        std::vector<std::pair<uint64_t, std::vector<uint8_t>>> puts;
        for (uint64_t h = start; h <= new_tip; ++h) {
            auto it = blocks.find(h);
            if (it == blocks.end()) throw Error("selected chain is missing a block");
            if (!matches(h)) puts.emplace_back(h, it->second.to_bytes());
        }
        std::vector<uint64_t> deletes;
        if (stored_tip && old_tip > new_tip) {
            for (uint64_t h = new_tip + 1; h <= old_tip; ++h) deletes.push_back(h);
        }
        if (puts.empty() && deletes.empty() && stored_tip && old_tip == new_tip && drop_mempool.empty()) return;
        store.commit_chain_index(new_tip, puts, deletes, drop_mempool);
    }

    // Rebuild b:<height> from stored DAG bodies when the height index has holes
    // or stale selected-chain entries. Clean databases skip reconstruction.
    void repair_selected_chain_height_index(const Block& genesis) {
        auto stored_tip = store.tip();
        if (!stored_tip) return;
        auto genesis_bytes = store.get_block(0);
        if (!genesis_bytes) throw Error("missing block in the database");
        Block stored_genesis = Block::from_bytes(*genesis_bytes);
        if (stored_genesis.hash() != genesis.hash()) throw Error("database genesis does not match this config");

        const uint64_t start_h = snapshot_imported ? std::max<uint64_t>(1, snapshot_base_height) : 1;
        bool missing = false;
        bool inconsistent = false;
        for (uint64_t h = start_h; h <= *stored_tip; ++h) {
            auto raw = store.get_block(h);
            if (!raw) {
                missing = true;
                break;
            }
            try {
                Block loaded = Block::from_bytes(*raw);
                if (loaded.height != h) inconsistent = true;
            } catch (...) {
                inconsistent = true;
            }
        }
        if (!missing && !inconsistent) return;
        if (snapshot_imported) {
            throw Error("snapshot-imported database is missing or has corrupt blocks in its retained window");
        }

        std::map<Hash, Block> dag;
        dag[stored_genesis.hash()] = stored_genesis;
        auto ingest = [&](const std::vector<uint8_t>& bytes) {
            try {
                Block b = Block::from_bytes(bytes);
                dag[b.hash()] = std::move(b);
            } catch (...) {
            }
        };
        for (uint64_t h = 1; h <= *stored_tip; ++h) {
            if (auto raw = store.get_block(h)) ingest(*raw);
        }
        for (const auto& [hash, bytes] : store.dag_blocks()) {
            (void)hash;
            ingest(bytes);
        }

        auto parents_of = [](const Block& block) {
            if (!block.parent_hashes.empty()) return block.parent_hashes;
            if (block.parent != Hash{}) return std::vector<Hash>{block.parent};
            return std::vector<Hash>{};
        };

        std::map<Hash, GhostdagData> gd;
        GhostdagData genesis_gd;
        genesis_gd.blue_score = 0;
        genesis_gd.blue_work = Hash{};
        genesis_gd.is_blue = true;
        gd[stored_genesis.hash()] = genesis_gd;

        DagView view;
        view.block = [&](const Hash& h) -> std::optional<DagBlockRef> {
            auto it = dag.find(h);
            if (it == dag.end()) return std::nullopt;
            DagBlockRef ref;
            ref.hash = h;
            ref.bits = it->second.bits;
            ref.timestamp_ms = it->second.timestamp_ms;
            ref.height = it->second.height;
            ref.parents = parents_of(it->second);
            return ref;
        };
        view.ghostdag = [&](const Hash& h) -> std::optional<GhostdagData> {
            auto it = gd.find(h);
            if (it == gd.end()) return std::nullopt;
            return it->second;
        };

        std::set<Hash> pending;
        for (const auto& [hash, block] : dag) {
            (void)block;
            if (hash != stored_genesis.hash()) pending.insert(hash);
        }
        bool progress = true;
        while (progress && !pending.empty()) {
            progress = false;
            for (auto it = pending.begin(); it != pending.end();) {
                const Block& block = dag.at(*it);
                auto parents = parents_of(block);
                bool ready = !parents.empty();
                for (const auto& p : parents) {
                    if (!dag.count(p) || !gd.count(p)) ready = false;
                }
                if (!ready) {
                    ++it;
                    continue;
                }
                Hash hash = *it;
                bool loaded_record = false;
                if (auto raw = store.get_ghostdag(hash)) {
                    try {
                        GhostdagData rec = GhostdagData::from_bytes(*raw);
                        bool parent_ok = rec.selected_parent == Hash{};
                        for (const auto& p : parents)
                            if (p == rec.selected_parent) parent_ok = true;
                        if (parent_ok) {
                            gd[hash] = std::move(rec);
                            loaded_record = true;
                        }
                    } catch (...) {
                    }
                }
                if (!loaded_record) {
                    try {
                        gd[hash] = ghostdag_run(view, parents, cfg.consensus.ghostdag_k);
                    } catch (...) {
                        ++it;
                        continue;
                    }
                }
                it = pending.erase(it);
                progress = true;
            }
        }

        std::set<Hash> tips;
        for (const auto& t : store.dag_tips())
            if (dag.count(t) && gd.count(t)) tips.insert(t);
        if (tips.empty()) {
            std::set<Hash> referenced;
            for (const auto& [hash, block] : dag) {
                (void)hash;
                for (const auto& p : parents_of(block)) referenced.insert(p);
            }
            for (const auto& [hash, block] : dag) {
                (void)block;
                if (!referenced.count(hash) && gd.count(hash)) tips.insert(hash);
            }
        }
        if (tips.empty()) throw Error("missing block in the database");

        Hash best{};
        Hash best_work{};
        bool have = false;
        for (const auto& t : tips) {
            Hash w = gd[t].blue_work;
            w = add_work(w, block_work(dag[t].bits));
            if (!have || w > best_work || (w == best_work && t < best)) {
                best = t;
                best_work = w;
                have = true;
            }
        }

        std::map<uint64_t, Block> selected;
        Hash cursor = best;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            auto it = dag.find(cursor);
            if (it == dag.end()) throw Error("missing block in the database");
            selected[it->second.height] = it->second;
            auto git = gd.find(cursor);
            if (git != gd.end() && git->second.selected_parent != Hash{}) cursor = git->second.selected_parent;
            else if (it->second.parent != Hash{}) cursor = it->second.parent;
            else break;
        }
        if (!selected.count(0) || selected[0].hash() != genesis.hash()) throw Error("missing block in the database");
        const uint64_t chain_tip = selected.rbegin()->first;
        for (uint64_t h = 0; h <= chain_tip; ++h) {
            if (!selected.count(h)) throw Error("missing block in the database");
        }

        std::vector<std::pair<uint64_t, std::vector<uint8_t>>> puts;
        for (uint64_t h = 0; h <= chain_tip; ++h) {
            if (!stored_block_matches(h, selected[h].hash())) puts.emplace_back(h, selected[h].to_bytes());
        }
        std::vector<uint64_t> deletes;
        if (*stored_tip > chain_tip) {
            for (uint64_t h = chain_tip + 1; h <= *stored_tip; ++h) deletes.push_back(h);
        }
        if (puts.empty() && deletes.empty() && *stored_tip == chain_tip) {
            if (missing) throw Error("missing block in the database");
            return;
        }
        store.commit_chain_index(chain_tip, puts, deletes, {});
        log_line("warn", "bootstrap: repaired selected-chain height index from DAG blocks tip=" + std::to_string(chain_tip));
    }

    void bootstrap(Block genesis) {
        auto started = std::chrono::steady_clock::now();
        if (auto meta_raw = store.snapshot_meta()) {
            auto meta = SnapshotBaseMeta::from_bytes(*meta_raw);
            snapshot_imported = true;
            snapshot_base_height = meta.base_height;
            snapshot_import_height = meta.snapshot_height;
            snapshot_has_rx_seed = meta.has_randomx_seed;
            snapshot_rx_seed_height = meta.randomx_seed_height;
            snapshot_rx_seed_hash = meta.randomx_seed_hash;
            snapshot_past_txs.clear();
            for (const auto& h : meta.past_tx_hashes) snapshot_past_txs.insert(h);
            loaded_snapshot_meta = std::move(meta);
            backfill_floor = store.backfill_floor().value_or(snapshot_base_height);
            if (backfill_floor > snapshot_base_height) backfill_floor = snapshot_base_height;
            if (backfill_floor < snapshot_base_height) {
                const uint64_t bf_start = std::max<uint64_t>(1, backfill_floor);
                for (uint64_t h = bf_start; h < snapshot_base_height; ++h) {
                    if (auto raw = store.get_block(h)) {
                        auto blk = Block::from_bytes(*raw);
                        Hash bh = blk.hash();
                        blocks[h] = blk;
                        all_blocks[bh] = blk;
                        by_hash[bh] = h;
                    }
                }
            }
        }
        if (store.tip()) repair_selected_chain_height_index(genesis);
        if (auto tip = store.tip()) {
            std::map<uint64_t, Block> loaded;
            {
                auto gbytes = store.get_block(0);
                if (!gbytes) throw Error("missing genesis block in the database");
                loaded.emplace(0, Block::from_bytes(*gbytes));
            }
            const uint64_t start_h = snapshot_imported ? std::max<uint64_t>(1, snapshot_base_height) : 1;
            for (uint64_t h = start_h; h <= *tip; ++h) {
                auto bytes = store.get_block(h);
                if (!bytes) throw Error("missing block in the database");
                loaded.emplace(h, Block::from_bytes(*bytes));
            }
            Block stored = loaded[0];
            if (stored.hash() != genesis.hash()) throw Error("database genesis does not match this config");
            auto stored_tips = store.dag_tips();
            std::map<Hash, Block> pending_dag;
            std::set<Hash> required_dag;
            for (uint64_t h = start_h; h <= *tip; ++h) {
                if (!dag_active(h)) continue;
                Hash bh = loaded[h].hash();
                required_dag.insert(bh);
                pending_dag.emplace(bh, loaded[h]);
            }
            for (const auto& [hash, bytes] : store.dag_blocks()) {
                if (pending_dag.count(hash)) continue;
                Block side = Block::from_bytes(bytes);
                if (!dag_active(side.height)) continue;
                pending_dag.emplace(hash, std::move(side));
            }

            auto replay_from_genesis = [&]() {
                reset_chain_index();
                install_genesis(loaded[0], false);
                replaying_local = true;
                persist_accept = false;
                for (uint64_t h = 1; h <= *tip; ++h) {
                    if (dag_active(h)) continue;
                    check_and_apply(loaded[h], {}, false);
                }
                replay_dag_blocks(pending_dag, required_dag);
            };

            install_genesis(std::move(stored), false);
            replaying_local = true;
            persist_accept = false;
            bool used_snapshot = false;
            if (try_restore_snapshot(*tip, loaded)) {
                used_snapshot = true;
                try {
                    for (uint64_t h = start_h; h <= *tip; ++h) {
                        // Snapshot restore indexes bodies without re-checking them.
                        // Re-validate the tx root under the current fork rules so a
                        // node with a later fork1 height still refuses a post-fork chain.
                        check_block_body(loaded[h], cfg.consensus.fork1_height, nullptr,
                                         cfg.consensus.dag_activation_height);
                        if (dag_active(h)) continue;
                        if (blocks.count(h)) continue;
                        check_and_apply(loaded[h], {}, false);
                    }
                    if (used_snapshot && restored_snapshot_height > 0) {
                        index_snapshot_dag_blocks(pending_dag, restored_snapshot_height);
                        std::map<Hash, Block> tail;
                        std::set<Hash> tail_required;
                        for (auto& [bh, blk] : pending_dag) {
                            if (blk.height > restored_snapshot_height) {
                                if (required_dag.count(bh)) tail_required.insert(bh);
                                tail.emplace(bh, std::move(blk));
                            }
                        }
                        replay_dag_blocks(std::move(tail), tail_required);
                    } else {
                        replay_dag_blocks(pending_dag, required_dag);
                    }
                } catch (const std::exception& e) {
                    if (snapshot_imported) {
                        throw Error(std::string("snapshot-imported database tail replay failed (cannot fall back to missing history): ") + e.what());
                    }
                    log_line("warn", std::string("snapshot tail replay failed, falling back to genesis: ") + e.what());
                    used_snapshot = false;
                    replay_from_genesis();
                }
            } else {
                if (snapshot_imported) {
                    throw Error("snapshot-imported database cannot fall back to genesis replay: snapshot is missing or invalid");
                }
                replay_from_genesis();
            }
            if (!stored_tips.empty()) {
                dag_tips.clear();
                for (const auto& t : stored_tips)
                    if (all_blocks.count(t)) dag_tips.insert(t);
                if (dag_tips.empty()) dag_tips.insert(pick_virtual_tip());
            }
            // accept_dag_block() during read-only replay does not rewrite `blocks`.
            // Always install the selected chain from the virtual tip afterwards,
            // including the genesis-replay path used when no snapshot exists.
            if (virtual_tip != Hash{}) {
                ensure_dag_state(virtual_tip);
                if (dag_tips.empty()) dag_tips.insert(virtual_tip);
                Hash selected = pick_virtual_tip();
                if (selected != Hash{}) {
                    ensure_dag_state(selected);
                    install_selected_chain(selected);
                }
            }
            // Stale b:<height> bodies from an earlier selected-chain branch are
            // rewritten once the virtual selected chain is known.
            persist_selected_chain_index();
            replaying_local = false;
            persist_accept = true;
            prune_live_memory();
            write_snapshot(true);
            trim_heap();
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
            log_line("info", std::string("bootstrap: ") + (used_snapshot ? "snapshot" : "genesis-replay") + " height=" +
                                 std::to_string(this->tip().height) + " ms=" + std::to_string(ms) +
                                 " dag_tips=" + std::to_string(dag_tips.size()) + mem_report());
        } else {
            install_genesis(std::move(genesis), true);
        }
        if (!store.batches().empty()) ensure_selected_chain_states();
        for (const auto& [number, bytes] : store.batches()) {
            auto live = batch_from_json(nlohmann::json::parse(std::string(bytes.begin(), bytes.end())));
            check_batch(live);
            da.put(blob_bytes(live.header.first_height, live.header.last_height, live.header.number));
            batches.push_back(std::move(live));
        }
        std::sort(batches.begin(), batches.end(), [](const LiveBatch& a, const LiveBatch& b) { return a.header.number < b.header.number; });
        auto pays = store.payouts();
        for (const auto& bytes : store.mempool()) {
            auto tx = Transaction::from_bytes(bytes);
            if (included.count(tx.hash())) {
                store.delete_mempool(tx.hash());
                continue;
            }
            Hash h = tx.hash();
            auto res = try_admit(std::move(tx), false, 0, true, false);
            if (res.code != AdmitCode::Accepted && res.code != AdmitCode::Deferred) store.delete_mempool(h);
        }
        for (const auto& [hash, txid] : pays) {
            if (auto it = withdrawals.find(hash); it != withdrawals.end()) it->second.payout_txid = txid;
        }
    }

    void install_genesis(Block block, bool persist) {
        verify_genesis(block);
        State st;
        uint64_t coinbase = 0;
        if (cfg.network == NetworkKind::Mainnet) {
            st = apply_coinbase(State{}, block.miner, 0, 0, 0, cfg.consensus.emission());
        } else {
            auto built = genesis_state(parsed, block.miner, cfg.consensus.emission());
            st = std::move(built.first);
            coinbase = built.second;
        }
        if (coinbase != block.coinbase || st.root() != block.state_root) throw Error("genesis mismatch");
        state = std::move(st);
        if (persist) store.commit_block(0, block.to_bytes(), {});
        snapshots[0] = state;
        genesis_hash = block.hash();
        remember(std::move(block));
        GhostdagData gd;
        gd.blue_score = 0;
        gd.blue_work = Hash{};
        gd.is_blue = true;
        ghostdag[genesis_hash] = gd;
        dag_states[genesis_hash] = state;
        dag_tips = {genesis_hash};
        virtual_tip = genesis_hash;
        past_index[genesis_hash] = std::make_shared<std::set<Hash>>(std::set<Hash>{genesis_hash});
        past_tx_index[genesis_hash] = std::make_shared<std::set<Hash>>();
        fee_cursors[genesis_hash] = FeeCursor{};
        if (persist) persist_dag_meta(genesis_hash);
    }

    void reset_chain_index() {
        state = State{};
        blocks.clear();
        by_hash.clear();
        all_blocks.clear();
        work.clear();
        ghostdag.clear();
        dag_states.clear();
        dag_tips.clear();
        checkpoint_rejected.clear();
        virtual_tip = Hash{};
        included.clear();
        receipts.clear();
        snapshots.clear();
        withdrawals.clear();
        past_index.clear();
        past_tx_index.clear();
        fee_cursors.clear();
        undos.clear();
    }

    // Build one inclusive-past set. A cache miss walks block parents into a single
    // set. The old path materialized every ancestor's past on a miss, which is
    // O(chain^2) memory: a 16k-block DAG sibling did that, then retain_tip_indexes
    // freed the sets and glibc kept ~8 GB RSS.
    std::shared_ptr<std::set<Hash>> inclusive_past_of(const Hash& start) const {
        auto it = past_index.find(start);
        if (it != past_index.end()) return it->second;
        auto out = std::make_shared<std::set<Hash>>();
        auto gd = ghostdag.find(start);
        if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) {
            auto pit = past_index.find(gd->second.selected_parent);
            if (pit != past_index.end()) {
                *out = *pit->second;
                out->insert(start);
                auto absorb = [&](const Hash& m) {
                    if (m == gd->second.selected_parent || m == Hash{}) return;
                    auto mp = inclusive_past_of(m);
                    out->insert(mp->begin(), mp->end());
                };
                for (const auto& m : gd->second.mergeset_blues) absorb(m);
                for (const auto& m : gd->second.mergeset_reds) absorb(m);
                past_index[start] = out;
                return out;
            }
        }
        std::vector<Hash> stack{start};
        while (!stack.empty()) {
            Hash cur = stack.back();
            stack.pop_back();
            if (!out->insert(cur).second) continue;
            auto bit = all_blocks.find(cur);
            if (bit == all_blocks.end()) continue;
            for (const auto& p : block_parents(bit->second)) {
                if (p != Hash{} && !out->count(p)) stack.push_back(p);
            }
        }
        // Cache only the block that was asked for. Caching every ancestor past
        // turns a miss into O(chain^2) retained sets.
        past_index[start] = out;
        return out;
    }

    std::shared_ptr<std::set<Hash>> inclusive_past_txs_of(const Hash& start) const {
        auto it = past_tx_index.find(start);
        if (it != past_tx_index.end()) return it->second;
        auto out = std::make_shared<std::set<Hash>>();
        auto past = inclusive_past_of(start);
        for (const auto& h : *past) {
            auto bit = all_blocks.find(h);
            if (bit == all_blocks.end()) continue;
            for (const auto& tx : bit->second.txs) out->insert(tx.hash());
        }
        past_tx_index[start] = out;
        return out;
    }

    void note_block_indexes(const Hash& hash, const GhostdagData& gd) {
        // Every block in past(m) \ past(selected_parent) is already listed in
        // mergeset_blues or mergeset_reds, so the only new transactions added to
        // past_tx_index[hash] are the direct transactions of those mergeset blocks
        // plus hash itself. past_index is no longer populated because GHOSTDAG uses
        // bounded blue_work-ordered traversal directly over all_blocks/ghostdag.
        std::vector<Hash> added_txs;
        auto collect_txs = [&](const Hash& bh) {
            auto bit = all_blocks.find(bh);
            if (bit == all_blocks.end()) return;
            for (const auto& tx : bit->second.txs) added_txs.push_back(tx.hash());
        };
        for (const auto& m : gd.mergeset_blues)
            if (m != gd.selected_parent) collect_txs(m);
        for (const auto& m : gd.mergeset_reds) collect_txs(m);
        collect_txs(hash);

        if (gd.selected_parent != Hash{} && added_txs.empty()) {
            if (auto it = past_tx_index.find(gd.selected_parent); it != past_tx_index.end()) {
                past_tx_index[hash] = it->second;
                note_fee_cursor(hash, gd);
                return;
            }
        }
        std::shared_ptr<std::set<Hash>> txs;
        if (gd.selected_parent != Hash{}) {
            auto it = past_tx_index.find(gd.selected_parent);
            if (it != past_tx_index.end() && it->second.use_count() == 1 && !dag_tips.count(gd.selected_parent)) {
                txs = it->second;
                past_tx_index.erase(it);
            } else if (it != past_tx_index.end()) {
                txs = std::make_shared<std::set<Hash>>(*it->second);
            } else {
                txs = std::make_shared<std::set<Hash>>(*inclusive_past_txs_of(gd.selected_parent));
            }
        } else {
            txs = std::make_shared<std::set<Hash>>();
        }
        for (const auto& th : added_txs) txs->insert(th);
        past_tx_index[hash] = std::move(txs);
        note_fee_cursor(hash, gd);
    }

    void note_fee_cursor(const Hash& hash, const GhostdagData& gd) {
        FeeCursor cur;
        if (gd.selected_parent != Hash{}) {
            auto it = fee_cursors.find(gd.selected_parent);
            if (it != fee_cursors.end()) cur = it->second;
            else cur = fee_cursor_of(gd.selected_parent);
        }
        auto bit = all_blocks.find(hash);
        if (bit != all_blocks.end() && randomx_active(bit->second.height)) {
            cur.window.push_back(block_weight(bit->second));
            if (cur.window.size() > kFeeAdjustWindow) cur.window.erase(cur.window.begin());
            if (cur.window.size() == kFeeAdjustWindow) {
                uint64_t sum = 0;
                for (uint64_t x : cur.window) sum += x;
                const uint64_t fill_bps = (sum * 10000) / (kFeeAdjustWindow * cfg.consensus.max_block_weight);
                if (fill_bps >= kCongestionFillBps) {
                    uint64_t next = cur.floor + std::max<uint64_t>(1, cur.floor / 8);
                    cur.floor = next > kMaxDynamicMinFee ? kMaxDynamicMinFee : next;
                } else if (fill_bps <= kRelaxFillBps) {
                    uint64_t step = std::max<uint64_t>(1, cur.floor / 8);
                    cur.floor = cur.floor > kBaseMinFee + step ? cur.floor - step : kBaseMinFee;
                }
            }
        }
        fee_cursors[hash] = std::move(cur);
    }

    FeeCursor fee_cursor_of(const Hash& start) const {
        auto it = fee_cursors.find(start);
        if (it != fee_cursors.end()) return it->second;
        std::vector<Hash> chain;
        Hash cursor = start;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            if (fee_cursors.count(cursor) && cursor != start) break;
            chain.push_back(cursor);
            auto gd = ghostdag.find(cursor);
            if (gd == ghostdag.end() || gd->second.selected_parent == Hash{}) break;
            cursor = gd->second.selected_parent;
        }
        FeeCursor cur;
        if (!chain.empty()) {
            Hash last = chain.back();
            auto gd = ghostdag.find(last);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{} && fee_cursors.count(gd->second.selected_parent))
                cur = fee_cursors.find(gd->second.selected_parent)->second;
            else if (fee_cursors.count(last) && last != start) cur = fee_cursors.find(last)->second;
        }
        for (auto rit = chain.rbegin(); rit != chain.rend(); ++rit) {
            auto bit = all_blocks.find(*rit);
            if (bit == all_blocks.end()) continue;
            GhostdagData gd;
            auto git = ghostdag.find(*rit);
            if (git != ghostdag.end()) gd = git->second;
            // Recompute by applying this block onto the running cursor.
            FeeCursor next = cur;
            if (randomx_active(bit->second.height)) {
                next.window.push_back(block_weight(bit->second));
                if (next.window.size() > kFeeAdjustWindow) next.window.erase(next.window.begin());
                if (next.window.size() == kFeeAdjustWindow) {
                    uint64_t sum = 0;
                    for (uint64_t x : next.window) sum += x;
                    const uint64_t fill_bps = (sum * 10000) / (kFeeAdjustWindow * cfg.consensus.max_block_weight);
                    if (fill_bps >= kCongestionFillBps) {
                        uint64_t nxt = next.floor + std::max<uint64_t>(1, next.floor / 8);
                        next.floor = nxt > kMaxDynamicMinFee ? kMaxDynamicMinFee : nxt;
                    } else if (fill_bps <= kRelaxFillBps) {
                        uint64_t step = std::max<uint64_t>(1, next.floor / 8);
                        next.floor = next.floor > kBaseMinFee + step ? next.floor - step : kBaseMinFee;
                    }
                }
            }
            fee_cursors[*rit] = next;
            cur = next;
            (void)gd;
        }
        auto found = fee_cursors.find(start);
        return found == fee_cursors.end() ? FeeCursor{} : found->second;
    }

    void retain_tip_indexes_during_rebuild() const {
        std::set<Hash> keep = dag_tips;
        for (const auto& t : dag_tips) {
            auto gd = ghostdag.find(t);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) keep.insert(gd->second.selected_parent);
        }
        if (virtual_tip != Hash{}) keep.insert(virtual_tip);
        auto prune = [&](auto& idx) {
            for (auto it = idx.begin(); it != idx.end();) {
                if (!keep.count(it->first) && it->first != genesis_hash) it = idx.erase(it);
                else ++it;
            }
        };
        prune(past_index);
        prune(past_tx_index);
    }

    void retain_tip_indexes() {
        std::set<Hash> keep = dag_tips;
        for (const auto& t : dag_tips) {
            auto gd = ghostdag.find(t);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) keep.insert(gd->second.selected_parent);
        }
        if (virtual_tip != Hash{}) keep.insert(virtual_tip);
        auto prune = [&](auto& idx) {
            for (auto it = idx.begin(); it != idx.end();) {
                if (!keep.count(it->first) && it->first != genesis_hash) it = idx.erase(it);
                else ++it;
            }
        };
        prune(past_index);
        prune(past_tx_index);
        // Fee cursors are tiny; keep them for selected-parent walks.
    }

    uint64_t live_horizon_height() const {
        uint64_t h = blocks.empty() ? 0 : tip().height;
        auto consider = [&](const Hash& hash) {
            auto it = all_blocks.find(hash);
            if (it != all_blocks.end() && it->second.height > h) h = it->second.height;
        };
        consider(virtual_tip);
        for (const auto& t : dag_tips) consider(t);
        return h;
    }

    // Keep selected-parent state for tips and a reorg window. Older WorldState
    // copies are rebuilt from undo logs or by replaying the selected-parent chain.
    static constexpr uint64_t kLiveStateWindow = kMaxReorgDepth + 64;

    void prune_live_memory() {
        const uint64_t horizon = live_horizon_height();
        const uint64_t keep_from = horizon > kLiveStateWindow ? horizon - kLiveStateWindow : 0;
        std::set<Hash> keep = dag_tips;
        keep.insert(genesis_hash);
        if (virtual_tip != Hash{}) keep.insert(virtual_tip);
        for (const auto& t : dag_tips) {
            auto gd = ghostdag.find(t);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) keep.insert(gd->second.selected_parent);
        }
        if (!blocks.empty()) keep.insert(tip().hash());

        for (auto it = dag_states.begin(); it != dag_states.end();) {
            auto height = all_blocks.known_height(it->first);
            const bool recent = height && *height >= keep_from;
            if (!recent && !keep.count(it->first)) it = dag_states.erase(it);
            else ++it;
        }
        for (auto it = snapshots.begin(); it != snapshots.end();) {
            if (it->first != 0 && it->first != horizon && it->first < keep_from) it = snapshots.erase(it);
            else ++it;
        }
        for (auto it = undos.begin(); it != undos.end();) {
            auto height = all_blocks.known_height(it->first);
            const bool recent = height && *height >= keep_from;
            if (!recent) it = undos.erase(it);
            else ++it;
        }
        retain_tip_indexes();
        for (auto it = fee_cursors.begin(); it != fee_cursors.end();) {
            auto height = all_blocks.known_height(it->first);
            const bool recent = height && *height >= keep_from;
            if (!recent && !keep.count(it->first) && it->first != genesis_hash) it = fee_cursors.erase(it);
            else ++it;
        }
        prune_block_bodies(keep_from, keep);
        prune_disk_undo(keep_from);
    }

    void prune_block_bodies(uint64_t keep_from, const std::set<Hash>& keep) {
        std::vector<Hash> drop;
        for (const auto& [hash, block] : all_blocks.ram()) {
            if (block.height >= keep_from) continue;
            if (keep.count(hash) || hash == genesis_hash) continue;
            drop.push_back(hash);
        }
        for (const auto& hash : drop) all_blocks.drop_body(hash);
        if (!blocks.empty()) {
            const uint64_t tip_h = tip().height;
            std::vector<uint64_t> drop_h;
            for (const auto& [height, block] : blocks.ram()) {
                (void)block;
                if (height == 0 || height == tip_h || height >= keep_from) continue;
                drop_h.push_back(height);
            }
            for (uint64_t height : drop_h) blocks.drop_body(height);
        }
    }

    uint64_t undo_pruned_below = 0;

    void prune_disk_undo(uint64_t keep_from) {
        if (!persist_accept || keep_from <= undo_pruned_below) return;
        // Undo records older than the live window are not needed for a reorg
        // this node will accept. Missing undo falls back to snapshot replay.
        for (uint64_t height = undo_pruned_below == 0 ? 1 : undo_pruned_below; height < keep_from; ++height) {
            auto raw = store.get_block(height);
            if (!raw) continue;
            try {
                Hash hash = Block::from_bytes(*raw).hash();
                if (store.get_undo(hash)) store.delete_undo(hash);
            } catch (...) {
            }
        }
        undo_pruned_below = keep_from;
    }

    void trim_heap() {
#ifdef __GLIBC__
        malloc_trim(0);
        last_trim_ms = now_ms();
#endif
    }

    const State& ensure_dag_state(const Hash& hash) const {
        if (auto it = dag_states.find(hash); it != dag_states.end()) return it->second;

        // Selected-chain states rebuild by undoing from a known tip. Replaying
        // from genesis for every missing window height rewalks the whole chain.
        Hash head = virtual_tip;
        if (head == Hash{} && !blocks.empty()) head = tip().hash();
        if (head != Hash{} && (dag_states.count(head) || (!blocks.empty() && tip().hash() == head))) {
            State st = dag_states.count(head) ? dag_states.find(head)->second : state;
            Hash cursor = head;
            std::set<Hash> seen;
            bool on_chain = false;
            while (cursor != Hash{} && seen.insert(cursor).second) {
                if (cursor == hash) {
                    on_chain = true;
                    break;
                }
                auto undo = load_undo(cursor);
                if (!undo) break;
                apply_undo(st, *undo, false);
                auto gd = ghostdag.find(cursor);
                if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) cursor = gd->second.selected_parent;
                else {
                    auto bit = all_blocks.find(cursor);
                    cursor = bit == all_blocks.end() ? Hash{} : bit->second.parent;
                }
            }
            if (on_chain) {
                dag_states[hash] = std::move(st);
                return dag_states.find(hash)->second;
            }
        }

        std::vector<Hash> missing;
        Hash cursor = hash;
        std::set<Hash> seen;
        while (cursor != Hash{} && !dag_states.count(cursor) && seen.insert(cursor).second) {
            missing.push_back(cursor);
            auto gd = ghostdag.find(cursor);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) cursor = gd->second.selected_parent;
            else {
                auto bit = all_blocks.find(cursor);
                if (bit == all_blocks.end()) break;
                cursor = bit->second.parent;
            }
        }
        if (cursor == Hash{} || !dag_states.count(cursor)) throw Error("missing DAG state for ancestor");
        for (auto rit = missing.rbegin(); rit != missing.rend(); ++rit) {
            auto bit = all_blocks.find(*rit);
            if (bit == all_blocks.end()) throw Error("missing block while rebuilding DAG state");
            auto gd = ghostdag.find(*rit);
            if (gd == ghostdag.end()) throw Error("missing GHOSTDAG data while rebuilding state");
            if (gd->second.selected_parent != Hash{}) ensure_dag_state(gd->second.selected_parent);
            dag_states[*rit] = execute_dag_block(bit->second, gd->second, true);
            // GB-66: a missing side-parent state can replay thousands of ancestors.
            // Drop rebuilt states outside the live window as we go, but keep the
            // block just rebuilt, its selected parent, and the state being requested
            // so the reference returned below stays valid and the next step can reuse
            // the parent instead of replaying it again.
            {
                const uint64_t horizon = live_horizon_height();
                const uint64_t keep_from = horizon > kLiveStateWindow ? horizon - kLiveStateWindow : 0;
                std::set<Hash> keep = dag_tips;
                keep.insert(genesis_hash);
                keep.insert(hash);
                keep.insert(*rit);
                if (virtual_tip != Hash{}) keep.insert(virtual_tip);
                if (gd->second.selected_parent != Hash{}) keep.insert(gd->second.selected_parent);
                if (!blocks.empty()) keep.insert(tip().hash());
                for (auto it = dag_states.begin(); it != dag_states.end();) {
                    auto bit2 = all_blocks.find(it->first);
                    const bool recent = bit2 != all_blocks.end() && bit2->second.height >= keep_from;
                    if (!recent && !keep.count(it->first)) it = dag_states.erase(it);
                    else ++it;
                }
                retain_tip_indexes_during_rebuild();
            }
        }
        auto out = dag_states.find(hash);
        if (out == dag_states.end()) throw Error("failed to rebuild DAG state");
        return out->second;
    }

    State snapshot_at(uint64_t height) const {
        if (auto it = snapshots.find(height); it != snapshots.end()) return it->second;
        if (blocks.empty()) throw Error("missing snapshot");
        if (height == tip().height) return state;
        if (height > tip().height) throw Error("missing snapshot");
        if (auto raw = store.get_snapshot(height)) {
            try {
                ChainSnapshot snap = ChainSnapshot::from_bytes(*raw);
                if (snap.height == height && snap.state.root() == snap.state_root) {
                    snapshots[height] = snap.state;
                    return snap.state;
                }
            } catch (...) {
            }
        }
        // Rebuild a selected-chain state by rolling the tip backward with undo logs.
        State st = state;
        Hash cursor = tip().hash();
        std::set<Hash> seen;
        bool undo_ok = true;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            auto bit = all_blocks.find(cursor);
            if (bit == all_blocks.end()) throw Error("missing block while rebuilding snapshot");
            if (bit->second.height == height) {
                snapshots[height] = st;
                return st;
            }
            if (bit->second.height < height) break;
            auto undo = load_undo(cursor);
            if (!undo) {
                undo_ok = false;
                break;
            }
            apply_undo(st, *undo, false);
            auto gd = ghostdag.find(cursor);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) cursor = gd->second.selected_parent;
            else cursor = bit->second.parent;
        }
        if (!undo_ok) return replay_selected_state(height);
        throw Error("missing snapshot");
    }

    State replay_selected_state(uint64_t height) const {
        if (snapshot_imported && height > 0 && height < snapshot_base_height) {
            throw Error("historical state before snapshot base height is unavailable");
        }
        // Used after old undo records have been pruned. Start from the newest
        // usable disk snapshot at or below `height`, then re-execute forward.
        uint64_t start = 0;
        State st;
        bool have = false;
        auto heights = store.snapshot_heights();
        std::sort(heights.begin(), heights.end());
        for (auto it = heights.rbegin(); it != heights.rend(); ++it) {
            if (*it > height) continue;
            auto raw = store.get_snapshot(*it);
            if (!raw) continue;
            try {
                ChainSnapshot snap = ChainSnapshot::from_bytes(*raw);
                if (snap.height != *it || snap.state.root() != snap.state_root) continue;
                st = snap.state;
                start = snap.height;
                have = true;
                break;
            } catch (...) {
            }
        }
        if (!have) {
            if (height == 0) return snapshots.count(0) ? snapshots.find(0)->second : State{};
            if (height <= 2000 && snapshots.count(0)) {
                start = 0;
                st = snapshots.find(0)->second;
                have = true;
            } else {
                throw Error("missing snapshot");
            }
        }
        Hash start_hash{};
        if (auto raw_start = store.get_block(start)) {
            try {
                start_hash = Block::from_bytes(*raw_start).hash();
                dag_states[start_hash] = st;
            } catch (...) {
            }
        }
        for (uint64_t h = start + 1; h <= height; ++h) {
            auto raw = store.get_block(h);
            if (!raw) throw Error("missing block while rebuilding snapshot");
            Block block = Block::from_bytes(*raw);
            if (dag_active(block.height)) {
                auto gd = ghostdag.find(block.hash());
                if (gd == ghostdag.end()) throw Error("missing GHOSTDAG data while rebuilding snapshot");
                st = execute_dag_block(block, gd->second, true);
                dag_states[block.hash()] = st;
            } else {
                uint64_t fees = 0;
                for (const auto& tx : block.txs) fees += tx.fee;
                auto exec = execute(st, block.txs, cfg.chain_id, min_fee_for(block.height, block.parent), parsed.federation,
                                    block.height >= cfg.consensus.pq_activation_height,
                                    block.height >= cfg.consensus.defi_activation_height, block.height,
                                    block.height >= cfg.consensus.stark_activation_height,
                                    stark_pi_mldsa_ctx_active(block.height));
                st = apply_coinbase(std::move(exec.state), block.miner, block.coinbase, fees, block.height,
                                    cfg.consensus.emission());
            }
            if (st.root() != block.state_root) throw Error("replayed snapshot state root mismatch");
        }
        snapshots[height] = st;
        return st;
    }

    bool load_ghostdag_record(const Hash& hash, const Block& block) {
        auto raw = store.get_ghostdag(hash);
        if (!raw) return false;
        try {
            GhostdagData gd = GhostdagData::from_bytes(*raw);
            auto parents = block_parents(block);
            if (!parents.empty() && gd.parent_hashes != parents && gd.selected_parent != Hash{}) {
                // parent_hashes is normalized in ghostdag_run from the block parents.
            }
            if (gd.selected_parent != Hash{} && !parents.empty()) {
                bool found = false;
                for (const auto& p : parents)
                    if (p == gd.selected_parent) found = true;
                if (!found) return false;
            }
            ghostdag[hash] = std::move(gd);
            return true;
        } catch (...) {
            return false;
        }
    }

    GhostdagData ghostdag_or_linear(const Hash& hash, const Block& blk) const {
        if (auto it = ghostdag.find(hash); it != ghostdag.end()) return it->second;
        if (auto raw = store.get_ghostdag(hash)) {
            try {
                return GhostdagData::from_bytes(*raw);
            } catch (...) {
            }
        }
        GhostdagData gd;
        gd.selected_parent = blk.parent;
        gd.blue_score = blk.height;
        gd.is_blue = true;
        if (auto wit = work.find(blk.parent); wit != work.end()) gd.blue_work = wit->second;
        gd.parent_hashes = block_parents(blk);
        return gd;
    }

    Hash work_for_block(const Hash& hash, const Block& blk, const GhostdagData& gd) const {
        if (auto it = work.find(hash); it != work.end()) return it->second;
        return add_work(gd.blue_work, block_work(blk.bits));
    }

    ChainSnapshotV2 build_snapshot_v2() const {
        if (blocks.empty()) throw Error("cannot export snapshot from an empty chain");
        const Block& t = tip();
        const Hash tip_hash = t.hash();
        ChainSnapshotV2 snap;
        snap.version = kSnapshotFormatVersion;
        snap.network = cfg.network;
        snap.genesis_hash = genesis_hash;
        snap.height = t.height;
        snap.block_hash = tip_hash;
        snap.state_root = t.state_root;
        snap.virtual_tip = virtual_tip == Hash{} ? tip_hash : virtual_tip;
        snap.state = state;
        if (snap.state.root() != snap.state_root) throw Error("cannot export snapshot: state root mismatch");

        FeeCursor tip_fc = fee_cursor_of(tip_hash);
        snap.fee_floor = tip_fc.floor;
        snap.fee_window = tip_fc.window;

        if (randomx_active(t.height) || randomx_active(t.height + 1)) {
            const uint64_t next_h = randomx_active(t.height + 1) ? t.height + 1 : t.height;
            const uint64_t seed_h = randomx_seed_height(next_h, cfg.consensus.randomx_activation_height);
            snap.has_randomx_seed = true;
            snap.randomx_seed_height = seed_h;
            snap.randomx_seed_hash = randomx_seed_for(next_h, tip_hash);
            if (auto sit = all_blocks.find(snap.randomx_seed_hash); sit != all_blocks.end()) {
                snap.randomx_seed_block = sit->second;
            } else if (auto raw = store.get_block(seed_h)) {
                Block sb = Block::from_bytes(*raw);
                if (sb.hash() == snap.randomx_seed_hash) snap.randomx_seed_block = std::move(sb);
            }
        }

        // Collect recent blocks in the reorg window [min_h .. t.height].
        const uint64_t window = cfg.snapshot_recent_window > 0 ? cfg.snapshot_recent_window : kSnapshotRecentWindow;
        uint64_t min_h = t.height >= window ? (t.height - window + 1) : 0;
        if (snapshot_imported && min_h > 0 && min_h < snapshot_base_height) min_h = snapshot_base_height;

        std::map<Hash, Block> recent_map;
        for (uint64_t h = min_h; h <= t.height; ++h) {
            if (auto bit = blocks.find(h); bit != blocks.end()) {
                recent_map[bit->second.hash()] = bit->second;
            } else if (auto raw = store.get_block(h)) {
                Block blk = Block::from_bytes(*raw);
                recent_map[blk.hash()] = std::move(blk);
            }
        }
        // Include any DAG side blocks in the recent window.
        for (const auto& [bh, blk] : all_blocks.ram()) {
            if (blk.height >= min_h && blk.height <= t.height) recent_map.emplace(bh, blk);
        }
        for (const auto& [bh, raw] : store.dag_blocks()) {
            if (recent_map.count(bh)) continue;
            try {
                Block blk = Block::from_bytes(raw);
                if (blk.height >= min_h && blk.height <= t.height) recent_map.emplace(bh, std::move(blk));
            } catch (...) {
            }
        }
        // Ensure tip block and all DAG tip blocks are present.
        recent_map[tip_hash] = t;
        std::set<Hash> tip_set = dag_tips;
        tip_set.insert(tip_hash);
        if (snap.virtual_tip != Hash{}) tip_set.insert(snap.virtual_tip);
        for (const auto& th : tip_set) {
            if (recent_map.count(th)) continue;
            if (auto it = all_blocks.find(th); it != all_blocks.end()) recent_map.emplace(th, it->second);
        }

        snap.recent_blocks.reserve(recent_map.size());
        for (const auto& [bh, blk] : recent_map) {
            SnapshotBlockEntry entry;
            entry.hash = bh;
            entry.block = blk;
            entry.ghostdag = ghostdag_or_linear(bh, blk);
            entry.cumulative_work = work_for_block(bh, blk, entry.ghostdag);
            if (auto uit = undos.find(bh); uit != undos.end()) {
                entry.undo = uit->second;
            } else if (auto raw_u = store.get_undo(bh)) {
                try {
                    entry.undo = BlockUndo::from_bytes(*raw_u);
                } catch (...) {
                }
            }
            snap.recent_blocks.push_back(std::move(entry));
        }

        for (const auto& th : tip_set) {
            auto rbit = recent_map.find(th);
            if (rbit == recent_map.end()) continue;
            SnapshotTipEntry te;
            te.hash = th;
            te.ghostdag = ghostdag_or_linear(th, rbit->second);
            te.cumulative_work = work_for_block(th, rbit->second, te.ghostdag);
            if (th == tip_hash) {
                te.state = state;
            } else if (auto sit = dag_states.find(th); sit != dag_states.end()) {
                te.state = sit->second;
            } else {
                continue;
            }
            FeeCursor fc = fee_cursor_of(th);
            te.fee_floor = fc.floor;
            te.fee_window = fc.window;
            snap.tips.push_back(std::move(te));
        }

        std::set<Hash> tx_set = included;
        for (const auto& h : snapshot_past_txs) tx_set.insert(h);
        if (auto pit = past_tx_index.find(snap.virtual_tip); pit != past_tx_index.end() && pit->second) {
            tx_set.insert(pit->second->begin(), pit->second->end());
        }
        snap.past_tx_hashes.assign(tx_set.begin(), tx_set.end());
        return snap;
    }

    void write_auto_snapshot_v2() {
        if (blocks.empty() || cfg.snapshot_interval == 0 || cfg.data_dir.empty()) return;
        const Block& t = tip();
        if (t.height == 0 || t.height % cfg.snapshot_interval != 0) return;
        const std::string dir = cfg.data_dir + "/snapshots";
        const std::string path = snapshot_file_path(dir, t.height);
        if (std::filesystem::exists(path)) return;
        auto snap = build_snapshot_v2();
        auto bytes = snap.to_bytes();
        write_snapshot_file_atomic(path, bytes);
        prune_snapshot_files(dir, kSnapshotsKept);
        log_line("info", "wrote v2 snapshot at height " + std::to_string(snap.height) +
                             " bytes=" + std::to_string(bytes.size()) +
                             " sha256=" + hex_encode(ChainSnapshotV2::file_sha256(bytes)));
        if (on_auto_snapshot_written) on_auto_snapshot_written();
    }

    void write_snapshot(bool force) {
        if (blocks.empty()) return;
        const Block& t = tip();
        if (!replaying_local && cfg.snapshot_interval > 0 && t.height > 0 && t.height % cfg.snapshot_interval == 0) {
            try {
                write_auto_snapshot_v2();
            } catch (const std::exception& e) {
                log_line("warn", std::string("failed to write automatic v2 snapshot: ") + e.what());
            }
        }
        if (!force && t.height != 0 && t.height % kStateSnapshotInterval != 0) return;
        ChainSnapshot snap;
        snap.height = t.height;
        snap.tip_hash = t.hash();
        snap.state_root = t.state_root;
        snap.virtual_tip = virtual_tip;
        snap.genesis_hash = genesis_hash;
        snap.state = state;
        snap.dag_tips.assign(dag_tips.begin(), dag_tips.end());
        for (const auto& h : dag_tips) {
            auto it = dag_states.find(h);
            if (it != dag_states.end()) snap.tip_states.emplace_back(h, it->second);
        }
        if (snap.state.root() != snap.state_root) return;
        store.put_snapshot(snap.height, snap.to_bytes());
        store.put_snapshot_tip(snap.height);
        auto heights = store.snapshot_heights();
        if (heights.size() > kStateSnapshotsKept) {
            std::sort(heights.begin(), heights.end());
            for (size_t i = 0; i + kStateSnapshotsKept < heights.size(); ++i) store.delete_snapshot(heights[i]);
        }
        log_line("info", "wrote state snapshot at height " + std::to_string(snap.height));
    }

    bool try_restore_snapshot(uint64_t store_tip, const std::map<uint64_t, Block>& loaded) {
        auto heights = store.snapshot_heights();
        if (heights.empty()) return false;
        std::sort(heights.begin(), heights.end());
        for (auto it = heights.rbegin(); it != heights.rend(); ++it) {
            uint64_t h = *it;
            if (h > store_tip) continue;
            auto raw = store.get_snapshot(h);
            if (!raw) continue;
            try {
                ChainSnapshot snap = ChainSnapshot::from_bytes(*raw);
                if (snap.height != h) continue;
                if (snap.genesis_hash != genesis_hash) continue;
                auto bit = loaded.find(h);
                if (bit == loaded.end() || bit->second.hash() != snap.tip_hash) continue;
                if (bit->second.state_root != snap.state_root) continue;
                if (snap.state.root() != snap.state_root) continue;

                // Materialize every selected-chain block and its GHOSTDAG data.
                for (const auto& [hash, bytes] : store.dag_blocks()) {
                    if (all_blocks.count(hash)) continue;
                    Block side = Block::from_bytes(bytes);
                    all_blocks.note(hash, side.height);
                    all_blocks[hash] = std::move(side);
                }
                const uint64_t restore_start = snapshot_imported ? std::max<uint64_t>(1, snapshot_base_height) : 1;
                for (uint64_t i = restore_start; i <= store_tip; ++i) {
                    auto lit = loaded.find(i);
                    if (lit == loaded.end()) throw Error("missing block in the database");
                    Hash bh = lit->second.hash();
                    // dag_blocks() also stores pre-DAG bodies, so a selected-chain
                    // block can already be in all_blocks. Still index it by height;
                    // otherwise snapshot restore leaves `blocks` at genesis and the
                    // tail replay throws "block height does not follow tip".
                    if (!blocks.count(i) || blocks[i].hash() != bh) remember(lit->second);
                    else if (!all_blocks.count(bh)) remember(lit->second);
                }
                // Load persisted GHOSTDAG first so selected-chain parents that are
                // side blocks do not need a genesis walk.
                std::vector<Hash> dag_hashes;
                for (const auto& [bh, blk] : all_blocks) {
                    // Pre-DAG bodies are persisted too, and state rebuild walks their GHOSTDAG records.
                    if (blk.height > 0) dag_hashes.push_back(bh);
                }
                for (const auto& bh : dag_hashes) {
                    if (ghostdag.count(bh)) continue;
                    load_ghostdag_record(bh, all_blocks.at(bh));
                }
                bool progress = true;
                while (progress) {
                    progress = false;
                    for (const auto& bh : dag_hashes) {
                        if (ghostdag.count(bh)) continue;
                        bool parents_ready = true;
                        for (const auto& p : block_parents(all_blocks.at(bh))) {
                            if (!all_blocks.count(p) || (!ghostdag.count(p) && p != genesis_hash)) parents_ready = false;
                        }
                        if (!parents_ready) continue;
                        ghostdag[bh] = compute_ghostdag(all_blocks.at(bh));
                        store.put_ghostdag(bh, ghostdag[bh].to_bytes());
                        progress = true;
                    }
                }
                for (const auto& bh : dag_hashes)
                    if (!ghostdag.count(bh)) throw Error("snapshot restore is missing GHOSTDAG data");

                dag_states[snap.tip_hash] = snap.state;
                snapshots[snap.height] = snap.state;
                state = snap.state;
                virtual_tip = snap.virtual_tip == Hash{} ? snap.tip_hash : snap.virtual_tip;
                for (const auto& [th, st] : snap.tip_states) dag_states[th] = st;
                if (!snap.dag_tips.empty()) {
                    dag_tips.clear();
                    for (const auto& t : snap.dag_tips)
                        if (all_blocks.count(t)) dag_tips.insert(t);
                    if (dag_tips.empty() && virtual_tip != Hash{}) dag_tips.insert(virtual_tip);
                }
                for (const auto& [bh, gd] : ghostdag) {
                    if (auto bit = all_blocks.find(bh); bit != all_blocks.end()) {
                        work[bh] = add_work(gd.blue_work, block_work(bit->second.bits));
                    }
                }
                if (snapshot_imported && loaded_snapshot_meta) {
                    const auto& meta = *loaded_snapshot_meta;
                    FeeCursor tip_fc;
                    tip_fc.floor = meta.fee_floor;
                    tip_fc.window = meta.fee_window;
                    fee_cursors[meta.snapshot_hash] = tip_fc;
                    if (virtual_tip != Hash{} && !fee_cursors.count(virtual_tip)) fee_cursors[virtual_tip] = tip_fc;
                    for (const auto& tf : meta.tip_fees) {
                        FeeCursor fc;
                        fc.floor = tf.fee_floor;
                        fc.window = tf.fee_window;
                        fee_cursors[tf.hash] = std::move(fc);
                    }
                    auto base_txs = std::make_shared<std::set<Hash>>(snapshot_past_txs.begin(), snapshot_past_txs.end());
                    for (const auto& h : snapshot_past_txs) included.insert(h);
                    auto base_past = std::make_shared<std::set<Hash>>();
                    for (const auto& [bh, _] : all_blocks.ram()) base_past->insert(bh);
                    if (virtual_tip != Hash{}) {
                        past_tx_index[virtual_tip] = base_txs;
                        past_index[virtual_tip] = base_past;
                    }
                    for (const auto& t : dag_tips) {
                        if (!past_tx_index.count(t)) past_tx_index[t] = std::make_shared<std::set<Hash>>(*base_txs);
                        if (!past_index.count(t)) past_index[t] = std::make_shared<std::set<Hash>>(*base_past);
                    }
                }
                restored_snapshot_height = snap.height;
                log_line("info", "loaded state snapshot at height " + std::to_string(snap.height));
                return true;
            } catch (const std::exception& e) {
                log_line("warn", std::string("ignoring unusable state snapshot: ") + e.what());
            }
        }
        return false;
    }

    void replay_dag_blocks(std::map<Hash, Block> pending, const std::set<Hash>& required) {
        std::map<Hash, std::vector<Hash>> children;
        std::map<Hash, size_t> indeg;
        std::set<std::pair<uint64_t, Hash>> ready;
        for (const auto& [bh, blk] : pending) {
            size_t missing = 0;
            for (const auto& p : block_parents(blk)) {
                if (all_blocks.count(p)) continue;
                ++missing;
                if (pending.count(p)) children[p].push_back(bh);
            }
            indeg[bh] = missing;
            if (missing == 0) ready.insert({blk.height, bh});
        }
        size_t accepted = 0, rejected = 0;
        while (!ready.empty()) {
            auto [ord, bh] = *ready.begin();
            ready.erase(ready.begin());
            (void)ord;
            auto it = pending.find(bh);
            if (it == pending.end()) continue;
            bool ok = false;
            try {
                if (all_blocks.count(bh) && dag_states.count(bh)) {
                    ok = true;
                } else if (all_blocks.count(bh) && !dag_states.count(bh)) {
                    // Selected-chain block loaded from snapshot: execute only to fill DAG state
                    // when undo already restored the selected-parent state.
                    accept_dag_block(it->second);
                    ok = true;
                } else {
                    accept_dag_block(std::move(it->second));
                    ok = true;
                }
            } catch (const std::exception& e) {
                if (required.count(bh)) throw;
                ++rejected;
                if (rejected <= 5) log_line("warn", std::string("bootstrap: side DAG block rejected: ") + e.what());
            }
            if (ok) {
                ++accepted;
                if (auto cit = children.find(bh); cit != children.end()) {
                    for (const auto& ch : cit->second) {
                        auto iit = indeg.find(ch);
                        if (iit != indeg.end() && iit->second > 0) {
                            --iit->second;
                            if (iit->second == 0) ready.insert({pending.at(ch).height, ch});
                        }
                    }
                }
            }
        }
        for (const auto& h : required) {
            if (!all_blocks.count(h) || !ghostdag.count(h)) throw Error("bootstrap could not replay a stored DAG block");
        }
        if (virtual_tip != Hash{}) ensure_dag_state(virtual_tip);
        log_line("info", "bootstrap: dag replay accepted=" + std::to_string(accepted) + " rejected=" + std::to_string(rejected));
    }

    void index_snapshot_dag_blocks(std::map<Hash, Block>& pending, uint64_t snap_height) {
        size_t indexed = 0;
        for (auto& [bh, blk] : pending) {
            if (blk.height == 0 || blk.height > snap_height) continue;
            check_block_body(blk, cfg.consensus.fork1_height, nullptr, cfg.consensus.dag_activation_height);
            Hash hash = blk.hash();
            if (!all_blocks.count(hash)) {
                all_blocks.note(hash, blk.height);
                all_blocks[hash] = blk;
            }
            by_hash[hash] = blk.height;
            if (!ghostdag.count(hash) && !load_ghostdag_record(hash, all_blocks.at(hash))) {
                ghostdag[hash] = compute_ghostdag(all_blocks.at(hash));
            }
            auto git = ghostdag.find(hash);
            if (git != ghostdag.end()) work[hash] = add_work(git->second.blue_work, block_work(blk.bits));
            for (const auto& tx : blk.txs) {
                included.insert(tx.hash());
                if (tx.kind == TxKind::Withdraw) {
                    withdrawals.emplace(tx.hash(), Withdrawal{tx.hash(), tx.amount, tx.btc_address, blk.height, std::nullopt, std::nullopt});
                }
                if (!receipts.count(tx.hash())) {
                    Receipt r;
                    r.tx_hash = tx.hash();
                    r.block_height = blk.height;
                    r.block_hash = hash;
                    r.state_root = blk.state_root;
                    receipts[tx.hash()] = r;
                }
            }
            ++indexed;
        }
        if (virtual_tip != Hash{} && ghostdag.count(virtual_tip)) {
            note_block_indexes(virtual_tip, ghostdag[virtual_tip]);
            fee_cursor_of(virtual_tip);
        }
        if (snapshot_imported && !snapshot_past_txs.empty()) {
            for (const auto& h : snapshot_past_txs) included.insert(h);
            if (virtual_tip != Hash{}) {
                auto& s = past_tx_index[virtual_tip];
                if (!s) s = std::make_shared<std::set<Hash>>();
                s->insert(snapshot_past_txs.begin(), snapshot_past_txs.end());
            }
            for (const auto& t : dag_tips) {
                auto& s = past_tx_index[t];
                if (!s) s = std::make_shared<std::set<Hash>>();
                s->insert(snapshot_past_txs.begin(), snapshot_past_txs.end());
            }
        }
        log_line("info", "bootstrap: snapshot indexed dag blocks=" + std::to_string(indexed) +
                             " without re-execution at height " + std::to_string(snap_height));
    }

    const Block& tip() const { return blocks.rbegin()->second; }

    void remember(Block block) {
        Hash hash = block.hash();
        uint64_t height = block.height;
        for (const auto& tx : block.txs) {
            included.insert(tx.hash());
            if (tx.kind == TxKind::Withdraw) {
                withdrawals.emplace(tx.hash(), Withdrawal{tx.hash(), tx.amount, tx.btc_address, height, std::nullopt, std::nullopt});
            }
        }
        by_hash[hash] = height;
        Hash parent_work{};
        if (block.parent != Hash{}) {
            auto it = work.find(block.parent);
            if (it != work.end()) parent_work = it->second;
        }
        work[hash] = add_work(parent_work, block_work(block.bits));
        all_blocks.note(hash, height);
        all_blocks[hash] = block;
        blocks[height] = std::move(block);
    }

    std::optional<Hash> node_checkpoint_hash(uint64_t height) const {
        if (!cfg.testing_checkpoints.empty()) {
            auto it = cfg.testing_checkpoints.find(height);
            if (it != cfg.testing_checkpoints.end()) return it->second;
        }
        return checkpoint_hash(cfg.network, height);
    }

    bool dag_active(uint64_t height) const {
        return cfg.consensus.dag_activation_height != kDagNever && height >= cfg.consensus.dag_activation_height;
    }

    bool security_v2_active(uint64_t height) const {
        return security_v2_enforced(cfg.network, height, cfg.consensus.security_v2_activation_height);
    }

    bool stark_pi_mldsa_ctx_active(uint64_t height) const {
        return height >= cfg.consensus.stark_pi_mldsa_ctx_activation_height;
    }

    DagView dag_view() const {
        DagView view;
        view.block = [this](const Hash& h) -> std::optional<DagBlockRef> {
            auto it = all_blocks.find(h);
            if (it == all_blocks.end()) return std::nullopt;
            DagBlockRef ref;
            ref.hash = h;
            ref.bits = it->second.bits;
            ref.timestamp_ms = it->second.timestamp_ms;
            ref.height = it->second.height;
            if (!it->second.parent_hashes.empty()) ref.parents = it->second.parent_hashes;
            else if (it->second.parent != Hash{}) ref.parents = {it->second.parent};
            return ref;
        };
        view.ghostdag = [this](const Hash& h) -> std::optional<GhostdagData> {
            auto it = ghostdag.find(h);
            if (it == ghostdag.end()) return std::nullopt;
            return it->second;
        };
        return view;
    }

    std::vector<Hash> block_parents(const Block& block) const {
        if (!block.parent_hashes.empty()) return block.parent_hashes;
        if (block.parent != Hash{}) return {block.parent};
        return {};
    }

    bool parents_known(const Block& block) const {
        auto parents = block_parents(block);
        if (parents.empty()) return block.height == 0;
        for (const auto& p : parents)
            if (!all_blocks.count(p)) return false;
        return true;
    }

    void note_peer_chain_progress() {
        last_p2p_sync_progress_ms = static_cast<int64_t>(now_ms());
        // A newly delivered peer block is evidence of a real chain. If mining had
        // stalled on an unconnectable claim, resume the catch-up pause until synced
        // or the new claim also stalls.
        mining_sync_stall_latched = false;
        mining_stall_latched_at_ms = 0;
    }

    std::optional<uint64_t> ready_peer_height_estimate() const {
        if (!network_peer_height) return std::nullopt;
        return network_peer_height();
    }

    // latch=true is the mining/getBlockTemplate path. getNetworkInfo stays read-only
    // and must not set the stall latch.
    bool mining_sync_should_pause(bool latch) {
        auto best = ready_peer_height_estimate();
        if (!best) {  // 0 ready peers
            mining_behind_since_ms = 0;
            if (latch) {
                mining_sync_stall_latched = false;
                mining_stall_latched_at_ms = 0;
            }
            // Mainnet with P2P on does not mine a private branch. Tests, regtest,
            // and an explicit override still allow isolated mining.
            if (latch && cfg.p2p_enabled && cfg.network == NetworkKind::Mainnet && !cfg.allow_isolated_mining)
                return true;
            return false;
        }
        if (!(tip().height + kMiningSyncTolerance < *best)) {
            mining_behind_since_ms = 0;
            if (latch) {
                mining_sync_stall_latched = false;
                mining_stall_latched_at_ms = 0;
            }
            return false;
        }
        const int64_t now = static_cast<int64_t>(now_ms());
        if (mining_behind_since_ms == 0) mining_behind_since_ms = now;

        const bool recent_p2p = last_p2p_sync_progress_ms != 0 &&
                                now - last_p2p_sync_progress_ms < mining_sync_stall_ms;
        if (mining_sync_stall_latched) {
            // Only peer-delivered progress after the stall can re-enter catch-up.
            if (recent_p2p && last_p2p_sync_progress_ms > mining_stall_latched_at_ms) {
                if (latch) {
                    mining_sync_stall_latched = false;
                    mining_stall_latched_at_ms = 0;
                }
            } else {
                return false;
            }
        }

        const int64_t anchor = std::max(mining_behind_since_ms, last_p2p_sync_progress_ms);
        if (now - anchor >= mining_sync_stall_ms) {
            if (latch) {
                mining_sync_stall_latched = true;
                mining_stall_latched_at_ms = now;
            }
            // On mainnet, staying behind the peer median is treated as a split:
            // keep mining paused instead of extending a minority branch.
            if (latch && cfg.network == NetworkKind::Mainnet && !cfg.allow_isolated_mining) return true;
            return false;
        }
        return true;
    }

    bool syncing_with_peers() { return mining_sync_should_pause(false); }

    bool behind_connected_peers() { return mining_sync_should_pause(true); }

    void persist_dag_meta(const Hash& hash) {
        auto bit = all_blocks.find(hash);
        if (bit != all_blocks.end()) store.put_dag_block(hash, bit->second.to_bytes());
        auto git = ghostdag.find(hash);
        if (git != ghostdag.end()) store.put_ghostdag(hash, git->second.to_bytes());
        store.put_dag_tips(std::vector<Hash>(dag_tips.begin(), dag_tips.end()));
    }

    GhostdagData compute_ghostdag(const Block& block) const {
        auto parents = block_parents(block);
        if (parents.empty()) throw Error("block parent is not known");
        for (const auto& p : parents)
            if (!all_blocks.count(p)) throw Error("block parent is not known");
        return ghostdag_run(dag_view(), parents, cfg.consensus.ghostdag_k, security_v2_active(block.height));
    }

    Hash pick_virtual_tip() const {
        if (dag_tips.empty()) return virtual_tip;
        Hash best{};
        Hash best_work{};
        bool have = false;
        for (const auto& t : dag_tips) {
            auto it = ghostdag.find(t);
            Hash w = it == ghostdag.end() ? Hash{} : it->second.blue_work;
            // Tip work includes the tip's own work so a child always beats its parent.
            if (checkpoint_rejected.count(t)) continue;
            auto bit = all_blocks.find(t);
            if (bit != all_blocks.end()) {
                if (auto expect = node_checkpoint_hash(bit->second.height)) {
                    if (t != *expect) continue;
                }
                w = add_work(w, block_work(bit->second.bits));
            }
            if (!have || w > best_work || (w == best_work && t < best)) {
                best = t;
                best_work = w;
                have = true;
            }
        }
        // Every DAG tip can be checkpoint-ineligible, for example when a block that
        // merges the checkpoint picks the checkpoint's sibling as its selected parent
        // because that sibling has the lower hash. Returning an empty hash here made
        // install_selected_chain() clear the selected chain. Keep the current virtual
        // tip instead, which already satisfies the checkpoints.
        if (!have) return virtual_tip;
        return best;
    }

    // Parent selection used by getBlockTemplate. GHOSTDAG ranks parents by blue_work
    // only, while the virtual tip ranks DAG tips by blue_work + the tip's own work.
    // Those two orders can disagree, so a fresh template's parent is not always tip().hash().
    struct TemplateParentChoice {
        Hash parent{};
        uint64_t height = 0;
        std::vector<Hash> parents;
    };

    TemplateParentChoice choose_template_parents() const {
        TemplateParentChoice out;
        out.parent = tip().hash();
        out.height = tip().height + 1;
        if (!dag_active(out.height)) return out;

        std::vector<std::pair<Hash, Hash>> ranked;
        for (const auto& t : dag_tips) {
            Hash w{};
            auto git = ghostdag.find(t);
            if (git != ghostdag.end()) w = git->second.blue_work;
            auto bit = all_blocks.find(t);
            if (bit != all_blocks.end()) w = add_work(w, block_work(bit->second.bits));
            ranked.push_back({w, t});
        }
        std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first > b.first;
            return a.second < b.second;
        });
        Hash selected = pick_virtual_tip();
        if (!dag_tips.count(selected)) selected = ranked.empty() ? out.parent : ranked.front().second;
        out.parents.push_back(selected);
        auto view = dag_view();
        for (const auto& [w, h] : ranked) {
            (void)w;
            if (h == selected) continue;
            if (out.parents.size() >= kMaxDagParents) break;
            std::vector<Hash> trial = out.parents;
            trial.push_back(h);
            try {
                (void)ghostdag_run(view, trial, cfg.consensus.ghostdag_k, security_v2_active(out.height));
                out.parents = std::move(trial);
            } catch (...) {
            }
        }
        out.parents = normalize_parents(std::move(out.parents));
        out.parent = selected_parent_hash(view, out.parents);
        out.height = all_blocks.at(out.parent).height + 1;
        return out;
    }

    Hash expected_template_parent() const { return choose_template_parents().parent; }

    void note_tip(const Hash& hash, const std::vector<Hash>& parents) {
        for (const auto& p : parents) dag_tips.erase(p);
        dag_tips.insert(hash);
    }

    std::set<Hash> past_tx_hashes(const Hash& start) const {
        auto cached = inclusive_past_txs_of(start);
        return *cached;
    }

    bool block_is_blue_in(const Hash& block, const Hash& tip) const {
        if (block == tip) return true;
        auto order_tip = ghostdag.find(tip);
        if (order_tip == ghostdag.end()) return true;
        Hash cursor = tip;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            if (cursor == block) return true;
            auto gd = ghostdag.find(cursor);
            if (gd == ghostdag.end()) break;
            for (const auto& b : gd->second.mergeset_blues)
                if (b == block) return true;
            cursor = gd->second.selected_parent;
        }
        return false;
    }

    uint64_t subsidy_for_block(const Block& block, const GhostdagData& gd, uint64_t already_minted, bool blue) const {
        if (!dag_active(block.height)) return cfg.consensus.emission().allowed_subsidy(block.height, already_minted);
        return dag_blue_subsidy(cfg.consensus.emission(), gd.blue_score, cfg.consensus.dag_activation_height, already_minted,
                                blue);
    }

    // Shared helper used by execute_dag_block, produce, and getBlockTemplate so
    // merged-block fees and coinbase accounting can never diverge.
    void apply_mergeset_state_ro(State& st, const std::set<Hash>* base_seen, std::set<Hash>& extra_seen,
                                 const GhostdagData& gd, uint64_t block_height) const {
        const bool pq_active = block_height >= cfg.consensus.pq_activation_height;
        const bool defi_active = block_height >= cfg.consensus.defi_activation_height;
        const bool stark_active = block_height >= cfg.consensus.stark_activation_height;
        const bool strict_v2 = security_v2_active(block_height);
        auto apply_merged = [&](const Hash& mh, bool blue) {
            auto it = all_blocks.find(mh);
            if (it == all_blocks.end()) throw Error("missing mergeset block");
            const Block& mb = it->second;
            uint64_t fees = 0;
            uint64_t all_mb_fees = 0;
            for (const auto& tx : mb.txs) {
                if (all_mb_fees <= UINT64_MAX - tx.fee) all_mb_fees += tx.fee;
                Hash th = tx.hash();
                if ((base_seen && base_seen->count(th)) || !extra_seen.insert(th).second) continue;
                const uint64_t need_fee = min_fee_for(mb.height, mb.parent);
                if (try_apply_tx(st, tx, cfg.chain_id, need_fee, parsed.federation, pq_active, defi_active, mb.height,
                                 stark_active, stark_pi_mldsa_ctx_active(mb.height)))
                    fees += tx.fee;
            }
            auto git = ghostdag.find(mh);
            uint64_t score = git == ghostdag.end() ? mb.height : git->second.blue_score;
            uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, cfg.consensus.dag_activation_height,
                                                st.tch_minted, blue);
            if (strict_v2) {
                uint64_t max_blue_sub = dag_blue_subsidy(cfg.consensus.emission(), score,
                                                         cfg.consensus.dag_activation_height, 0, true);
                if (mb.coinbase > max_blue_sub + all_mb_fees)
                    throw Error("merged block coinbase exceeds maximum possible blue subsidy + fees");
            }
            // A valid parallel block may become red or share txs with earlier blocks in the
            // mergeset; clamp its credited payout to its realized subsidy + non-duplicate fees.
            uint64_t coinbase = mb.coinbase;
            if (coinbase > subsidy + fees) coinbase = subsidy + fees;
            st = apply_coinbase_subsidy(std::move(st), mb.miner, coinbase, fees, subsidy, cfg.consensus.max_supply);
        };
        for (const auto& b : gd.mergeset_blues) {
            if (b == gd.selected_parent) continue;
            apply_merged(b, true);
        }
        for (const auto& r : gd.mergeset_reds) apply_merged(r, false);
    }

    void apply_mergeset_state(State& st, std::set<Hash>& seen, const GhostdagData& gd, uint64_t block_height) const {
        apply_mergeset_state_ro(st, nullptr, seen, gd, block_height);
    }

    State execute_dag_block(const Block& block, const GhostdagData& gd, bool strict_own_txs,
                            uint32_t* out_waves = nullptr) const {
        const State& parent_state = ensure_dag_state(gd.selected_parent);
        State st = parent_state;
        const bool pq_active = block.height >= cfg.consensus.pq_activation_height;
        const bool defi_active = block.height >= cfg.consensus.defi_activation_height;
        const bool stark_active = block.height >= cfg.consensus.stark_activation_height;
        const bool has_mergeset = gd.mergeset_blues.size() > 1 || !gd.mergeset_reds.empty();

        std::shared_ptr<std::set<Hash>> base_seen;
        std::set<Hash> extra_seen;
        if (has_mergeset || (!strict_own_txs && !block.txs.empty())) {
            base_seen = inclusive_past_txs_of(gd.selected_parent);
        }
        if (has_mergeset) {
            apply_mergeset_state_ro(st, base_seen.get(), extra_seen, gd, block.height);
        }

        const uint64_t need_fee = min_fee_for(block.height, gd.selected_parent);
        uint64_t fees = 0;
        if (strict_own_txs) {
            auto exec = execute(st, block.txs, cfg.chain_id, need_fee, parsed.federation, pq_active, defi_active, block.height,
                                stark_active, stark_pi_mldsa_ctx_active(block.height));
            if (out_waves) *out_waves = exec.waves;
            st = std::move(exec.state);
            for (const auto& tx : block.txs) fees += tx.fee;
        } else {
            for (const auto& tx : block.txs) {
                Hash th = tx.hash();
                if ((base_seen && base_seen->count(th)) || !extra_seen.insert(th).second) continue;
                if (try_apply_tx(st, tx, cfg.chain_id, need_fee, parsed.federation, pq_active, defi_active, block.height,
                                 stark_active, stark_pi_mldsa_ctx_active(block.height)))
                    fees += tx.fee;
            }
        }
        uint64_t subsidy = subsidy_for_block(block, gd, st.tch_minted, true);
        st = apply_coinbase_subsidy(std::move(st), block.miner, block.coinbase, fees, subsidy, cfg.consensus.max_supply);
        return st;
    }

    // Hand freed heap pages back to the OS (at most every 10 s) so the per-block allocation churn of the
    // DAG bookkeeping cannot ratchet RSS upward through fragmentation.
    void trim_heap_throttled() {
#ifdef __GLIBC__
        uint64_t now = now_ms();
        if (now - last_trim_ms < 10000) return;
        last_trim_ms = now;
        malloc_trim(0);
#endif
    }
#ifdef __GLIBC__
    uint64_t last_trim_ms = 0;
#endif

    // Lightweight memory accounting for the leader log: container sizes plus glibc heap in-use vs mapped.
    std::string mem_report() const {
        uint64_t rss_kb = 0;
#ifdef __linux__
        {
            std::ifstream f("/proc/self/statm");
            uint64_t total = 0, res = 0;
            if (f >> total >> res) rss_kb = res * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)) / 1024;
        }
#endif
        std::ostringstream os;
        os << " mem rss_mb=" << rss_kb / 1024;
#ifdef __GLIBC__
        struct mallinfo2 mi = mallinfo2();
        os << " heap_used_mb=" << mi.uordblks / (1024 * 1024)
           << " heap_free_mb=" << mi.fordblks / (1024 * 1024) << " heap_mapped_mb=" << (mi.arena + mi.hblkhd) / (1024 * 1024);
#endif
        size_t past_hashes = 0, past_tx_hashes = 0;
        for (const auto& [_, s] : past_index) past_hashes += s ? s->size() : 0;
        for (const auto& [_, s] : past_tx_index) past_tx_hashes += s ? s->size() : 0;
        os << " all_blocks=" << all_blocks.size() << " dag_states=" << dag_states.size() << " snapshots=" << snapshots.size()
           << " undos=" << undos.size() << " ghostdag=" << ghostdag.size() << " blocks=" << blocks.size()
           << " included=" << included.size() << " receipts=" << receipts.size() << " accounts=" << state.accounts.size()
           << " shielded_leaves=" << state.shielded_tree.leaves().size()
           << " past_index=" << past_index.size() << " past_hashes=" << past_hashes
           << " past_tx_index=" << past_tx_index.size() << " past_tx_hashes=" << past_tx_hashes
           << " fee_cursors=" << fee_cursors.size() << " state_bytes=" << state.to_bytes().size();
        return os.str();
    }

    // Fast path for the common case where the new virtual selected chain simply extends the installed one:
    // add only the new selected-chain blocks (and their mergesets) instead of re-copying every block and
    // State snapshot of the whole chain (O(chain length) allocations per mined block). Returns false when the
    // preconditions do not hold so the caller can fall back to install_selected_chain().
    bool extend_selected_chain_suffix(const Hash& expected_tip, const std::vector<Hash>& suffix) {
        if (blocks.empty() || suffix.empty() || tip().hash() != expected_tip) return false;
        for (const auto& h : suffix) {
            if (!all_blocks.count(h) || !ghostdag.count(h)) return false;
        }
        try {
            ensure_dag_state(suffix.back());
        } catch (...) {
            return false;
        }
        auto tip_state = dag_states.find(suffix.back());
        if (tip_state == dag_states.end()) return false;
        for (const auto& h : suffix) {
            const Block& b = all_blocks.at(h);
            const GhostdagData& gd = ghostdag.at(h);
            by_hash[h] = b.height;
            blocks[b.height] = b;
            if (auto sit = dag_states.find(h); sit != dag_states.end()) snapshots[b.height] = sit->second;
            for (const auto& tx : b.txs) included.insert(tx.hash());
            auto add_merged = [&](const Hash& mh) {
                auto it = all_blocks.find(mh);
                if (it == all_blocks.end()) return;
                by_hash[mh] = it->second.height;
                for (const auto& tx : it->second.txs) included.insert(tx.hash());
            };
            for (const auto& mh : gd.mergeset_blues)
                if (mh != gd.selected_parent) add_merged(mh);
            for (const auto& mh : gd.mergeset_reds) add_merged(mh);
        }
        state = tip_state->second;
        virtual_tip = suffix.back();
        return true;
    }

    bool extend_selected_chain(const std::vector<Hash>& new_path, size_t from) {
        if (blocks.empty() || from == 0 || from > new_path.size() || tip().hash() != new_path[from - 1]) return false;
        for (size_t k = from; k < new_path.size(); ++k) {
            if (!all_blocks.count(new_path[k]) || !ghostdag.count(new_path[k])) return false;
        }
        try {
            ensure_dag_state(new_path.back());
        } catch (...) {
            return false;
        }
        auto tip_state = dag_states.find(new_path.back());
        if (tip_state == dag_states.end()) return false;
        for (size_t k = from; k < new_path.size(); ++k) {
            const Hash& h = new_path[k];
            const Block& b = all_blocks.at(h);
            const GhostdagData& gd = ghostdag.at(h);
            by_hash[h] = b.height;
            blocks[b.height] = b;
            if (auto sit = dag_states.find(h); sit != dag_states.end()) snapshots[b.height] = sit->second;
            for (const auto& tx : b.txs) included.insert(tx.hash());
            auto add_merged = [&](const Hash& mh) {
                auto it = all_blocks.find(mh);
                if (it == all_blocks.end()) return;
                by_hash[mh] = it->second.height;
                for (const auto& tx : it->second.txs) included.insert(tx.hash());
            };
            for (const auto& mh : gd.mergeset_blues)
                if (mh != gd.selected_parent) add_merged(mh);
            for (const auto& mh : gd.mergeset_reds) add_merged(mh);
        }
        state = tip_state->second;
        virtual_tip = new_path.back();
        return true;
    }

    void install_selected_chain(const Hash& tip_hash) {
        // Never clear the selected chain for an empty tip hash.
        if (tip_hash == Hash{}) return;
        std::vector<Block> path;
        Hash cursor = tip_hash;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            auto it = all_blocks.find(cursor);
            if (it == all_blocks.end()) {
                if (snapshot_imported && !path.empty() && path.back().height == snapshot_base_height) break;
                throw Error("selected chain is missing a block");
            }
            path.push_back(it->second);
            auto gd = ghostdag.find(cursor);
            if (gd == ghostdag.end() || gd->second.selected_parent == Hash{}) break;
            cursor = gd->second.selected_parent;
        }
        std::reverse(path.begin(), path.end());
        blocks.clear();
        by_hash.clear();
        included.clear();
        snapshots.clear();
        if (snapshot_imported) {
            if (auto git = all_blocks.find(genesis_hash); git != all_blocks.end()) {
                blocks[0] = git->second;
                by_hash[genesis_hash] = 0;
            }
            for (const auto& h : snapshot_past_txs) included.insert(h);
        }
        const uint64_t horizon = path.empty() ? 0 : path.back().height;
        const uint64_t keep_from = horizon > kLiveStateWindow ? horizon - kLiveStateWindow : 0;
        for (const auto& b : path) {
            Hash h = b.hash();
            by_hash[h] = b.height;
            blocks[b.height] = b;
            if (b.height == 0 || b.height >= keep_from) {
                try {
                    snapshots[b.height] = ensure_dag_state(h);
                } catch (...) {
                }
            }
            for (const auto& tx : b.txs) included.insert(tx.hash());
        }
        // Mergeset transactions confirmed by the virtual also count as included.
        for (const auto& h : ghostdag_order(dag_view(), tip_hash)) {
            auto it = all_blocks.find(h);
            if (it == all_blocks.end()) continue;
            by_hash[h] = it->second.height;
            for (const auto& tx : it->second.txs) included.insert(tx.hash());
        }
        state = ensure_dag_state(tip_hash);
        virtual_tip = tip_hash;
        prune_live_memory();
    }

    void ensure_selected_chain_states() {
        if (blocks.empty()) return;
        snapshots[tip().height] = state;
        if (!snapshots.count(0)) snapshots[0] = snapshot_at(0);
    }

    void extend_selected_chain(const Hash& tip_hash) {
        auto path = selected_chain(tip_hash);
        if (path.empty()) throw Error("selected chain is missing a block");
        Hash old = virtual_tip;
        size_t start = 0;
        if (old != Hash{}) {
            auto old_path = selected_chain(old);
            if (!old_path.empty() && old_path.back() == old) start = old_path.size();
            if (start > path.size() || (start > 0 && path[start - 1] != old)) {
                install_selected_chain(tip_hash);
                return;
            }
        }
        for (size_t i = start; i < path.size(); ++i) {
            auto it = all_blocks.find(path[i]);
            if (it == all_blocks.end()) throw Error("selected chain is missing a block");
            const Block& b = it->second;
            by_hash[path[i]] = b.height;
            blocks[b.height] = b;
            try {
                snapshots[b.height] = ensure_dag_state(path[i]);
            } catch (...) {
            }
            for (const auto& tx : b.txs) included.insert(tx.hash());
            auto gd = ghostdag.find(path[i]);
            if (gd != ghostdag.end()) {
                for (const auto& m : gd->second.mergeset_blues) {
                    auto mit = all_blocks.find(m);
                    if (mit == all_blocks.end()) continue;
                    by_hash[m] = mit->second.height;
                    for (const auto& tx : mit->second.txs) included.insert(tx.hash());
                }
                for (const auto& m : gd->second.mergeset_reds) {
                    auto mit = all_blocks.find(m);
                    if (mit == all_blocks.end()) continue;
                    by_hash[m] = mit->second.height;
                    for (const auto& tx : mit->second.txs) included.insert(tx.hash());
                }
            }
        }
        state = ensure_dag_state(tip_hash);
        virtual_tip = tip_hash;
        prune_live_memory();
    }

    bool randomx_active(uint64_t height) const {
        return cfg.consensus.randomx_activation_height != kRandomXNever &&
               height >= cfg.consensus.randomx_activation_height;
    }

    uint32_t randomx_start_bits() const {
        if (cfg.consensus.randomx_start_bits != 0) return cfg.consensus.randomx_start_bits;
        if (cfg.network == NetworkKind::Regtest) return cfg.consensus.pow_limit_bits;
        return kRandomXMainnetStartBits;
    }

    uint32_t randomx_limit_bits() const {
        if (cfg.consensus.randomx_pow_limit_bits != 0) return cfg.consensus.randomx_pow_limit_bits;
        if (cfg.network == NetworkKind::Regtest) return cfg.consensus.pow_limit_bits;
        return kRandomXMainnetPowLimitBits;
    }

    Hash ancestor_hash(Hash start, uint64_t height) const {
        // Fast RAM walk via ghostdag + known_height avoids reading up to 2,112
        // pruned block bodies from LevelDB on every RandomX block.
        if (auto sh = all_blocks.known_height(start)) {
            Hash cur = start;
            uint64_t cur_h = *sh;
            bool ram_ok = true;
            while (cur_h > height) {
                auto gd = ghostdag.find(cur);
                if (gd == ghostdag.end() || gd->second.selected_parent == Hash{}) {
                    ram_ok = false;
                    break;
                }
                Hash next = gd->second.selected_parent;
                auto nh = all_blocks.known_height(next);
                if (!nh || *nh >= cur_h) {
                    ram_ok = false;
                    break;
                }
                cur = next;
                cur_h = *nh;
            }
            if (ram_ok) {
                if (cur_h != height) throw Error("chain does not contain height");
                return cur;
            }
        }
        auto it = all_blocks.find(start);
        if (it == all_blocks.end()) throw Error("missing block while walking ancestors");
        const Block* cursor = &it->second;
        while (cursor->height > height) {
            Hash next = cursor->parent;
            auto gd = ghostdag.find(cursor->hash());
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) next = gd->second.selected_parent;
            auto p = all_blocks.find(next);
            if (p == all_blocks.end()) throw Error("missing ancestor");
            cursor = &p->second;
        }
        if (cursor->height != height) throw Error("chain does not contain height");
        return cursor->hash();
    }

    Hash randomx_seed_for(uint64_t height, const Hash& parent) const {
        const uint64_t seed_h = randomx_seed_height(height, cfg.consensus.randomx_activation_height);
        if (seed_h == 0 && height < cfg.consensus.randomx_activation_height) return Hash{};
        if (parent == Hash{}) return genesis_hash;
        if (snapshot_imported && snapshot_has_rx_seed && seed_h == snapshot_rx_seed_height &&
            seed_h < snapshot_base_height) {
            return snapshot_rx_seed_hash;
        }
        return ancestor_hash(parent, seed_h);
    }

    uint32_t expected_bits(uint64_t height, const Hash& parent) const {
        auto params = cfg.consensus.pow();
        if (cfg.consensus.force_pow_limit) return params.pow_limit_bits;
        if (height == 0) return params.pow_limit_bits;
        auto it = all_blocks.find(parent);
        if (it == all_blocks.end()) throw Error("unknown parent while computing difficulty");
        uint32_t parent_bits = it->second.bits;
        uint64_t parent_time = it->second.timestamp_ms;
        Hash parent_hash = it->second.hash();
        const uint64_t activation = cfg.consensus.randomx_activation_height;
        uint32_t bits = parent_bits;
        if (activation != kRandomXNever && height == activation) bits = randomx_start_bits();
        else if (activation != kRandomXNever && height > activation) {
            params.pow_limit_bits = randomx_limit_bits();
            if (!(params.retarget_interval == 0 || height % params.retarget_interval != 0)) {
                uint64_t window = height - params.retarget_interval;
                // 14700 is mid-window (14112..16128). The first RandomX retarget at 16128
                // must ignore the SHA-256 prefix and measure only blocks 14700..16127.
                if (window < activation && activation > 0) {
                    uint64_t rx_blocks = height - activation;
                    if (rx_blocks != 0) {
                        uint64_t first_time = ancestor_time(parent_hash, activation - 1);
                        int64_t span = static_cast<int64_t>(parent_time / 1000) - static_cast<int64_t>(first_time / 1000);
                        PowParams partial = params;
                        partial.retarget_interval = rx_blocks;
                        bits = retarget_bits(parent_bits, span, partial);
                    }
                } else {
                    uint64_t first_time = ancestor_time(parent_hash, window);
                    int64_t span = static_cast<int64_t>(parent_time / 1000) - static_cast<int64_t>(first_time / 1000);
                    bits = retarget_bits(parent_bits, span, params);
                }
            }
        } else if (!(params.retarget_interval == 0 || height % params.retarget_interval != 0)) {
            uint64_t window = height - params.retarget_interval;
            uint64_t first_time = ancestor_time(parent_hash, window);
            int64_t span = static_cast<int64_t>(parent_time / 1000) - static_cast<int64_t>(first_time / 1000);
            bits = retarget_bits(parent_bits, span, params);
        }
        if (dag_active(height)) {
            uint32_t limit = randomx_active(height) ? randomx_limit_bits() : params.pow_limit_bits;
            if (height == cfg.consensus.dag_activation_height) return scale_bits(bits, kDagEmissionScale, 1, limit);
            return dag_next_bits(dag_view(), parent, parent_bits, limit);
        }
        return bits;
    }

    uint64_t ancestor_time(Hash start, uint64_t height) const {
        auto it = all_blocks.find(start);
        if (it == all_blocks.end()) throw Error("missing block while walking ancestors");
        const Block* cursor = &it->second;
        while (cursor->height > height) {
            Hash next = cursor->parent;
            auto gd = ghostdag.find(cursor->hash());
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) next = gd->second.selected_parent;
            auto p = all_blocks.find(next);
            if (p == all_blocks.end()) throw Error("missing ancestor");
            cursor = &p->second;
        }
        if (cursor->height != height) throw Error("chain does not contain height");
        return cursor->timestamp_ms;
    }

    // H-2: median timestamp (seconds) of up to the last 11 blocks ending at 'from'.
    uint64_t median_time_past(const Hash& from) const {
        std::vector<uint64_t> times;
        Hash cursor = from;
        for (int i = 0; i < 11; ++i) {
            auto it = all_blocks.find(cursor);
            if (it == all_blocks.end()) break;
            times.push_back(it->second.timestamp_ms / 1000);
            Hash next = it->second.parent;
            auto gd = ghostdag.find(cursor);
            if (gd != ghostdag.end() && gd->second.selected_parent != Hash{}) next = gd->second.selected_parent;
            if (next == Hash{}) break;
            cursor = next;
        }
        if (times.empty()) return 0;
        std::sort(times.begin(), times.end());
        return times[times.size() / 2];
    }

    void check_phase2_limits(const Block& block) const {
        if (!randomx_active(block.height)) return;
        const uint64_t weight = block_weight(block);
        if (weight > cfg.consensus.max_block_weight)
            throw Error("block weight exceeds the consensus limit");
        if (block.to_bytes().size() > cfg.consensus.max_block_bytes)
            throw Error("block size exceeds the consensus limit");
        for (const auto& tx : block.txs) {
            if (tx_weight(tx) > cfg.consensus.max_block_weight)
                throw Error("transaction weight exceeds the block limit");
        }
    }

    uint64_t min_fee_for(uint64_t height, const Hash& parent) const {
        if (!randomx_active(height)) return min_fee;
        if (parent == Hash{}) return std::max(min_fee, kBaseMinFee);
        FeeCursor cur = fee_cursor_of(parent);
        // fee_cursor_of stores the floor AFTER applying `parent`. That is the
        // floor used by the child, matching a full selected-parent walk.
        return std::max(min_fee, cur.floor);
    }

    uint64_t current_min_fee() const { return min_fee_for(tip().height + 1, tip().hash()); }

    struct PowJob {
        bool randomx = false;
        Hash seed{};
        uint32_t bits = 0;
        std::vector<uint8_t> header;
    };

    PowJob pow_job(const Block& block) const {
        PowJob job;
        job.bits = expected_bits(block.height, block.parent);
        if (block.bits != job.bits) throw Error("proof-of-work bits do not match the retarget");
        job.header = block.pow_preimage();
        job.randomx = randomx_active(block.height);
        if (job.randomx) job.seed = randomx_seed_for(block.height, block.parent);
        return job;
    }

    static void verify_pow_job(const PowJob& job) {
        if (job.randomx) {
            if (!randomx_header_meets(job.seed, job.header.data(), job.header.size(), job.bits))
                throw Error("proof of work is not valid");
        } else if (!header_meets(job.header.data(), job.header.size(), job.bits)) {
            throw Error("proof of work is not valid");
        }
    }

    void check_pow(const Block& block, bool skip_hash = false) const {
        auto job = pow_job(block);
        if (!skip_hash && !replaying_local) verify_pow_job(job);
        check_phase2_limits(block);
    }

    std::tuple<State, uint32_t, uint64_t> execute_coinbase(const Block& block) const {
        const bool pq_active = block.height >= cfg.consensus.pq_activation_height;
        const bool defi_active = block.height >= cfg.consensus.defi_activation_height;
        const bool stark_active = block.height >= cfg.consensus.stark_activation_height;
        if (!pq_active && is_pq_account(block.miner)) {
            throw Error("post-quantum miner payout address is not active yet");
        }
        const uint64_t need_fee = min_fee_for(block.height, block.parent);
        auto exec = execute(state, block.txs, cfg.chain_id, need_fee, parsed.federation, pq_active, defi_active, block.height,
                            stark_active, stark_pi_mldsa_ctx_active(block.height));
        uint64_t fees = 0;
        for (const auto& tx : block.txs) fees += tx.fee;
        State next = apply_coinbase(std::move(exec.state), block.miner, block.coinbase, fees, block.height, cfg.consensus.emission());
        return {std::move(next), exec.waves, fees};
    }

    void check_and_apply(Block block, const std::map<Hash, uint64_t>& received, bool persist) {
        // Body first (CVE-2012-2459): a mutated or mismatched body has the same hash as the real
        // block, so it must fail here, before anything else looks at it and before it can be stored.
        std::vector<Hash> hashes;
        check_block_body(block, cfg.consensus.fork1_height, &hashes, cfg.consensus.dag_activation_height);
        if (!dag_active(block.height) && block.parent_hashes.size() > 1)
            throw Error("multi-parent blocks are not active yet");
        const Block& tipb = tip();
        if (block.height != tipb.height + 1) throw Error("block height does not follow tip");
        if (block.parent != tipb.hash()) throw Error("parent hash mismatch");
        if (block.chain_id != cfg.chain_id) throw Error("block chain id mismatch");
        if (auto expect = checkpoint_hash(cfg.network, block.height)) {
            if (block.hash() != *expect) throw Error("block does not match the checkpoint");
        }
        const bool post_fork = block.height >= cfg.consensus.fork1_height;
        if (post_fork) {
            // H-2: median-time-past, 2h future drift, and BIP-94 time-warp limit.
            uint64_t ts = block.timestamp_ms / 1000;
            if (ts <= median_time_past(block.parent))
                throw Error("block time must be after the median of the last 11 blocks");
            if (ts > now_ms() / 1000 + 7200)
                throw Error("block time is more than 2 hours in the future");
            auto pp = cfg.consensus.pow();
            if (pp.retarget_interval && block.height % pp.retarget_interval == 0) {
                auto pit = all_blocks.find(block.parent);
                if (pit != all_blocks.end() && ts + 600 < pit->second.timestamp_ms / 1000)
                    throw Error("block time violates the time-warp limit");
            }
            // L-3: reject duplicate transactions (CVE-2012-2459 merkle mutation).
            std::set<Hash> seen;
            for (const auto& h : hashes)
                if (!seen.insert(h).second) throw Error("duplicate transaction in block");
        }
        check_pow(block, skip_pow_hash);
        // (C-2: the post-fork tx_root that binds the header fields was already checked above.)
        State before = state;
        Hash prev_tip_hash = tipb.hash();
        uint64_t prev_height = tipb.height;
        Hash prev_virtual = virtual_tip;
        std::vector<Hash> prev_tips(dag_tips.begin(), dag_tips.end());
        uint64_t prev_fee = current_min_fee();
        uint64_t prev_weight = block_weight(tipb);
        auto [next, waves, fees] = execute_coinbase(block);
        (void)fees;
        if (waves != block.waves) throw Error("wave count mismatch");
        if (next.root() != block.state_root) throw Error("state root mismatch");
        if (persist) store.commit_block(block.height, block.to_bytes(), hashes);
        Hash block_hash = block.hash();
        uint64_t height = block.height;
        Hash root = block.state_root;
        state = std::move(next);
        snapshots[height] = state;
        for (const auto& tx : block.txs) {
            Receipt r;
            r.tx_hash = tx.hash();
            r.block_height = height;
            r.block_hash = block_hash;
            r.state_root = root;
            auto it = received.find(tx.hash());
            r.latency_ms = it == received.end() ? 0 : block.timestamp_ms - it->second;
            if (sequencer && persist) r.preconf = Preconfirmation::sign(*sequencer, tx.hash(), block_hash, root, height).signature;
            receipts[tx.hash()] = r;
            rejections.erase(tx.hash());
        }
        Hash remembered = block.hash();
        auto parents = block_parents(block);
        remember(std::move(block));
        if (!parents.empty()) {
            if (!ghostdag.count(remembered) || !load_ghostdag_record(remembered, all_blocks.at(remembered)))
                ghostdag[remembered] = compute_ghostdag(all_blocks.at(remembered));
            dag_states[remembered] = state;
            note_tip(remembered, parents);
            virtual_tip = remembered;
            note_block_indexes(remembered, ghostdag[remembered]);
            if (persist) persist_dag_meta(remembered);
        }
        if (persist) record_undo(remembered, before, state, prev_tip_hash, prev_height, prev_virtual, prev_tips, prev_fee, prev_weight);
        else if (auto undo = load_undo(remembered)) undos[remembered] = *undo;
        if (persist) write_snapshot(false);
        prune_live_memory();
    }

    void record_undo(const Hash& hash, const State& before, const State& after, const Hash& prev_tip, uint64_t prev_height,
                     const Hash& prev_virtual, const std::vector<Hash>& prev_tips, uint64_t prev_fee, uint64_t prev_weight) {
        std::vector<Hash> executed;
        auto bit = all_blocks.find(hash);
        if (bit != all_blocks.end())
            for (const auto& tx : bit->second.txs) executed.push_back(tx.hash());
        uint64_t applied_weight = bit == all_blocks.end() ? 0 : block_weight(bit->second);
        BlockUndo undo = capture_undo(before, after, hash, prev_tip, prev_height, prev_virtual, prev_tips, prev_fee, prev_weight,
                                      applied_weight, executed);
        undos[hash] = undo;
        store.put_undo(hash, undo.to_bytes());
    }

    std::optional<BlockUndo> load_undo(const Hash& hash) const {
        if (auto it = undos.find(hash); it != undos.end()) return it->second;
        auto raw = store.get_undo(hash);
        if (!raw) return std::nullopt;
        try {
            BlockUndo undo = BlockUndo::from_bytes(*raw);
            undos[hash] = undo;
            return undo;
        } catch (...) {
            return std::nullopt;
        }
    }

    void drop_stale_batches(uint64_t common) {
        std::vector<LiveBatch> keep;
        for (auto& batch : batches) {
            if (batch.header.last_height > common) store.delete_batch(batch.header.number);
            else keep.push_back(std::move(batch));
        }
        batches = std::move(keep);
    }

    Hash tip_work() const {
        auto it = work.find(tip().hash());
        return it == work.end() ? Hash{} : it->second;
    }

    bool skip_pow_hash = false;

    bool accept_dag_block(Block block) {
        Hash hash = block.hash();
        if (block.parent_hashes.empty()) throw Error("DAG block is missing parent_hashes");
        if (block.parent_hashes.size() > kMaxDagParents) throw Error("too many DAG parents");
        if (security_v2_active(block.height)) {
            for (const auto& p : block.parent_hashes) {
                if (p == Hash{}) throw Error("DAG block contains zero parent hash");
            }
            if (canonical_dag_parents_enforced(cfg.network, block.height, true) &&
                block.parent_hashes != normalize_parents(block.parent_hashes))
                throw Error("DAG block parent_hashes must be canonically sorted and deduplicated");
        }
        if (block.chain_id != cfg.chain_id) throw Error("block chain id mismatch");
        auto parents = block_parents(block);
        for (const auto& p : parents)
            if (!all_blocks.count(p)) throw Error("block parent is not known");
        GhostdagData gd;
        if (replaying_local && load_ghostdag_record(hash, block)) gd = ghostdag[hash];
        else gd = compute_ghostdag(block);
        if (block.parent != gd.selected_parent) throw Error("parent hash mismatch");
        auto spit = all_blocks.find(gd.selected_parent);
        if (spit == all_blocks.end()) throw Error("block parent is not known");
        if (block.height != spit->second.height + 1)
            throw Error("block height does not follow tip");
        if (!dag_active(block.height)) {
            if (auto expect = checkpoint_hash(cfg.network, block.height)) {
                if (hash != *expect) throw Error("block does not match the checkpoint");
            }
        }
        if (block.height >= cfg.consensus.fork1_height) {
            uint64_t ts = block.timestamp_ms;
            // 1-second blocks share unix seconds, so the DAG median is in milliseconds.
            std::vector<uint64_t> times;
            Hash cursor = gd.selected_parent;
            for (int i = 0; i < 11; ++i) {
                auto it = all_blocks.find(cursor);
                if (it == all_blocks.end()) break;
                times.push_back(it->second.timestamp_ms);
                auto g = ghostdag.find(cursor);
                if (g == ghostdag.end() || g->second.selected_parent == Hash{}) break;
                cursor = g->second.selected_parent;
            }
            if (!times.empty()) {
                std::sort(times.begin(), times.end());
                if (ts <= times[times.size() / 2]) throw Error("block time must be after the median of the last 11 blocks");
            }
            const uint64_t max_future_ms = security_v2_active(block.height) ? 900ULL * 1000ULL : 7200ULL * 1000ULL;
            if (ts > now_ms() + max_future_ms)
                throw Error(security_v2_active(block.height) ? "block time is more than 15 minutes in the future"
                                                             : "block time is more than 2 hours in the future");
            std::set<Hash> seen;
            for (const auto& tx : block.txs)
                if (!seen.insert(tx.hash()).second) throw Error("duplicate transaction in block");
        }
        check_pow(block, skip_pow_hash);
        if (!cfg.consensus.pq_activation_height || block.height >= cfg.consensus.pq_activation_height) {
        } else if (is_pq_account(block.miner)) {
            throw Error("post-quantum miner payout address is not active yet");
        }
        State before = ensure_dag_state(gd.selected_parent);
        Hash prev_tip_hash = gd.selected_parent;
        uint64_t prev_height = all_blocks.at(gd.selected_parent).height;
        Hash prev_virtual = virtual_tip;
        std::vector<Hash> prev_tips(dag_tips.begin(), dag_tips.end());
        uint64_t prev_fee = min_fee_for(block.height, gd.selected_parent);
        uint64_t prev_weight = block_weight(all_blocks.at(gd.selected_parent));
        uint32_t computed_waves = 0;
        State next = execute_dag_block(block, gd, true, &computed_waves);
        if (computed_waves != block.waves) throw Error("wave count mismatch");
        if (next.root() != block.state_root) throw Error("state root mismatch");

        all_blocks.note(hash, block.height);
        all_blocks[hash] = block;
        ghostdag[hash] = gd;
        dag_states[hash] = next;
        by_hash[hash] = block.height;
        Hash parent_work{};
        auto wit = ghostdag.find(gd.selected_parent);
        if (wit != ghostdag.end()) parent_work = wit->second.blue_work;
        work[hash] = add_work(gd.blue_work, block_work(block.bits));
        (void)parent_work;
        {
            bool cp_bad = checkpoint_rejected.count(gd.selected_parent) != 0;
            if (!cp_bad) {
                if (auto expect = node_checkpoint_hash(block.height); expect && hash != *expect) cp_bad = true;
            }
            if (cp_bad) checkpoint_rejected.insert(hash);
        }
        note_tip(hash, parents);
        note_block_indexes(hash, gd);
        if (persist_accept) persist_dag_meta(hash);
        for (const auto& tx : block.txs) {
            Receipt r;
            r.tx_hash = tx.hash();
            r.block_height = block.height;
            r.block_hash = hash;
            r.state_root = block.state_root;
            r.latency_ms = 0;
            if (sequencer && persist_accept)
                r.preconf = Preconfirmation::sign(*sequencer, tx.hash(), hash, block.state_root, block.height).signature;
            receipts[tx.hash()] = r;
            rejections.erase(tx.hash());
        }

        if (persist_accept) record_undo(hash, before, next, prev_tip_hash, prev_height, prev_virtual, prev_tips, prev_fee, prev_weight);
        else load_undo(hash);

        Hash new_virtual = pick_virtual_tip();
        bool extended = new_virtual != virtual_tip;
        if (extended && persist_accept) {
            activate_virtual(new_virtual);
            persist_selected_chain_index();
            prune_mempool(now_ms());
            write_snapshot(false);
        } else if (extended && !persist_accept) {
            virtual_tip = new_virtual;
        }
        prune_live_memory();
        expire_stale_templates();
        return extended;
    }

    std::vector<Hash> selected_chain(const Hash& tip_hash) const {
        std::vector<Hash> path;
        Hash cursor = tip_hash;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            path.push_back(cursor);
            auto gd = ghostdag.find(cursor);
            if (gd == ghostdag.end() || gd->second.selected_parent == Hash{}) break;
            cursor = gd->second.selected_parent;
        }
        std::reverse(path.begin(), path.end());
        return path;
    }

    void activate_virtual(const Hash& new_virtual) {
        Hash old_virtual = virtual_tip;
        if (old_virtual == Hash{} || old_virtual == new_virtual) {
            install_selected_chain(new_virtual);
            return;
        }
        auto height_of = [&](const Hash& h) -> std::optional<uint64_t> {
            if (auto kh = all_blocks.known_height(h)) return *kh;
            if (auto it = all_blocks.find(h); it != all_blocks.end()) return it->second.height;
            return std::nullopt;
        };
        auto parent_of = [&](const Hash& h) -> Hash {
            auto gd = ghostdag.find(h);
            return gd == ghostdag.end() ? Hash{} : gd->second.selected_parent;
        };

        auto old_h_opt = height_of(old_virtual);
        auto new_h_opt = height_of(new_virtual);
        if (!old_h_opt || !new_h_opt) {
            install_selected_chain(new_virtual);
            return;
        }

        // Height-aligned LCA walk along selected_parent: O(1) for extensions,
        // O(reorg depth) for bounded reorgs, instead of walking to genesis twice.
        Hash old_cur = old_virtual;
        Hash new_cur = new_virtual;
        uint64_t old_h = *old_h_opt;
        uint64_t new_h = *new_h_opt;
        std::vector<Hash> old_suffix;  // tip -> LCA (exclusive of LCA)
        std::vector<Hash> new_suffix;  // tip -> LCA (exclusive of LCA)

        while (new_h > old_h && new_cur != Hash{} && new_cur != old_virtual) {
            new_suffix.push_back(new_cur);
            Hash next = parent_of(new_cur);
            auto nh = next == Hash{} ? std::nullopt : height_of(next);
            if (!nh || *nh >= new_h) break;
            new_cur = next;
            new_h = *nh;
        }
        auto suffix_violates_checkpoint = [&](const std::vector<Hash>& suffix) {
            for (const auto& h : suffix) {
                auto h_opt = height_of(h);
                if (!h_opt) continue;
                if (auto expect = node_checkpoint_hash(*h_opt)) {
                    if (h != *expect) return true;
                }
            }
            return false;
        };

        if (new_cur == old_virtual) {
            // Simple extension of the current selected chain: no disconnect.
            std::reverse(new_suffix.begin(), new_suffix.end());
            if (suffix_violates_checkpoint(new_suffix)) {
                log_line("warn", "refusing selected-chain extension that misses a checkpoint");
                return;
            }
            if (!extend_selected_chain_suffix(old_virtual, new_suffix)) install_selected_chain(new_virtual);
            return;
        }
        const uint64_t hi_cp = highest_checkpoint(cfg.network);
        const bool allow_deep_ibd_reorg = syncing_with_peers() && hi_cp > 0 && *old_h_opt < hi_cp;
        while (old_h > new_h && old_cur != Hash{} && old_cur != new_cur) {
            old_suffix.push_back(old_cur);
            if (!allow_deep_ibd_reorg && old_suffix.size() > kMaxReorgDepth) {
                log_line("warn", "refusing DAG reorg deeper than " + std::to_string(kMaxReorgDepth) + " selected blocks");
                return;
            }
            Hash next = parent_of(old_cur);
            auto nh = next == Hash{} ? std::nullopt : height_of(next);
            if (!nh || *nh >= old_h) break;
            old_cur = next;
            old_h = *nh;
        }
        while (old_cur != new_cur && old_cur != Hash{} && new_cur != Hash{}) {
            old_suffix.push_back(old_cur);
            new_suffix.push_back(new_cur);
            if (!allow_deep_ibd_reorg && old_suffix.size() > kMaxReorgDepth) {
                log_line("warn", "refusing DAG reorg deeper than " + std::to_string(kMaxReorgDepth) + " selected blocks");
                return;
            }
            old_cur = parent_of(old_cur);
            new_cur = parent_of(new_cur);
        }
        if (old_cur == Hash{} || old_cur != new_cur) {
            install_selected_chain(new_virtual);
            return;
        }

        const Hash lca = old_cur;
        std::reverse(new_suffix.begin(), new_suffix.end());
        for (const auto& h : old_suffix) {
            auto h_opt = height_of(h);
            if (h_opt && node_checkpoint_hash(*h_opt)) {
                log_line("warn", "refusing DAG reorg across a checkpoint");
                return;
            }
        }
        if (suffix_violates_checkpoint(new_suffix)) {
            log_line("warn", "refusing DAG reorg to a selected chain that misses a checkpoint");
            return;
        }
        uint64_t common_height = 0;
        if (auto cit = all_blocks.find(lca); cit != all_blocks.end()) common_height = cit->second.height;
        std::vector<Transaction> disconnected;
        for (auto it = old_suffix.rbegin(); it != old_suffix.rend(); ++it) {
            if (auto bit = all_blocks.find(*it); bit != all_blocks.end()) {
                for (const auto& tx : bit->second.txs) disconnected.push_back(tx);
            }
        }
        bool can_undo = true;
        for (const auto& h : old_suffix) {
            if (!load_undo(h)) {
                can_undo = false;
                break;
            }
        }
        if (!can_undo) {
            install_selected_chain(new_virtual);
            ++fallback_replay_reorgs_count;
            resurrect(disconnected, common_height);
            prune_mempool(now_ms());
            return;
        }
        try {
            for (const auto& h : old_suffix) {
                auto undo = load_undo(h);
                apply_undo(state, *undo);
            }
            for (const auto& h : new_suffix) {
                state = ensure_dag_state(h);
            }
            // Update the installed selected-chain window in place (O(reorg depth))
            // instead of walking back to genesis with install_selected_chain.
            for (uint64_t h = *old_h_opt; h > common_height; --h) blocks.erase(h);
            for (auto it = snapshots.upper_bound(common_height); it != snapshots.end();) it = snapshots.erase(it);
            auto new_past_txs = inclusive_past_txs_of(new_virtual);
            auto drop_disconnected_txs = [&](const Hash& bh) {
                auto bit = all_blocks.find(bh);
                if (bit == all_blocks.end()) return;
                for (const auto& tx : bit->second.txs) {
                    Hash th = tx.hash();
                    if (!new_past_txs->count(th)) included.erase(th);
                }
            };
            for (const auto& h : old_suffix) {
                drop_disconnected_txs(h);
                if (auto gdit = ghostdag.find(h); gdit != ghostdag.end()) {
                    for (const auto& mh : gdit->second.mergeset_blues)
                        if (mh != gdit->second.selected_parent) drop_disconnected_txs(mh);
                    for (const auto& mh : gdit->second.mergeset_reds) drop_disconnected_txs(mh);
                }
            }
            for (const auto& h : new_suffix) {
                const Block& b = all_blocks.at(h);
                const GhostdagData& gd = ghostdag.at(h);
                by_hash[h] = b.height;
                blocks[b.height] = b;
                if (auto sit = dag_states.find(h); sit != dag_states.end()) snapshots[b.height] = sit->second;
                for (const auto& tx : b.txs) included.insert(tx.hash());
                auto add_merged = [&](const Hash& mh) {
                    auto it = all_blocks.find(mh);
                    if (it == all_blocks.end()) return;
                    by_hash[mh] = it->second.height;
                    for (const auto& tx : it->second.txs) included.insert(tx.hash());
                };
                for (const auto& mh : gd.mergeset_blues)
                    if (mh != gd.selected_parent) add_merged(mh);
                for (const auto& mh : gd.mergeset_reds) add_merged(mh);
            }
            virtual_tip = new_virtual;
            if (state.root() != tip().state_root) throw Error("undo DAG reorg state root mismatch");
            ++undo_reorgs_count;
            resurrect(disconnected, common_height);
            prune_mempool(now_ms());
        } catch (...) {
            install_selected_chain(old_virtual);
            throw;
        }
    }

    bool accept_block(Block block, bool pow_hash_done = false, bool from_peer = false) {
        Hash hash = block.hash();
        if (all_blocks.count(hash)) return false;
        skip_pow_hash = pow_hash_done;
        struct ClearSkip {
            bool& flag;
            ~ClearSkip() { flag = false; }
        } clear_skip{skip_pow_hash};
        struct NotePeerProgress {
            Node* node;
            uint64_t before;
            bool from_peer;
            ~NotePeerProgress() {
                if (from_peer && node->tip().height > before) node->note_peer_chain_progress();
            }
        } note_progress{this, tip().height, from_peer};
        // Every block that gets into all_blocks has passed the body check, so a stored block always
        // matches its hash. A mutated twin therefore never shadows the real block (the old code stored
        // side blocks after the PoW check only, so one could poison a branch and make a later reorg fail).
        // Nothing is remembered about a rejected body: the real block has the same hash.
        check_block_body(block, cfg.consensus.fork1_height, nullptr, cfg.consensus.dag_activation_height);
        if (!dag_active(block.height) && (block.parent_hashes.size() > 1 || !block.parent_hashes.empty()))
            throw Error("multi-parent blocks are not active yet");
        if (dag_active(block.height)) return accept_dag_block(std::move(block));
        if (block.parent == tip().hash()) {
            check_and_apply(std::move(block), {}, true);
            prune_mempool(now_ms());
            expire_stale_templates();
            return true;
        }
        if (block.parent != Hash{} && !all_blocks.count(block.parent)) throw Error("block parent is not known");
        check_pow(block, skip_pow_hash);
        // A block at a checkpointed height must match the checkpoint, even on a side branch (H-3/H-4).
        if (auto expect = checkpoint_hash(cfg.network, block.height)) {
            if (hash != *expect) throw Error("side block does not match the checkpoint");
        }
        Hash parent_work{};
        if (block.parent != Hash{}) {
            auto it = work.find(block.parent);
            if (it != work.end()) parent_work = it->second;
        }
        Hash w = add_work(parent_work, block_work(block.bits));
        // Bound memory: a side block that cannot outweigh the tip is only kept while the
        // off-chain set is small, so valid-PoW spam cannot grow memory without bound (C-2).
        if (!(w > tip_work()) && all_blocks.known_size() > static_cast<size_t>(tip().height) + 1024)
            return false;
        work[hash] = w;
        all_blocks.note(hash, block.height);
        all_blocks[hash] = block;
        // Only switch to a heavier branch that also clears the minimum-chain-work floor (H-3/H-4).
        if (w > tip_work() && !(w < min_chain_work(cfg.network))) {
            reorg_to(hash);
            expire_stale_templates();
            return true;
        }
        expire_stale_templates();
        return false;
    }

    void reorg_to(Hash new_tip) {
        std::vector<Block> path;
        Hash cursor = new_tip;
        while (true) {
            auto it = all_blocks.find(cursor);
            if (it == all_blocks.end()) throw Error("reorg is missing a block");
            Hash parent = it->second.parent;
            path.push_back(it->second);
            if (parent == Hash{}) break;
            cursor = parent;
        }
        std::reverse(path.begin(), path.end());
        // Max reorg depth (H-3/H-4): find the highest shared height, refuse to rewrite too much.
        uint64_t common = 0;
        for (size_t i = 0; i < path.size(); ++i) {
            auto bit = blocks.find(path[i].height);
            if (bit != blocks.end() && bit->second.hash() == path[i].hash()) common = path[i].height;
            else break;
        }
        uint64_t cur_height = tip().height;
        if (cur_height > common && cur_height - common > kMaxReorgDepth)
            throw Error("reorg deeper than the max allowed depth");
        // Atomicity (C-2/H-1): rebuild into a validated view; restore on any failure so a
        // bad branch can never leave the node with a half-applied chain.
        auto b_blocks = blocks; auto b_by_hash = by_hash; auto b_included = included;
        auto b_receipts = receipts; auto b_snapshots = snapshots; auto b_withdrawals = withdrawals;
        auto b_state = state; auto b_virtual = virtual_tip; auto b_tips = dag_tips; auto b_batches = batches;
        // Txs in the blocks this reorg disconnects go back to the mempool if still valid.
        std::vector<Transaction> disconnected;
        for (uint64_t h = common + 1; h <= cur_height; ++h)
            if (auto bit = blocks.find(h); bit != blocks.end())
                for (const auto& t : bit->second.txs) disconnected.push_back(t);
        bool can_undo = common < cur_height;
        for (uint64_t h = common + 1; can_undo && h <= cur_height; ++h) {
            auto bit = blocks.find(h);
            if (bit == blocks.end() || !load_undo(bit->second.hash())) can_undo = false;
        }
        try {
            if (can_undo) {
                while (tip().height > common) {
                    Block gone = tip();
                    Hash gh = gone.hash();
                    auto undo = load_undo(gh);
                    if (!undo) throw Error("missing undo during rollback");
                    apply_undo(state, *undo);
                    for (const auto& tx : gone.txs) {
                        included.erase(tx.hash());
                        receipts.erase(tx.hash());
                        withdrawals.erase(tx.hash());
                    }
                    snapshots.erase(gone.height);
                    by_hash.erase(gh);
                    blocks.erase(gone.height);
                    virtual_tip = undo->prev_virtual_tip == Hash{} ? tip().hash() : undo->prev_virtual_tip;
                    if (!undo->prev_dag_tips.empty()) {
                        dag_tips.clear();
                        for (const auto& t : undo->prev_dag_tips) dag_tips.insert(t);
                    }
                }
                if (state.root() != blocks.at(common).state_root) throw Error("undo rollback state root mismatch");
                for (size_t i = 0; i < path.size(); ++i)
                    if (path[i].height > common) check_and_apply(path[i], {}, false);
                if (state.root() != tip().state_root) throw Error("undo reorg state root mismatch");
                ++undo_reorgs_count;
            } else {
                blocks.clear(); by_hash.clear(); included.clear();
                receipts.clear(); snapshots.clear(); withdrawals.clear();
                install_genesis(path.front(), false);
                for (size_t i = 1; i < path.size(); ++i) check_and_apply(path[i], {}, false);
                ++fallback_replay_reorgs_count;
            }
        } catch (...) {
            blocks = std::move(b_blocks); by_hash = std::move(b_by_hash); included = std::move(b_included);
            receipts = std::move(b_receipts); snapshots = std::move(b_snapshots);
            withdrawals = std::move(b_withdrawals); state = std::move(b_state);
            virtual_tip = b_virtual; dag_tips = std::move(b_tips); batches = std::move(b_batches);
            throw;
        }
        drop_stale_batches(common);
        // Validated: persist the new canonical branch so a restart loads it (H-1).
        // Blocks at or below the fork point are unchanged, so only the new branch is written.
        persist_selected_chain_index();
        size_t back = resurrect(disconnected, common);
        prune_mempool(now_ms());
        log_line("info", "reorg to height " + std::to_string(tip().height) + " (fork at " + std::to_string(common) +
                             ", " + std::to_string(disconnected.size()) + " txs disconnected, " + std::to_string(back) +
                             " back in mempool)");
    }

    // Re-admit txs from disconnected blocks. A disconnected tx was already confirmed once, so it wins
    // over a mempool tx that spends the same (sender, nonce); that one is kept as a recorded conflict.
    size_t resurrect(const std::vector<Transaction>& txs, uint64_t common) {
        size_t back = 0;
        for (const auto& tx : txs) {
            Hash h = tx.hash();
            if (included.count(h) || in_mempool(h)) continue;
            for (auto it = mempool.begin(); it != mempool.end(); ++it) {
                if (it->tx.sender == tx.sender && it->tx.nonce == tx.nonce && it->tx.hash() != h) {
                    Transaction loser = it->tx;
                    store.delete_mempool(loser.hash());
                    mempool.erase(it);
                    record_conflict(h, loser);
                    break;
                }
            }
            auto res = try_admit(tx, true, 0, false);
            if (res.code == AdmitCode::Accepted) {
                ++back;
            } else if (res.code == AdmitCode::Rejected) {
                // The new branch confirmed a different tx with the same (sender, nonce): flag it.
                for (uint64_t ht = common + 1; ht <= tip().height; ++ht) {
                    auto bit = blocks.find(ht);
                    if (bit == blocks.end()) continue;
                    for (const auto& other : bit->second.txs)
                        if (other.sender == tx.sender && other.nonce == tx.nonce && other.hash() != h) record_conflict(other.hash(), tx);
                }
            }
        }
        return back;
    }

    bool in_mempool(const Hash& h) const {
        for (const auto& m : mempool)
            if (m.tx.hash() == h) return true;
        return false;
    }
    const Transaction* mempool_tx(const Hash& h) const {
        for (const auto& m : mempool)
            if (m.tx.hash() == h) return &m.tx;
        return nullptr;
    }

    void note_seen(const Hash& h, uint64_t peer, bool local) {
        auto [it, fresh] = seen_txs.try_emplace(h);
        if (fresh) it->second.first_seen_ms = now_ms();
        if (peer && it->second.peers.size() < kMaxSeenPeers) it->second.peers.insert(peer);
        if (local) it->second.local = true;
        if (fresh && seen_txs.size() > kMaxSeenTxs) prune_seen();
    }
    void prune_seen() {
        std::set<Hash> keep;
        for (const auto& m : mempool) keep.insert(m.tx.hash());
        std::vector<std::pair<uint64_t, Hash>> order;
        for (const auto& [h, s] : seen_txs)
            if (!keep.count(h)) order.emplace_back(s.first_seen_ms, h);
        std::sort(order.begin(), order.end());
        size_t target = kMaxSeenTxs * 4 / 5;
        for (const auto& [t, h] : order) {
            if (seen_txs.size() <= target) break;
            seen_txs.erase(h);
        }
    }

    // Two different signed txs for the same (sender, nonce). Returns true the first time 'tx' is seen
    // in that slot, so the caller relays it once and the conflict becomes visible network-wide.
    bool record_conflict(const Hash& existing, const Transaction& tx) {
        Hash h = tx.hash();
        auto slot = std::make_pair(tx.sender, tx.nonce);
        auto [sit, fresh_slot] = nonce_slots.try_emplace(slot);
        if (fresh_slot) {
            slot_order.push_back(slot);
            while (slot_order.size() > kMaxConflictSlots) {
                auto old = slot_order.front();
                slot_order.pop_front();
                if (auto o = nonce_slots.find(old); o != nonce_slots.end()) {
                    for (const auto& oh : o->second) {
                        conflicted.erase(oh);
                        conflict_txs.erase(oh);
                    }
                    nonce_slots.erase(o);
                }
            }
            sit = nonce_slots.find(slot);
            if (sit == nonce_slots.end()) return false;
        }
        sit->second.insert(existing);
        conflicted[existing] = slot;
        if (sit->second.count(h)) return false;
        if (sit->second.size() >= kMaxPerConflictSlot) return false;
        sit->second.insert(h);
        conflicted[h] = slot;
        if (!in_mempool(h)) {
            while (conflict_txs.size() >= kMaxConflictTxs) conflict_txs.erase(conflict_txs.begin());
            conflict_txs[h] = tx;
        }
        log_line("warn", "conflicting tx " + hex_encode(h).substr(0, 16) + " spends the same nonce as " + hex_encode(existing).substr(0, 16));
        return true;
    }

    void evict_mempool_tx(const Hash& h, const std::string& reason) {
        store.delete_mempool(h);
        if (!receipts.count(h)) rejections[h] = reason;
        log_line("warn", "evicted mempool tx " + hex_encode(h).substr(0, 16) + ": " + reason);
    }

    // Re-check one pending tx against the next block (tip+1): ML-DSA context and STARK
    // public-input version. Full STARK verification runs only when that rule version
    // changed, and it spends the existing mempool proof-size cap and verify budget.
    // Returns false when the STARK budget is exhausted and the tx must stay for a later pass.
    bool mempool_tx_valid_for_next_block(const Transaction& tx, bool rules_v3, bool reverify_stark, uint64_t now,
                                         std::string& reason) {
        try {
            tx.verify_signature(rules_v3);
        } catch (...) {
            reason = rules_v3 ? "ML-DSA signature does not use TachyonCoin/tx/v6"
                              : "ML-DSA signature uses TachyonCoin/tx/v6 before activation";
            return false;
        }
        if (!tx.is_stark()) return true;
        try {
            admission_check_stark_structure(tx, rules_v3, cfg.mempool.max_stark_proof_bytes);
        } catch (const std::exception& e) {
            reason = e.what();
            return false;
        }
        if (!reverify_stark || !stark_op_carries_proof(tx.stark_op)) return true;
        if (!stark_budget_allows(0, true, now)) {
            reason = "stark verification budget exceeded";
            return false;
        }
        stark_budget_consume(0, true);
        try {
            admission_verify_stark_proof(tx, rules_v3, cfg.mempool.max_stark_proof_bytes);
        } catch (const std::exception& e) {
            reason = e.what();
            return false;
        }
        return true;
    }

    // Drop mempool txs that a block already included, whose nonce is now used, that expired,
    // or that fail the next-block ML-DSA context / STARK public-input rules.
    // Relay bookkeeping only: block validity never looks at the mempool.
    void prune_mempool(uint64_t now) {
        last_pruned_tip = tip().hash();
        last_prune_ms = now;
        const uint64_t next_h = tip().height + 1;
        const bool rules_v3 = next_h >= cfg.consensus.stark_pi_mldsa_ctx_activation_height;
        const bool rules_changed = !last_mempool_rules_v3.has_value() || *last_mempool_rules_v3 != rules_v3;
        std::vector<MempoolTx> keep;
        std::vector<Transaction> replaced;  // nonce used by a different confirmed tx
        keep.reserve(mempool.size());
        bool deferred_stark = false;
        for (auto& m : mempool) {
            Hash h = m.tx.hash();
            bool mined = included.count(h) != 0;
            bool stale = !mined && m.tx.nonce < state.account(m.tx.sender).nonce;
            bool expired = m.received_ms && now > m.received_ms && now - m.received_ms > kMempoolExpiryMs;
            if (mined || stale || expired) {
                store.delete_mempool(h);
                if (stale) replaced.push_back(m.tx);
                continue;
            }
            std::string reason;
            if (!mempool_tx_valid_for_next_block(m.tx, rules_v3, rules_changed, now, reason)) {
                if (reason == "stark verification budget exceeded") {
                    deferred_stark = true;
                    keep.push_back(std::move(m));
                    continue;
                }
                evict_mempool_tx(h, reason);
                continue;
            }
            keep.push_back(std::move(m));
        }
        mempool = std::move(keep);
        if (!deferred_stark) last_mempool_rules_v3 = rules_v3;
        // A pending tx whose nonce was taken by a different confirmed tx was double-spent: flag it.
        uint64_t th = tip().height;
        for (const auto& tx : replaced) {
            Hash h = tx.hash();
            for (uint64_t ht = th; ht > 0 && th - ht < kMaxReorgDepth; --ht) {
                auto bit = blocks.find(ht);
                if (bit == blocks.end()) break;
                bool hit = false;
                for (const auto& other : bit->second.txs)
                    if (other.sender == tx.sender && other.nonce == tx.nonce && other.hash() != h) {
                        record_conflict(other.hash(), tx);
                        hit = true;
                    }
                if (hit) break;
            }
        }
        for (auto it = conflict_txs.begin(); it != conflict_txs.end();) {
            if (it->second.nonce < state.account(it->second.sender).nonce) it = conflict_txs.erase(it);
            else ++it;
        }
    }
    void maybe_prune(uint64_t now) {
        if (tip().hash() != last_pruned_tip || now - last_prune_ms > 30000) prune_mempool(now);
    }

    void refresh_stark_budget(uint64_t now) {
        const uint64_t window = cfg.mempool.stark_verify_window_ms == 0 ? 1000 : cfg.mempool.stark_verify_window_ms;
        if (stark_budget_window_start_ms == 0 || now < stark_budget_window_start_ms ||
            now - stark_budget_window_start_ms >= window) {
            stark_budget_window_start_ms = now;
            stark_budget_global_used = 0;
            stark_budget_local_used = 0;
            stark_budget_peer_used.clear();
        }
    }

    bool stark_budget_allows(uint64_t peer, bool local, uint64_t now) {
        refresh_stark_budget(now);
        const uint32_t global_cap = cfg.mempool.stark_verify_global_budget;
        const uint32_t local_reserve = cfg.mempool.stark_verify_local_reserve;
        if (local) return stark_budget_global_used < global_cap + local_reserve;
        if (stark_budget_global_used >= global_cap) return false;
        const uint32_t peer_cap = cfg.mempool.stark_verify_peer_budget;
        if (stark_budget_peer_used[peer] >= peer_cap) return false;
        return true;
    }

    void stark_budget_consume(uint64_t peer, bool local) {
        ++stark_budget_global_used;
        if (local) ++stark_budget_local_used;
        else ++stark_budget_peer_used[peer];
    }

    AdmitResult try_admit(Transaction tx, bool persist, uint64_t peer, bool local, bool enforce_budget = true) {
        Hash hash = tx.hash();
        if (included.count(hash)) {
            if (peer || local) note_seen(hash, peer, local);
            return {AdmitCode::Known, hash, "transaction is already in a block"};
        }
        if (in_mempool(hash)) {
            if (peer || local) note_seen(hash, peer, local);
            return {AdmitCode::Known, hash, "transaction is already in the mempool"};
        }
        if (conflict_txs.count(hash)) {
            if (peer || local) note_seen(hash, peer, local);
            return {AdmitCode::ConflictKnown, hash, "that nonce is already pending"};
        }
        if (mempool.size() >= kMaxMempool) return {AdmitCode::Rejected, hash, "mempool is full"};
        const uint64_t next_h = tip().height + 1;
        const bool pq_active = next_h >= cfg.consensus.pq_activation_height;
        const bool defi_active = next_h >= cfg.consensus.defi_activation_height;
        const bool stark_active = next_h >= cfg.consensus.stark_activation_height;
        // Cheap structural checks first so junk cannot occupy a mempool slot or
        // force a signature / STARK verification.
        const bool rules_v3 = next_h >= cfg.consensus.stark_pi_mldsa_ctx_activation_height;
        try {
            static_check_cheap(tx, cfg.chain_id, current_min_fee(), parsed.federation, pq_active, defi_active, stark_active);
        } catch (const std::exception& e) {
            return {AdmitCode::Invalid, hash, e.what()};
        }
        uint64_t cur = state.account(tx.sender).nonce;
        if (tx.nonce < cur) return {AdmitCode::Rejected, hash, "nonce too low: account is at " + std::to_string(cur)};
        if (tx.nonce > cur + 32) return {AdmitCode::Rejected, hash, "nonce is too far ahead of the account"};
        if (tx.is_stark()) {
            try {
                admission_check_stark_structure(tx, rules_v3, cfg.mempool.max_stark_proof_bytes);
            } catch (const std::exception& e) {
                return {AdmitCode::Invalid, hash, e.what()};
            }
        }
        try {
            tx.verify_signature(rules_v3);
        } catch (const Error& e) {
            if (std::string(e.what()) == "bad signature") return {AdmitCode::Invalid, hash, "signature invalid"};
            return {AdmitCode::Invalid, hash, "signature invalid"};
        } catch (const std::exception& e) {
            return {AdmitCode::Invalid, hash, "signature invalid"};
        }
        for (const auto& m : mempool) {
            if (m.tx.sender == tx.sender && m.tx.nonce == tx.nonce) {
                note_seen(hash, peer, local);
                bool fresh = record_conflict(m.tx.hash(), tx);
                return {fresh ? AdmitCode::ConflictNew : AdmitCode::ConflictKnown, hash, "that nonce is already pending"};
            }
        }
        try {
            const Account acct = state.account(tx.sender);
            uint64_t pending_tch = 0;
            uint64_t pending_xsat = 0;
            for (const auto& m : mempool) {
                if (m.tx.sender != tx.sender) continue;
                pending_tch = pending_tch > UINT64_MAX - tx_tch_debit(m.tx) ? UINT64_MAX : pending_tch + tx_tch_debit(m.tx);
                pending_xsat = pending_xsat > UINT64_MAX - tx_xsat_debit(m.tx) ? UINT64_MAX : pending_xsat + tx_xsat_debit(m.tx);
            }
            const uint64_t need_tch = tx_tch_debit(tx);
            const uint64_t need_xsat = tx_xsat_debit(tx);
            if (acct.balance < pending_tch || acct.balance - pending_tch < need_tch) {
                return {AdmitCode::Rejected, hash, "insufficient balance"};
            }
            if (acct.xsat < pending_xsat || acct.xsat - pending_xsat < need_xsat) {
                return {AdmitCode::Rejected, hash, "insufficient xSAT"};
            }
        } catch (const std::exception& e) {
            return {AdmitCode::Invalid, hash, e.what()};
        }
        if (tx.is_stark() && stark_op_carries_proof(tx.stark_op)) {
            if (enforce_budget && !stark_budget_allows(peer, local, now_ms())) {
                return {AdmitCode::Deferred, hash, "stark verification budget exceeded"};
            }
            if (enforce_budget) stark_budget_consume(peer, local);
            try {
                admission_verify_stark_proof(tx, rules_v3, cfg.mempool.max_stark_proof_bytes);
            } catch (const std::exception& e) {
                return {AdmitCode::Invalid, hash, e.what()};
            }
        } else if (tx.is_stark()) {
            try {
                admission_verify_stark_proof(tx, rules_v3, cfg.mempool.max_stark_proof_bytes);
            } catch (const std::exception& e) {
                return {AdmitCode::Invalid, hash, e.what()};
            }
        }
        note_seen(hash, peer, local);
        if (persist) store.put_mempool(hash, tx.to_bytes());
        mempool.push_back({std::move(tx), now_ms()});
        return {AdmitCode::Accepted, hash, ""};
    }

    Hash admit(Transaction tx, bool persist, bool local = true) {
        auto res = try_admit(std::move(tx), persist, 0, local);
        if (res.code != AdmitCode::Accepted) throw Error(res.error);
        return res.hash;
    }

    Hash enqueue_faucet(Pubkey to, uint64_t amount) {
        if (!cfg.is_leader() || !cfg.enable_faucet) throw Error("faucet is disabled on this node");
        if (!sequencer) throw Error("sequencer key is not configured");
        uint64_t available = state.account(sequencer->public_key).balance;
        const uint64_t fee_now = current_min_fee();
        if (available < amount + fee_now) throw Error("miner TCH balance cannot cover the faucet plus the fee");
        uint64_t nonce = state.account(sequencer->public_key).nonce;
        for (const auto& m : mempool)
            if (m.tx.sender == sequencer->public_key) nonce = std::max(nonce, m.tx.nonce + 1);
        auto tx = Transaction::transfer(sequencer->public_key, to, amount, fee_now, nonce, cfg.chain_id);
        tx.sign(*sequencer);
        return admit(std::move(tx), true);
    }

    void produce(uint64_t now, std::unique_lock<std::mutex>* lock = nullptr, bool force = false) {
        if (!cfg.is_leader()) return;
        // mine=false never hashes a block on the slot thread. Mempool transactions
        // stay pending until tachyoncoin_generate (or --mine / consensus.mine).
        if (!cfg.consensus.mine && !force) return;
        if (behind_connected_peers()) {
            if (force) throw Error("mining paused: node is behind connected peers");
            return;
        }
        uint64_t slot = cfg.slot_ms == 0 ? now : now / cfg.slot_ms;
        if (last_slot && *last_slot == slot) return;
        last_slot = slot;
        if (mempool.empty() && !cfg.consensus.mine && !force) return;
        std::map<Hash, uint64_t> received;
        std::vector<Transaction> pool;
        for (const auto& m : mempool) {
            received[m.tx.hash()] = m.received_ms;
            pool.push_back(m.tx);
        }
        const uint64_t next_h = tip().height + 1;
        const bool pq_active = next_h >= cfg.consensus.pq_activation_height;
        const bool defi_active = next_h >= cfg.consensus.defi_activation_height;
        const bool stark_active = next_h >= cfg.consensus.stark_activation_height;
        const bool rules_v3 = next_h >= cfg.consensus.stark_pi_mldsa_ctx_activation_height;
        const bool phase2 = randomx_active(next_h);
        const uint64_t need_fee = current_min_fee();
        auto prepared = prepare_block(state, pool, cfg.chain_id, need_fee, parsed.federation, cfg.max_txs_per_slot, pq_active,
                                      defi_active, next_h, phase2 ? cfg.consensus.max_block_weight : 0, phase2, stark_active,
                                      rules_v3);
        std::vector<Hash> remove;
        for (const auto& [hash, reason] : prepared.rejected) {
            if (hash != Hash{}) {
                if (!receipts.count(hash)) rejections[hash] = reason;
                remove.push_back(hash);
            }
        }
        if (prepared.txs.empty() && !cfg.consensus.mine && !force) {
            mempool.erase(std::remove_if(mempool.begin(), mempool.end(),
                                         [&](const MempoolTx& m) {
                                             return std::find(remove.begin(), remove.end(), m.tx.hash()) != remove.end();
                                         }),
                          mempool.end());
            for (const auto& h : remove) store.delete_mempool(h);
            return;
        }
        Hash parent = tip().hash();
        uint64_t height = tip().height + 1;
        std::vector<Hash> parents;
        if (dag_active(height)) {
            std::vector<std::pair<Hash, Hash>> ranked;
            for (const auto& t : dag_tips) {
                Hash w{};
                auto git = ghostdag.find(t);
                if (git != ghostdag.end()) w = git->second.blue_work;
                auto bit = all_blocks.find(t);
                if (bit != all_blocks.end()) w = add_work(w, block_work(bit->second.bits));
                ranked.push_back({w, t});
            }
            std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
                if (a.first != b.first) return a.first > b.first;
                return a.second < b.second;
            });
            // Always extend the selected parent. Extra tips are included only when the
            // resulting mergeset stays within the consensus bound, so a deep stale side
            // branch cannot make template construction throw "DAG mergeset exceeds...".
            Hash selected = pick_virtual_tip();
            if (!dag_tips.count(selected)) selected = ranked.empty() ? parent : ranked.front().second;
            parents.push_back(selected);
            auto view = dag_view();
            for (const auto& [w, h] : ranked) {
                (void)w;
                if (h == selected) continue;
                if (parents.size() >= kMaxDagParents) break;
                std::vector<Hash> trial = parents;
                trial.push_back(h);
                if (dag_mergeset_size(view, trial) > kDagMaxMergeset) continue;
                parents.push_back(h);
            }
            if (parents.empty()) parents.push_back(parent);
            parents = normalize_parents(std::move(parents));
            parent = selected_parent_hash(view, parents);
            height = all_blocks.at(parent).height + 1;
        }
        std::vector<Hash> tx_hashes;
        uint64_t fees = 0;
        for (const auto& tx : prepared.txs) {
            tx_hashes.push_back(tx.hash());
            fees += tx.fee;
        }
        auto emission = cfg.consensus.emission();
        Pubkey payer = cfg.miner_payout ? *cfg.miner_payout : parsed.sequencer;
        Block block;
        block.chain_id = cfg.chain_id;
        block.height = height;
        block.parent = parent;
        block.parent_hashes = parents;
        block.slot = slot;
        block.timestamp_ms = now;
        block.waves = prepared.waves;
        block.miner = payer;
        block.txs = prepared.txs;
        block.bits = expected_bits(height, parent);
        uint64_t coinbase = 0;
        State mined;
        if (dag_active(height)) {
            GhostdagData preview = ghostdag_run(dag_view(), parents, cfg.consensus.ghostdag_k, security_v2_active(height));
            // Rebuild the template on the post-mergeset state so waves and fees match acceptance.
            State pre = ensure_dag_state(preview.selected_parent);
            auto seen = past_tx_hashes(preview.selected_parent);
            apply_mergeset_state(pre, seen, preview, height);
            prepared = prepare_block(pre, pool, cfg.chain_id, min_fee_for(height, parent), parsed.federation,
                                     cfg.max_txs_per_slot, height >= cfg.consensus.pq_activation_height,
                                     height >= cfg.consensus.defi_activation_height, height,
                                     phase2 ? cfg.consensus.max_block_weight : 0, phase2,
                                     height >= cfg.consensus.stark_activation_height,
                                     height >= cfg.consensus.stark_pi_mldsa_ctx_activation_height);
            tx_hashes.clear();
            fees = 0;
            for (const auto& tx : prepared.txs) {
                tx_hashes.push_back(tx.hash());
                fees += tx.fee;
            }
            block.txs = prepared.txs;
            block.waves = prepared.waves;
            uint64_t subsidy = dag_blue_subsidy(emission, preview.blue_score, cfg.consensus.dag_activation_height,
                                                pre.tch_minted, true);
            coinbase = subsidy + fees;
            block.coinbase = coinbase;
            block.tx_root = dag_tx_root(block, tx_hashes);
            mined = execute_dag_block(block, preview, true);
            block.state_root = mined.root();
        } else {
            coinbase = subsidy_coinbase(state, fees, height, emission);
            mined = apply_coinbase(prepared.state, payer, coinbase, fees, height, emission);
            block.coinbase = coinbase;
            block.state_root = mined.root();
            block.tx_root = (height >= cfg.consensus.fork1_height) ? fork1_tx_root(block, tx_hashes)
                                                                  : merkle_root(tx_hashes);
        }
        const Hash rx_seed = phase2 ? randomx_seed_for(height, parent) : Hash{};
        bool mined_pow_checked = false;
        const Hash expected_tip = tip().hash();
        {
            struct UnlockGuard {
                std::unique_lock<std::mutex>* mu_lock;
                explicit UnlockGuard(std::unique_lock<std::mutex>* l) : mu_lock(l) {
                    if (mu_lock && mu_lock->owns_lock()) mu_lock->unlock();
                }
                ~UnlockGuard() {
                    if (mu_lock && !mu_lock->owns_lock()) mu_lock->lock();
                }
            } unlock_guard(lock);
            if (phase2) mine_block_randomx(block, rx_seed);
            else mine_block(block);
            // GB-70: check the mined header while the node mutex is still released.
            // accept_dag_block() re-hashed it with the light VM while holding the node
            // mutex. light_hash waits on g_mu, which mining threads hold across each
            // RandomX hash, so local RPC stalled behind that verification.
            try {
                if (phase2) {
                    auto pre = block.pow_preimage();
                    mined_pow_checked = randomx_header_meets(rx_seed, pre.data(), pre.size(), block.bits);
                } else {
                    mined_pow_checked = block.meets_pow();
                }
            } catch (...) {
                mined_pow_checked = false;
            }
        }
        if (!dag_active(height) && tip().hash() != expected_tip) {
            log_line("info", "discarded stale mined block at height " + std::to_string(height));
            return;
        }
        if (all_blocks.count(block.hash())) return;
        if (!sequencer) throw Error("leader is missing the sequencer key");
        block.sign(*sequencer);
        std::set<Hash> included_now;
        for (const auto& tx : block.txs) included_now.insert(tx.hash());
        const bool prev_skip_pow = skip_pow_hash;
        if (mined_pow_checked) skip_pow_hash = true;
        try {
            if (dag_active(height)) accept_dag_block(block);
            else check_and_apply(block, received, true);
        } catch (...) {
            skip_pow_hash = prev_skip_pow;
            throw;
        }
        skip_pow_hash = prev_skip_pow;
        std::vector<MempoolTx> next_pool;
        for (auto& m : mempool) {
            Hash h = m.tx.hash();
            if (included_now.count(h)) continue;
            if (std::find(remove.begin(), remove.end(), h) != remove.end()) continue;
            next_pool.push_back(std::move(m));
        }
        mempool = std::move(next_pool);
        for (const auto& h : remove)
            if (!included_now.count(h)) store.delete_mempool(h);
        expire_stale_templates();
        log_line("info", "mined block " + std::to_string(height) + " txs " + std::to_string(block.txs.size()) + mem_report());
        trim_heap_throttled();
    }

    Hash force_mine(uint64_t now, std::unique_lock<std::mutex>* lock = nullptr) {
        uint64_t before = tip().height;
        last_slot.reset();
        produce(now, lock, true);
        if (tip().height == before) throw Error("the miner did not extend the chain");
        return tip().hash();
    }

    struct BlockTemplateEntry {
        Block block;
        Hash rx_seed{};
        bool phase2 = false;
        uint64_t rx_seed_height = 0;
        std::map<Hash, uint64_t> received;
        std::vector<Hash> remove_mempool;
        uint64_t created_ms = 0;
        Hash chain_tip_hash{};
    };
    static constexpr size_t kMaxBlockTemplates = 256;
    // Reuse a live template while the tip, parent, miner, bits, and mempool snapshot
    // are unchanged so pool polling cannot evict the job a miner is still hashing.
    // Timestamp freshness is restored when this window elapses; older same-tip
    // templates stay submittable until the chain tip advances.
    static constexpr uint64_t kTemplateReuseMs = 5 * 60 * 1000;
    std::deque<std::string> template_order;
    std::map<std::string, BlockTemplateEntry> block_templates;
    uint64_t template_seq = 0;

    // Pool templates stay valid while the chain tip they were built on is still current
    // and their selected parent still matches a fresh template for this DAG state.
    // Comparing block.parent to tip().hash() is wrong after DAG activation: GHOSTDAG may
    // select a parent whose blue_work ranking differs from pick_virtual_tip().
    // P2P DAG merging uses accept_block() and is intentionally not gated here.
    bool template_is_stale(const BlockTemplateEntry& entry) const {
        if (blocks.empty()) return true;
        if (entry.chain_tip_hash != tip().hash()) return true;
        if (entry.block.parent != expected_template_parent()) return true;
        return false;
    }

    void expire_stale_templates() {
        if (blocks.empty() || block_templates.empty()) return;
        std::deque<std::string> kept;
        for (const auto& id : template_order) {
            auto it = block_templates.find(id);
            if (it == block_templates.end()) continue;
            if (template_is_stale(it->second)) {
                block_templates.erase(it);
                continue;
            }
            kept.push_back(id);
        }
        template_order.swap(kept);
    }

    nlohmann::json template_entry_json(const std::string& template_id, const BlockTemplateEntry& entry) const {
        const Block& block = entry.block;
        auto pre = block.pow_preimage();
        Hash target = compact_to_target(block.bits);
        char bits_hex_buf[16];
        std::snprintf(bits_hex_buf, sizeof(bits_hex_buf), "%08x", block.bits);
        return {
            {"template_id", template_id},
            {"height", block.height},
            {"prev_hash", hex_encode(block.parent)},
            {"chain_tip_hash", hex_encode(tip().hash())},
            {"tip_hash", hex_encode(tip().hash())},
            {"bits", block.bits},
            {"bits_hex", std::string(bits_hex_buf)},
            {"target_hex", hex_encode(target)},
            {"pow_algorithm", entry.phase2 ? "randomx" : "sha256d"},
            {"randomx_seed_hex", entry.phase2 ? hex_encode(entry.rx_seed) : ""},
            {"randomx_seed_height", entry.rx_seed_height},
            {"header_hex", hex_encode(pre.data(), pre.size())},
            {"nonce_offset", kNonceOffset},
            {"nonce_size", 4},
            {"timestamp_offset", 172},
            {"miner", encode_address(block.miner)},
            {"reward_base", std::to_string(block.coinbase)},
            {"tx_count", block.txs.size()},
            {"timestamp_ms", block.timestamp_ms},
            {"dag_active", dag_active(block.height)},
        };
    }

    bool template_matches_work(const BlockTemplateEntry& entry, const Pubkey& miner, const Hash& parent, uint64_t height,
                               uint32_t bits, const std::map<Hash, uint64_t>& received) const {
        if (template_is_stale(entry)) return false;
        if (entry.chain_tip_hash != tip().hash()) return false;
        if (entry.block.miner != miner || entry.block.parent != parent) return false;
        if (entry.block.height != height || entry.block.bits != bits) return false;
        // Compare the mempool snapshot, not the prepared tx list: DAG templates rebuild
        // transactions against the selected parent after the first prepare_block pass.
        if (entry.received.size() != received.size()) return false;
        for (const auto& [hash, _] : received) {
            if (!entry.received.count(hash)) return false;
        }
        return true;
    }

    nlohmann::json build_block_template(uint64_t now, std::optional<Pubkey> miner_override) {
        // Allow both leader and follower nodes (protected by rpc_token) to serve PoW block templates.
        if (behind_connected_peers()) throw Error("mining paused: node is behind connected peers");
        expire_stale_templates();
        uint64_t slot = cfg.slot_ms == 0 ? now : now / cfg.slot_ms;
        std::map<Hash, uint64_t> received;
        std::vector<Transaction> pool;
        for (const auto& m : mempool) {
            received[m.tx.hash()] = m.received_ms;
            pool.push_back(m.tx);
        }
        const uint64_t next_h = tip().height + 1;
        const bool pq_active = next_h >= cfg.consensus.pq_activation_height;
        const bool defi_active = next_h >= cfg.consensus.defi_activation_height;
        const bool stark_active = next_h >= cfg.consensus.stark_activation_height;
        const bool rules_v3 = next_h >= cfg.consensus.stark_pi_mldsa_ctx_activation_height;
        const bool phase2 = randomx_active(next_h);
        const uint64_t need_fee = current_min_fee();
        auto prepared = prepare_block(state, pool, cfg.chain_id, need_fee, parsed.federation, cfg.max_txs_per_slot, pq_active,
                                      defi_active, next_h, phase2 ? cfg.consensus.max_block_weight : 0, phase2, stark_active,
                                      rules_v3);
        std::vector<Hash> remove;
        for (const auto& [hash, reason] : prepared.rejected) {
            if (hash != Hash{}) {
                if (!receipts.count(hash)) rejections[hash] = reason;
                remove.push_back(hash);
            }
        }
        auto chosen = choose_template_parents();
        Hash parent = chosen.parent;
        uint64_t height = chosen.height;
        std::vector<Hash> parents = std::move(chosen.parents);
        std::vector<Hash> tx_hashes;
        uint64_t fees = 0;
        for (const auto& tx : prepared.txs) {
            tx_hashes.push_back(tx.hash());
            fees += tx.fee;
        }
        auto emission = cfg.consensus.emission();
        Pubkey payer = miner_override ? *miner_override : (cfg.miner_payout ? *cfg.miner_payout : parsed.sequencer);
        const uint32_t bits = expected_bits(height, parent);
        for (auto it = template_order.rbegin(); it != template_order.rend(); ++it) {
            auto found = block_templates.find(*it);
            if (found == block_templates.end()) continue;
            if (now < found->second.created_ms || now - found->second.created_ms > kTemplateReuseMs) continue;
            if (!template_matches_work(found->second, payer, parent, height, bits, received)) continue;
            return template_entry_json(*it, found->second);
        }
        Block block;
        block.chain_id = cfg.chain_id;
        block.height = height;
        block.parent = parent;
        block.parent_hashes = parents;
        block.slot = slot;
        block.timestamp_ms = now;
        block.waves = prepared.waves;
        block.miner = payer;
        block.txs = prepared.txs;
        block.bits = bits;
        block.nonce = 0;
        uint64_t coinbase = 0;
        State mined;
        if (dag_active(height)) {
            GhostdagData preview = ghostdag_run(dag_view(), parents, cfg.consensus.ghostdag_k, security_v2_active(height));
            State pre = ensure_dag_state(preview.selected_parent);
            auto seen = past_tx_hashes(preview.selected_parent);
            apply_mergeset_state(pre, seen, preview, height);
            prepared = prepare_block(pre, pool, cfg.chain_id, min_fee_for(height, parent), parsed.federation,
                                     cfg.max_txs_per_slot, height >= cfg.consensus.pq_activation_height,
                                     height >= cfg.consensus.defi_activation_height, height,
                                     phase2 ? cfg.consensus.max_block_weight : 0, phase2,
                                     height >= cfg.consensus.stark_activation_height,
                                     height >= cfg.consensus.stark_pi_mldsa_ctx_activation_height);
            tx_hashes.clear();
            fees = 0;
            for (const auto& tx : prepared.txs) {
                tx_hashes.push_back(tx.hash());
                fees += tx.fee;
            }
            block.txs = prepared.txs;
            block.waves = prepared.waves;
            uint64_t subsidy = dag_blue_subsidy(emission, preview.blue_score, cfg.consensus.dag_activation_height,
                                                pre.tch_minted, true);
            coinbase = subsidy + fees;
            block.coinbase = coinbase;
            block.tx_root = dag_tx_root(block, tx_hashes);
            mined = execute_dag_block(block, preview, true);
            block.state_root = mined.root();
        } else {
            coinbase = subsidy_coinbase(state, fees, height, emission);
            mined = apply_coinbase(prepared.state, payer, coinbase, fees, height, emission);
            block.coinbase = coinbase;
            block.state_root = mined.root();
            block.tx_root = (height >= cfg.consensus.fork1_height) ? fork1_tx_root(block, tx_hashes)
                                                                  : merkle_root(tx_hashes);
        }
        const bool block_phase2 = randomx_active(height);
        const Hash rx_seed = block_phase2 ? randomx_seed_for(height, parent) : Hash{};
        const uint64_t rx_seed_h =
            block_phase2 ? randomx_seed_height(height, cfg.consensus.randomx_activation_height) : 0;
        auto pre = block.pow_preimage();
        std::vector<uint8_t> id_buf = pre;
        uint64_t seq = ++template_seq;
        for (int i = 0; i < 8; ++i) id_buf.push_back(static_cast<uint8_t>(seq >> (8 * i)));
        Hash id_hash = sha256(id_buf);
        std::string template_id = hex_encode(id_hash.data(), 16);

        BlockTemplateEntry entry;
        entry.block = block;
        entry.rx_seed = rx_seed;
        entry.phase2 = block_phase2;
        entry.rx_seed_height = rx_seed_h;
        entry.received = std::move(received);
        entry.remove_mempool = std::move(remove);
        entry.created_ms = now;
        entry.chain_tip_hash = tip().hash();
        block_templates[template_id] = std::move(entry);
        template_order.push_back(template_id);
        expire_stale_templates();
        while (template_order.size() > kMaxBlockTemplates) {
            block_templates.erase(template_order.front());
            template_order.pop_front();
        }

        return template_entry_json(template_id, block_templates[template_id]);
    }

    std::pair<nlohmann::json, Hash> submit_block_template(const std::string& template_id, uint64_t nonce_val,
                                                          std::optional<uint64_t> timestamp_ms_opt) {
        // Allow both leader and follower nodes (protected by rpc_token) to accept valid PoW block submissions.
        if (nonce_val > 0xffffffffULL) throw Error("nonce must fit in uint32");
        expire_stale_templates();
        auto it = block_templates.find(template_id);
        if (it == block_templates.end()) throw Error("unknown or expired template_id");
        BlockTemplateEntry entry = it->second;
        Block block = entry.block;
        block.nonce = static_cast<uint32_t>(nonce_val);
        if (timestamp_ms_opt) block.timestamp_ms = *timestamp_ms_opt;

        auto pre = block.pow_preimage();
        bool pow_ok = entry.phase2 ? randomx_header_meets(entry.rx_seed, pre.data(), pre.size(), block.bits)
                                   : header_meets(pre.data(), pre.size(), block.bits);
        if (!pow_ok) throw Error("submitted block does not meet PoW target");

        // Reject templates whose chain tip has advanced, or whose selected parent is no
        // longer what a fresh template would choose. Do not require parent == tip().hash():
        // after DAG activation those hashes can differ while the tip is unchanged.
        // A later sibling must not replace the selected block at the same height just
        // because an old pool template was still cached.
        if (template_is_stale(entry)) {
            throw Error("stale block template: chain tip has advanced");
        }
        Hash bhash = block.hash();
        if (all_blocks.count(bhash)) throw Error("duplicate block");
        if (sequencer) block.sign(*sequencer);

        std::set<Hash> included_now;
        for (const auto& tx : block.txs) included_now.insert(tx.hash());
        bool extended = accept_block(block, true);

        std::vector<MempoolTx> next_pool;
        for (auto& m : mempool) {
            Hash h = m.tx.hash();
            if (included_now.count(h)) continue;
            if (std::find(entry.remove_mempool.begin(), entry.remove_mempool.end(), h) != entry.remove_mempool.end())
                continue;
            next_pool.push_back(std::move(m));
        }
        mempool = std::move(next_pool);
        for (const auto& h : entry.remove_mempool)
            if (!included_now.count(h)) store.delete_mempool(h);

        expire_stale_templates();
        log_line("info", "accepted pool block " + std::to_string(block.height) + " hash " + hex_encode(bhash) +
                             " txs " + std::to_string(block.txs.size()) + mem_report());
        trim_heap_throttled();
        nlohmann::json res = {
            {"accepted", true},
            {"extended", extended},
            {"block_hash", hex_encode(bhash)},
            {"height", block.height},
            {"coinbase", std::to_string(block.coinbase)},
            {"miner", encode_address(block.miner)},
        };
        return {res, bhash};
    }

    std::pair<nlohmann::json, Hash> submit_raw_block(const std::string& block_hex) {
        auto raw = hex_decode(block_hex);
        Block block = Block::from_bytes(raw);
        Hash bhash = block.hash();
        if (all_blocks.count(bhash)) throw Error("duplicate block");
        bool extended = accept_block(block, false);
        nlohmann::json res = {
            {"accepted", true},
            {"extended", extended},
            {"block_hash", hex_encode(bhash)},
            {"height", block.height},
            {"coinbase", std::to_string(block.coinbase)},
            {"miner", encode_address(block.miner)},
        };
        return {res, bhash};
    }

    struct SyncProgress {
        std::string phase = "synced";
        uint64_t height = 0;
        std::optional<uint64_t> peer_height;
        std::optional<double> progress_pct;
        double blocks_per_sec = 0.0;
        std::optional<int64_t> eta_seconds;
        bool syncing = false;
        bool stalled = false;
        int64_t stalled_seconds = 0;
    };

    mutable std::deque<std::pair<int64_t, uint64_t>> sync_samples;
    mutable uint64_t sync_last_height = 0;
    mutable int64_t sync_last_advance_ms = 0;
    mutable std::optional<uint64_t> sync_last_peer_height;
    int64_t sync_last_log_ms = 0;
    int64_t sync_last_stall_log_ms = 0;

    static int64_t steady_now_ms() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    static std::string format_eta(int64_t secs) {
        if (secs < 0) secs = 0;
        int64_t d = secs / 86400;
        int64_t h = (secs % 86400) / 3600;
        int64_t m = (secs % 3600) / 60;
        int64_t s = secs % 60;
        std::ostringstream os;
        if (d > 0) os << d << "d" << h << "h";
        else if (h > 0) os << h << "h" << std::setw(2) << std::setfill('0') << m << "m";
        else if (m > 0) os << m << "m" << std::setw(2) << std::setfill('0') << s << "s";
        else os << s << "s";
        return os.str();
    }

    SyncProgress sync_progress() {
        SyncProgress sp;
        const int64_t now_mono = steady_now_ms();
        sp.height = blocks.empty() ? 0 : tip().height;
        sp.peer_height = ready_peer_height_estimate();
        // A node that rejects historical blocks drops its peers, so the peer height
        // disappears exactly when the node is stuck. Keep the last height peers
        // reported so status still shows that the node is behind.
        if (sp.peer_height) sync_last_peer_height = sp.peer_height;
        else if (sync_last_peer_height) sp.peer_height = sync_last_peer_height;
        sp.syncing = syncing_with_peers();
        // mining_sync_should_pause() stops reporting catch-up once peer progress has been
        // idle for mining_sync_stall_ms, which is right for mining but wrong for status:
        // a node stuck far below its peers would be reported as synced. Status treats any
        // node more than kMiningSyncTolerance blocks behind its ready peers as syncing.
        const bool behind_peers = sp.peer_height && sp.height + kMiningSyncTolerance < *sp.peer_height;
        if (behind_peers) sp.syncing = true;

        if (sync_last_advance_ms == 0 || sp.height > sync_last_height) {
            sync_last_height = sp.height;
            sync_last_advance_ms = now_mono;
        }
        if (sync_samples.empty() || now_mono - sync_samples.back().first >= 500 || sp.height != sync_samples.back().second) {
            sync_samples.emplace_back(now_mono, sp.height);
        }
        while (sync_samples.size() > 2 && now_mono - sync_samples.front().first > 30000) {
            sync_samples.pop_front();
        }
        if (sync_samples.size() >= 2) {
            int64_t dt_ms = sync_samples.back().first - sync_samples.front().first;
            uint64_t dh = sync_samples.back().second > sync_samples.front().second
                              ? sync_samples.back().second - sync_samples.front().second
                              : 0;
            if (dt_ms >= 1000 && now_mono - sync_last_advance_ms < 15000) {
                sp.blocks_per_sec = static_cast<double>(dh) * 1000.0 / static_cast<double>(dt_ms);
            }
        }
        if (!sp.syncing) {
            sp.phase = "synced";
        } else if (sp.height < cfg.consensus.randomx_activation_height) {
            sp.phase = "pre-randomx";
        } else {
            sp.phase = "randomx";
        }
        if (sp.peer_height && *sp.peer_height > 0) {
            double pct = 100.0 * static_cast<double>(sp.height) / static_cast<double>(*sp.peer_height);
            sp.progress_pct = std::min(100.0, std::max(0.0, pct));
            if (sp.syncing && *sp.peer_height > sp.height && sp.blocks_per_sec > 0.01) {
                sp.eta_seconds = static_cast<int64_t>(
                    static_cast<double>(*sp.peer_height - sp.height) / sp.blocks_per_sec);
            }
        }
        if (sp.syncing && sync_last_advance_ms > 0) {
            int64_t idle_ms = now_mono - sync_last_advance_ms;
            if (idle_ms >= 30000) {
                sp.stalled = true;
                sp.stalled_seconds = idle_ms / 1000;
            }
        }
        return sp;
    }

    void maybe_log_sync_progress() {
        auto sp = sync_progress();
        if (!sp.syncing) return;
        const int64_t now_mono = steady_now_ms();
        if (sync_last_log_ms == 0 || now_mono - sync_last_log_ms >= 15000) {
            sync_last_log_ms = now_mono;
            std::ostringstream os;
            os << "sync: phase=" << sp.phase << " height=" << sp.height << "/";
            if (sp.peer_height) os << *sp.peer_height;
            else os << "?";
            if (sp.progress_pct) os << " (" << std::fixed << std::setprecision(1) << *sp.progress_pct << "%)";
            os << " rate=" << std::fixed << std::setprecision(2) << sp.blocks_per_sec << " blk/s";
            if (sp.eta_seconds) os << " eta=" << format_eta(*sp.eta_seconds);
            else os << " eta=?";
            log_line("info", os.str());
        }
        if (sp.stalled && (sync_last_stall_log_ms == 0 || now_mono - sync_last_stall_log_ms >= 30000)) {
            sync_last_stall_log_ms = now_mono;
            std::ostringstream os;
            os << "sync: stalled at height=" << sp.height << "/";
            if (sp.peer_height) os << *sp.peer_height;
            else os << "?";
            os << " for " << sp.stalled_seconds << "s";
            log_line("warn", os.str());
        }
    }

    void maybe_seal(uint64_t now) {
        if (!cfg.is_leader()) return;
        // On mainnet without Bitcoin anchoring, sealing local mock-prover DA batches
        // is unused and during IBD triggers repeated snapshot-replay errors once old
        // snapshots are pruned. Also pause sealing while catching up with peers.
        if (cfg.network == NetworkKind::Mainnet && (!cfg.bitcoin || !cfg.bitcoin->enable)) return;
        if (syncing_with_peers()) return;
        uint64_t first = batches.empty() ? 1 : batches.back().header.last_height + 1;
        uint64_t tip_h = tip().height;
        if (tip_h < first) return;
        uint64_t tx_count = 0;
        for (uint64_t h = first; h <= tip_h; ++h) {
            auto it = blocks.find(h);
            if (it != blocks.end()) tx_count += it->second.txs.size();
        }
        BatchPolicy policy{cfg.batch.max_blocks, cfg.batch.max_txs, cfg.batch.max_interval_ms};
        if (!should_seal(tip_h - first + 1, tx_count, now - last_seal_ms, policy)) return;
        seal(first, tip_h);
        last_seal_ms = now;
    }

    void seal(uint64_t first, uint64_t last) {
        uint64_t number = batches.empty() ? 1 : batches.back().header.number + 1;
        auto [header, proof, blob] = prove_range(first, last, number);
        Hash batch_hash = header.batch_hash();
        da.put(blob);
        LiveBatch live;
        live.header = header;
        live.batch_hash = batch_hash;
        live.proof = proof;
        live.finality = Finality::Proven;
        auto dumped = batch_json(live).dump();
        store.put_batch(number, std::vector<uint8_t>(dumped.begin(), dumped.end()));
        log_line("info", "proved batch " + std::to_string(number));
        batches.push_back(std::move(live));
    }

    std::tuple<BatchHeader, Proof, std::vector<uint8_t>> prove_range(uint64_t first, uint64_t last, uint64_t number) const {
        if (!prover_key) throw Error("prover key is required to seal a batch");
        State prev = snapshot_at(first - 1);
        State next = snapshot_at(last);
        DaBlob blob = blob_for(first, last, number, next);
        auto bytes = blob.to_bytes();
        BatchHeader header;
        header.chain_id = cfg.chain_id;
        header.number = number;
        header.first_height = first;
        header.last_height = last;
        header.prev_root = prev.root();
        header.new_root = next.root();
        std::vector<Hash> tx_hashes;
        for (uint64_t h = first; h <= last; ++h) {
            for (const auto& tx : blocks.at(h).txs) tx_hashes.push_back(tx.hash());
        }
        header.tx_root = merkle_root(tx_hashes);
        header.da_commitment = sha256(bytes);
        Statement st{header.prev_root, header.new_root, header.batch_hash(), header.da_commitment};
        Proof proof;
        prove_statement(*prover_key, st, proof);
        return {header, proof, bytes};
    }

    DaBlob blob_for(uint64_t first, uint64_t last, uint64_t number, const State& st) const {
        DaBlob blob;
        blob.chain_id = cfg.chain_id;
        blob.batch_number = number;
        blob.first_height = first;
        blob.last_height = last;
        blob.tch_minted = st.tch_minted;
        for (uint64_t h = first; h <= last; ++h)
            for (const auto& tx : blocks.at(h).txs) blob.tx_hashes.push_back(tx.hash());
        for (const auto& [addr, acct] : st.accounts) {
            if (acct.empty()) continue;
            blob.accounts.push_back({addr, acct.balance, acct.xsat, acct.nonce});
        }
        blob.deposits.assign(st.deposits.begin(), st.deposits.end());
        return blob;
    }
    std::vector<uint8_t> blob_bytes(uint64_t first, uint64_t last, uint64_t number) const {
        return blob_for(first, last, number, snapshot_at(last)).to_bytes();
    }
    void check_batch(const LiveBatch& live) const {
        auto st = snapshot_at(live.header.last_height);
        if (st.root() != live.header.new_root) throw Error("stored batch new_root mismatch");
        if (snapshot_at(live.header.first_height - 1).root() != live.header.prev_root) throw Error("stored batch prev_root mismatch");
        if (blob_for(live.header.first_height, live.header.last_height, live.header.number, st).commitment() != live.header.da_commitment)
            throw Error("stored batch data-availability commitment mismatch");
        if (live.header.batch_hash() != live.batch_hash) throw Error("stored batch hash mismatch");
        Statement statement{live.header.prev_root, live.header.new_root, live.batch_hash, live.header.da_commitment};
        verify_with_key(statement, live.proof, parsed.prover);
    }
    Finality finality_of(uint64_t height) const {
        for (auto it = batches.rbegin(); it != batches.rend(); ++it) {
            if (height >= it->header.first_height && height <= it->header.last_height) return it->finality;
        }
        return Finality::Soft;
    }

    void refresh_anchors(const std::vector<AnchorObservation>& anchors, const std::vector<TxObs>& obs) {
        uint64_t required = cfg.finality_confirmations;
        std::vector<uint64_t> changed;
        for (auto& batch : batches) {
            const AnchorObservation* found = nullptr;
            for (const auto& a : anchors) {
                if (a.commitment.batch_number == batch.header.number && a.commitment.batch_hash == batch.batch_hash &&
                    a.commitment.state_root == batch.header.new_root) {
                    if (!found || a.height >= found->height) found = &a;
                }
            }
            if (found) {
                batch.anchor_txid = found->txid;
                batch.confirmations = static_cast<int64_t>(found->confs);
                batch.finality = found->confs >= required ? Finality::Finalized : Finality::Anchored;
                changed.push_back(batch.header.number);
                continue;
            }
            if (!batch.anchor_txid) continue;
            const TxObs* observation = nullptr;
            for (const auto& o : obs)
                if (o.txid == *batch.anchor_txid) observation = &o;
            if (!observation) continue;
            if (observation->step.kind == FinalityStepKind::Conflicted) {
                uint64_t age = now_ms() - batch.anchor_sent_ms;
                if (batch.anchor_sent_ms == 0 || age > 5000) {
                    log_line("warn", "anchor " + *batch.anchor_txid + " for batch " + std::to_string(batch.header.number) +
                                         " left the settlement chain; will anchor again");
                    batch.history.push_back(*batch.anchor_txid);
                    batch.anchor_txid.reset();
                    batch.confirmations = -1;
                    batch.finality = Finality::Proven;
                    changed.push_back(batch.header.number);
                }
            } else if (observation->step.kind == FinalityStepKind::InMempool) {
                batch.finality = Finality::Broadcast;
                batch.confirmations = 0;
                changed.push_back(batch.header.number);
            } else if (observation->step.kind == FinalityStepKind::Anchored) {
                batch.finality = Finality::Anchored;
                batch.confirmations = static_cast<int64_t>(observation->step.confs);
                changed.push_back(batch.header.number);
            } else {
                batch.finality = Finality::Finalized;
                batch.confirmations = static_cast<int64_t>(observation->step.confs);
                changed.push_back(batch.header.number);
            }
        }
        for (auto number : changed) {
            for (const auto& batch : batches)
                if (batch.header.number == number) {
                    auto dumped = batch_json(batch).dump();
                    store.put_batch(number, std::vector<uint8_t>(dumped.begin(), dumped.end()));
                }
        }
    }

    void consider_deposits(const std::vector<SeenDeposit>& deposits) {
        if (!cfg.is_leader()) return;
        uint64_t required = cfg.finality_confirmations;
        std::vector<Hash> in_chain;
        for (const auto& d : deposits)
            if (d.txid_bytes != Hash{}) in_chain.push_back(d.txid_bytes);
        std::vector<Hash> credited(state.deposits.begin(), state.deposits.end());
        BridgeBook book;
        book.paused = bridge_paused;
        book.pause_reason = pause_reason;
        book.observe_credited(credited, in_chain);
        if (book.paused) {
            if (!bridge_paused) log_line("error", "bridge paused");
            bridge_paused = true;
            pause_reason = book.pause_reason;
            return;
        }
        if (!federation) return;
        uint64_t nonce = state.account(federation->public_key).nonce;
        for (const auto& m : mempool)
            if (m.tx.sender == federation->public_key) nonce = std::max(nonce, m.tx.nonce + 1);
        for (const auto& deposit : deposits) {
            if (deposit.confs < required || deposit.txid_bytes == Hash{}) continue;
            if (state.deposits.count(deposit.txid_bytes)) continue;
            bool pending = false;
            for (const auto& m : mempool)
                if (m.tx.btc_txid && *m.tx.btc_txid == deposit.txid_bytes) pending = true;
            if (pending || deposit.recipient == kSystemDepositsKey) continue;
            auto tx = Transaction::deposit(federation->public_key, deposit.recipient, deposit.sats, nonce, cfg.chain_id,
                                           deposit.txid_bytes);
            tx.sign(*federation);
            try {
                admit(std::move(tx), true);
                ++nonce;
            } catch (const std::exception& e) {
                log_line("warn", std::string("deposit not queued: ") + e.what());
            }
        }
    }

    std::optional<AnchorJob> take_anchor_job() {
        if (!cfg.is_leader() || btc_fatal || anchor_inflight) return std::nullopt;
        for (const auto& batch : batches) {
            if (batch.finality == Finality::Proven && !batch.anchor_txid) {
                AnchorCommitment c{batch.header.number, batch.header.new_root, batch.batch_hash};
                anchor_inflight = batch.header.number;
                return AnchorJob{batch.header.number, c.encode()};
            }
        }
        return std::nullopt;
    }
    void note_anchor(uint64_t number, const std::optional<std::string>& txid, const std::optional<std::string>& err) {
        anchor_inflight.reset();
        for (auto& batch : batches) {
            if (batch.header.number != number) continue;
            if (txid) {
                log_line("info", "anchored batch " + std::to_string(number) + " in " + *txid);
                batch.anchor_txid = txid;
                batch.finality = Finality::Broadcast;
                batch.confirmations = 0;
                batch.anchor_sent_ms = now_ms();
            } else {
                log_line("warn", "anchor broadcast failed: " + err.value_or(""));
                batch.finality = Finality::Proven;
                batch.anchor_txid.reset();
            }
            auto dumped = batch_json(batch).dump();
            store.put_batch(number, std::vector<uint8_t>(dumped.begin(), dumped.end()));
        }
    }

    std::optional<PayoutJob> take_payout() {
        if (!cfg.is_leader() || bridge_paused || btc_fatal || !cfg.bridge) return std::nullopt;
        if (cfg.bridge->sign_wifs.size() < cfg.bridge->threshold) return std::nullopt;
        const Withdrawal* candidate = nullptr;
        for (const auto& [hash, w] : withdrawals) {
            (void)hash;
            if (!w.payout_txid && !w.error && !inflight_payouts.count(w.tx_hash) && finality_of(w.height) == Finality::Finalized) {
                candidate = &w;
                break;
            }
        }
        if (!candidate) return std::nullopt;
        if (candidate->amount <= cfg.bridge->miner_fee_sats) {
            withdrawals[candidate->tx_hash].error = "withdrawal does not cover the settlement miner fee";
            return std::nullopt;
        }
        auto inputs = select_utxos(utxos, candidate->amount);
        if (!inputs) return std::nullopt;
        inflight_payouts.insert(candidate->tx_hash);
        for (const auto& input : *inputs) {
            utxos.erase(std::remove_if(utxos.begin(), utxos.end(),
                                       [&](const BridgeUtxo& u) { return u.txid == input.txid && u.vout == input.vout; }),
                        utxos.end());
        }
        return PayoutJob{candidate->tx_hash, candidate->btc_address, candidate->amount, *inputs};
    }
    void finish_payout(const Hash& hash, const std::optional<std::string>& txid, const std::string& err) {
        inflight_payouts.erase(hash);
        if (txid) {
            withdrawals[hash].payout_txid = txid;
            store.put_payout(hash, *txid);
            log_line("info", "paid withdrawal " + hex_encode(hash));
        } else {
            log_line("warn", "withdrawal payout failed: " + err);
        }
    }

    static std::optional<std::vector<BridgeUtxo>> select_utxos(std::vector<BridgeUtxo> utxos, uint64_t need) {
        std::sort(utxos.begin(), utxos.end(), [](const BridgeUtxo& a, const BridgeUtxo& b) {
            return std::tie(a.sats, a.vout) < std::tie(b.sats, b.vout);
        });
        for (const auto& u : utxos)
            if (u.sats >= need) return std::vector<BridgeUtxo>{u};
        std::vector<BridgeUtxo> chosen;
        uint64_t sum = 0;
        for (const auto& u : utxos) {
            sum += u.sats;
            chosen.push_back(u);
            if (sum >= need) return chosen;
        }
        return std::nullopt;
    }
};

}  // namespace detail

namespace {

using namespace detail;

// RPC server limits (hardening, not consensus).
static constexpr size_t kMaxRpcHeaderBytes = 16 * 1024;        // request line + headers
static constexpr size_t kMaxRpcBodyBytes = 1024 * 1024;        // 1 MB body cap (M-3)
static constexpr int kMaxRpcNesting = 64;                      // JSON nesting depth limit (H-1)
static constexpr int kRpcIoTimeoutSecs = 10;                   // socket read/write timeout (M-3)
static constexpr int kMaxRpcConnections = 32;                  // concurrent RPC connections (M-3)

struct HttpRequest {
    std::string headers;  // request line + header lines, as received
    std::string body;
};

struct HttpReject {
    int status;
    std::string message;
};

std::string lower_copy(std::string v) {
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return std::tolower(c); });
    return v;
}

std::string trim_copy(const std::string& v) {
    size_t a = v.find_first_not_of(" \t");
    if (a == std::string::npos) return "";
    size_t b = v.find_last_not_of(" \t\r");
    return v.substr(a, b - a + 1);
}

// Collects the values of one header (lower-case name), in order.
std::vector<std::string> header_values(const std::string& headers, const std::string& name) {
    std::vector<std::string> out;
    std::istringstream in(headers);
    std::string line;
    std::getline(in, line);  // request line
    while (std::getline(in, line)) {
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        if (lower_copy(trim_copy(line.substr(0, colon))) == name) out.push_back(trim_copy(line.substr(colon + 1)));
    }
    return out;
}

bool is_loopback_host_name(std::string name) {
    name = lower_copy(trim_copy(name));
    if (name.size() >= 2 && name.front() == '[' && name.back() == ']') name = name.substr(1, name.size() - 2);
    return name == "127.0.0.1" || name == "localhost" || name == "::1";
}

// "host[:port]" with an optional [ipv6] form. Returns the host part.
std::string host_without_port(const std::string& value) {
    std::string v = trim_copy(value);
    if (!v.empty() && v.front() == '[') {
        auto close = v.find(']');
        return close == std::string::npos ? v : v.substr(0, close + 1);
    }
    auto first = v.find(':');
    if (first != std::string::npos && v.find(':', first + 1) == std::string::npos) return v.substr(0, first);
    return v;  // no port, or a bare IPv6 literal
}

// M-2: the node RPC is for local callers only (the gateway and the miner UI on this machine).
// Reject requests whose Host is not a loopback name (DNS rebinding) and any request that carries an
// Origin header (browsers send one on cross-site POSTs; the gateway and UI never do).
void check_rpc_headers(const HttpRequest& req) {
    auto hosts = header_values(req.headers, "host");
    if (hosts.size() > 1) throw HttpReject{400, "duplicate Host header"};
    if (hosts.size() == 1 && !is_loopback_host_name(host_without_port(hosts[0])))
        throw HttpReject{403, "forbidden: Host must be a loopback name"};
    for (const auto& o : header_values(req.headers, "origin"))
        if (!o.empty()) throw HttpReject{403, "forbidden: browser Origin not allowed on the node RPC"};
    if (header_values(req.headers, "content-length").size() > 1) throw HttpReject{400, "duplicate Content-Length header"};
    if (!header_values(req.headers, "transfer-encoding").empty())
        throw HttpReject{400, "Transfer-Encoding is not supported"};
}

HttpRequest read_http(int fd) {
    std::string buf;
    char tmp[4096];
    while (buf.find("\r\n\r\n") == std::string::npos) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) throw Error("no http headers");
        buf.append(tmp, tmp + n);
        auto e = buf.find("\r\n\r\n");
        if ((e == std::string::npos ? buf.size() : e) > kMaxRpcHeaderBytes) throw HttpReject{431, "request headers too large"};
    }
    auto end = buf.find("\r\n\r\n");
    HttpRequest req;
    req.headers = buf.substr(0, end);
    check_rpc_headers(req);
    size_t content_len = 0;
    auto lengths = header_values(req.headers, "content-length");
    if (!lengths.empty()) {
        const std::string& v = lengths[0];
        if (v.empty() || v.find_first_not_of("0123456789") != std::string::npos) throw HttpReject{400, "bad Content-Length"};
        if (v.size() > 12) throw HttpReject{413, "request body too large"};
        content_len = static_cast<size_t>(std::strtoull(v.c_str(), nullptr, 10));
    }
    if (content_len > kMaxRpcBodyBytes) throw HttpReject{413, "request body too large"};
    std::string body = buf.substr(end + 4);
    if (body.size() > kMaxRpcBodyBytes) throw HttpReject{413, "request body too large"};
    while (body.size() < content_len) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        body.append(tmp, tmp + n);
        if (body.size() > kMaxRpcBodyBytes) throw HttpReject{413, "request body too large"};
    }
    if (body.size() < content_len) throw Error("short body");
    req.body = body.substr(0, content_len);
    return req;
}

// H-1: true if the JSON text nests arrays/objects deeper than limit. Brackets inside strings are ignored.
bool json_nesting_exceeds(const std::string& text, int limit) {
    int depth = 0;
    bool in_string = false, escaped = false;
    for (unsigned char c : text) {
        if (in_string) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
            continue;
        }
        if (c == '"') in_string = true;
        else if (c == '[' || c == '{') { if (++depth > limit) return true; }
        else if (c == ']' || c == '}') { if (depth > 0) --depth; }
    }
    return false;
}

// M-1: compare without leaking how many leading bytes matched.
bool constant_time_equal(const std::string& a, const std::string& b) {
    unsigned char diff = a.size() == b.size() ? 0 : 1;
    size_t n = std::max<size_t>(std::max(a.size(), b.size()), 1);
    for (size_t i = 0; i < n; ++i) {
        unsigned char x = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
        unsigned char y = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
        diff |= static_cast<unsigned char>(x ^ y);
    }
    return diff == 0;
}

nlohmann::json arg(const nlohmann::json& params, const char* key, size_t pos) {
    if (params.is_object() && params.contains(key)) return params[key];
    if (params.is_array()) {
        if (!params.empty() && params[0].is_object() && params[0].contains(key)) return params[0][key];
        if (pos < params.size()) return params[pos];
    }
    return nullptr;
}

}  // namespace

bool NodeConfig::is_leader() const { return mode == "leader" || mode == "Leader"; }

NodeConfig NodeConfig::from_toml(const std::string& text) {
    std::map<std::string, std::map<std::string, std::string>> tables;
    std::vector<std::map<std::string, std::string>> allocs;
    std::string current = "root";
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line = line.substr(0, hash);
        line = trim(line);
        if (line.empty()) continue;
        if (line.rfind("[[", 0) == 0) {
            current = "alloc";
            allocs.push_back({});
            continue;
        }
        if (line.front() == '[') {
            current = line.substr(1, line.find(']') - 1);
            continue;
        }
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        auto key = trim(line.substr(0, eq));
        auto val = trim(line.substr(eq + 1));
        if (current == "alloc" && !allocs.empty()) allocs.back()[key] = val;
        else tables[current][key] = val;
    }
    auto get = [&](const std::string& table, const std::string& key, const std::string& fallback = "") {
        auto t = tables.find(table);
        if (t == tables.end()) return fallback;
        auto it = t->second.find(key);
        return it == t->second.end() ? fallback : unquote(it->second);
    };
    auto getu = [&](const std::string& table, const std::string& key, uint64_t fallback) {
        auto raw = get(table, key, "");
        return raw.empty() ? fallback : parse_u64(raw, fallback);
    };
    NodeConfig cfg;
    cfg.network = network_from_name(get("root", "network"));
    auto params = network_params(cfg.network);
    bool listen_set = tables["root"].count("listen") != 0;
    bool pow_set = tables["consensus"].count("pow_limit_bits") != 0;
    cfg.chain_id = get("root", "chain_id");
    if (cfg.chain_id.empty()) cfg.chain_id = params.chain_id;
    cfg.data_dir = get("root", "data_dir");
    if (cfg.data_dir.empty()) cfg.data_dir = default_data_dir(cfg.network);
    cfg.listen = listen_set ? get("root", "listen")
                            : (cfg.network == NetworkKind::Regtest ? "127.0.0.1:0"
                                                                   : "127.0.0.1:" + std::to_string(params.rpc_port));
    auto p2p_flag = get("root", "p2p", "");
    if (p2p_flag == "false") cfg.p2p_enabled = false;
    else if (p2p_flag == "true") cfg.p2p_enabled = true;
    else cfg.p2p_enabled = cfg.network != NetworkKind::Regtest;
    cfg.p2p_listen = get("root", "p2p_listen");
    if (cfg.p2p_listen.empty() && cfg.p2p_enabled) cfg.p2p_listen = "127.0.0.1:" + std::to_string(params.p2p_port);
    cfg.p2p_encryption = get("root", "p2p_encryption", "prefer");
    if (cfg.p2p_encryption != "prefer" && cfg.p2p_encryption != "require" && cfg.p2p_encryption != "off")
        throw Error("p2p_encryption must be prefer, require, or off");
    auto isolated = get("root", "allow_isolated_mining", "");
    if (isolated.empty()) {
        cfg.allow_isolated_mining = cfg.network != NetworkKind::Mainnet;
        cfg.allow_isolated_mining_set = false;
    } else {
        cfg.allow_isolated_mining = isolated == "true" || isolated == "1";
        cfg.allow_isolated_mining_set = true;
    }
    cfg.payment_confirmations = getu("root", "payment_confirmations", 6);
    cfg.large_payment_confirmations = getu("root", "large_payment_confirmations", 16);
    cfg.large_payment_threshold = getu("root", "large_payment_threshold", 10000 * kDecimals);
    auto csv = [](std::string raw) {
        std::vector<std::string> out;
        raw = trim(raw);
        if (raw.size() >= 2 && raw.front() == '[') raw = raw.substr(1, raw.size() - 2);
        std::stringstream ss(raw);
        std::string item;
        while (std::getline(ss, item, ',')) {
            item = unquote(trim(item));
            if (!item.empty()) out.push_back(item);
        }
        return out;
    };
    cfg.addnode = csv(get("root", "addnode"));
    for (const auto& peer : csv(get("root", "peers"))) {
        if (std::find(cfg.addnode.begin(), cfg.addnode.end(), peer) == cfg.addnode.end()) cfg.addnode.push_back(peer);
    }
    cfg.connect_peers = csv(get("root", "connect"));
    cfg.dns_seeds = csv(get("root", "dnsseed"));
    cfg.seed_nodes = csv(get("root", "seednode"));
    cfg.p2p_pins = csv(get("root", "p2p_pin"));
    cfg.mode = get("root", "mode", "leader");
    cfg.rpc_token = get("root", "rpc_token");
    cfg.peer_url = get("root", "peer_url");
    cfg.slot_ms = getu("root", "slot_ms", 400);
    cfg.max_txs_per_slot = static_cast<size_t>(getu("root", "max_txs_per_slot", 512));
    cfg.finality_confirmations = getu("root", "finality_confirmations", 6);
    cfg.enable_faucet = get("root", "enable_faucet", cfg.network == NetworkKind::Mainnet ? "false" : "true") != "false";
    cfg.display_btc_price_usd = getu("root", "display_btc_price_usd", 100000);
    cfg.genesis_timestamp_ms = getu("root", "genesis_timestamp_ms", 0);
    auto ghex = get("root", "genesis_block_hex");
    if (!ghex.empty()) cfg.genesis_block_hex = ghex;
    cfg.mempool.max_stark_proof_bytes = static_cast<size_t>(
        getu("mempool", "max_stark_proof_bytes", kMaxStarkProofBytes));
    if (cfg.mempool.max_stark_proof_bytes == 0 || cfg.mempool.max_stark_proof_bytes > kMaxStarkProofBytes)
        cfg.mempool.max_stark_proof_bytes = kMaxStarkProofBytes;
    cfg.mempool.stark_verify_global_budget =
        static_cast<uint32_t>(getu("mempool", "stark_verify_global_budget", 32));
    cfg.mempool.stark_verify_peer_budget = static_cast<uint32_t>(getu("mempool", "stark_verify_peer_budget", 8));
    cfg.mempool.stark_verify_local_reserve =
        static_cast<uint32_t>(getu("mempool", "stark_verify_local_reserve", 8));
    cfg.mempool.stark_verify_window_ms = getu("mempool", "stark_verify_window_ms", 1000);
    if (cfg.mempool.stark_verify_window_ms == 0) cfg.mempool.stark_verify_window_ms = 1000;
    cfg.fees.execution_fee = getu("fees", "execution_fee", 1);
    cfg.fees.anchor_vbytes = getu("fees", "anchor_vbytes", 202);
    cfg.fees.sat_per_vb = getu("fees", "sat_per_vb", 50);
    cfg.fees.spread_txs = getu("fees", "spread_txs", 4096);
    cfg.batch.max_blocks = getu("batch", "max_blocks", 30);
    cfg.batch.max_txs = getu("batch", "max_txs", 4096);
    cfg.batch.max_interval_ms = getu("batch", "max_interval_ms", 60000);
    cfg.snapshot_interval = getu("snapshot", "interval", kSnapshotInterval);
    cfg.snapshot_recent_window = getu("snapshot", "recent_window", kSnapshotRecentWindow);
    cfg.consensus.halving_interval = getu("consensus", "halving_interval", kHalvingInterval);
    cfg.consensus.initial_subsidy = getu("consensus", "initial_subsidy", kInitialSubsidy);
    cfg.consensus.max_supply = getu("consensus", "max_supply", kMaxSupplyBase);
    cfg.consensus.retarget_interval = getu("consensus", "retarget_interval", kRetargetInterval);
    cfg.consensus.fork1_height = getu("consensus", "fork1_height", kFork1Height);
    cfg.consensus.pq_activation_height = getu("consensus", "pq_activation_height", kPqActivationHeight);
    cfg.consensus.defi_activation_height = getu("consensus", "defi_activation_height", kDefiActivationHeight);
    const uint64_t default_rx = cfg.network == NetworkKind::Regtest ? kRandomXNever : kRandomXActivationHeight;
    cfg.consensus.randomx_activation_height = getu("consensus", "randomx_activation_height", default_rx);
    cfg.consensus.stark_activation_height = getu("consensus", "stark_activation_height", kStarkActivationHeight);
    cfg.consensus.dag_activation_height = getu("consensus", "dag_activation_height", kDagActivationHeight);
    const uint64_t default_sec_v2 =
        cfg.network == NetworkKind::Regtest ? 1 : (cfg.network == NetworkKind::Mainnet ? kMainnetSecurityV2Height : 35000);
    cfg.consensus.security_v2_activation_height = getu("consensus", "security_v2_activation_height", default_sec_v2);
    cfg.consensus.stark_pi_mldsa_ctx_activation_height =
        getu("consensus", "stark_pi_mldsa_ctx_activation_height", kStarkPiMldsaCtxActivationHeight);
    cfg.consensus.ghostdag_k = static_cast<uint32_t>(getu("consensus", "ghostdag_k", kGhostdagK));
    if (cfg.consensus.ghostdag_k == 0) throw Error("consensus.ghostdag_k must be > 0");
    cfg.consensus.randomx_start_bits = static_cast<uint32_t>(getu("consensus", "randomx_start_bits", 0));
    cfg.consensus.randomx_pow_limit_bits = static_cast<uint32_t>(getu("consensus", "randomx_pow_limit_bits", 0));
    cfg.consensus.randomx_mode = get("consensus", "randomx_mode", "light");
    if (cfg.consensus.randomx_mode != "light" && cfg.consensus.randomx_mode != "fast")
        throw Error("consensus.randomx_mode must be light or fast");
    cfg.consensus.max_block_weight = getu("consensus", "max_block_weight", kMaxBlockWeight);
    cfg.consensus.max_block_bytes = getu("consensus", "max_block_bytes", kMaxBlockBytes);
    cfg.consensus.target_spacing_secs = getu("consensus", "target_spacing_secs", kTargetSpacingSecs);
    cfg.consensus.pow_limit_bits = static_cast<uint32_t>(getu("consensus", "pow_limit_bits", params.pow_limit_bits));
    if (!pow_set) cfg.consensus.pow_limit_bits = params.pow_limit_bits;
    cfg.consensus.force_pow_limit = get("consensus", "force_pow_limit", "false") == "true";
    auto payout = get("root", "miner_payout");
    if (!payout.empty()) cfg.miner_payout = decode_address(payout);
    cfg.consensus.mine = get("consensus", "mine", "false") == "true";
    cfg.genesis.sequencer = get("genesis", "sequencer");
    cfg.genesis.prover = get("genesis", "prover");
    cfg.genesis.faucet = get("genesis", "faucet");
    cfg.genesis.federation = get("genesis", "federation");
    cfg.genesis.fee_collector = get("genesis", "fee_collector");
    for (const auto& a : allocs) {
        Allocation al;
        al.address = unquote(a.count("address") ? a.at("address") : "");
        al.amount = parse_u64(unquote(a.count("amount") ? a.at("amount") : "0"), 0);
        cfg.genesis.allocations.push_back(al);
    }
    cfg.keys.sequencer_secret = get("keys", "sequencer_secret");
    cfg.keys.prover_secret = get("keys", "prover_secret");
    cfg.keys.faucet_secret = get("keys", "faucet_secret");
    cfg.keys.federation_secret = get("keys", "federation_secret");
    if (tables.count("bitcoin")) {
        bool enable = get("bitcoin", "enable", cfg.network == NetworkKind::Mainnet ? "false" : "true") == "true";
        if (enable) {
        BitcoinConfig b;
        b.enable = true;
        b.allow_mainnet = get("bitcoin", "allow_mainnet", "false") == "true";
        b.network = get("bitcoin", "network");
        b.rpc_url = get("bitcoin", "rpc_url");
        b.rpc_user = get("bitcoin", "rpc_user");
        b.rpc_password = get("bitcoin", "rpc_password");
        b.anchor_wallet = get("bitcoin", "anchor_wallet");
        if (b.network == "mainnet") {
            if (!b.allow_mainnet) throw Error("settlement mainnet stays off until bitcoin.allow_mainnet = true");
        } else if (b.network != "regtest" && b.network != "signet" && b.network != "testnet") {
            throw Error("bitcoin.network '" + b.network + "' is not allowed (regtest, signet, testnet)");
        }
        cfg.bitcoin = b;
        }
    }
    if (tables.count("bridge")) {
        bool bridge_on = get("bridge", "enable", cfg.network == NetworkKind::Mainnet ? "false" : "true") == "true";
        if (!bridge_on) {
            // left unset
        } else {
        BridgeConfig b;
        b.enable = true;
        b.threshold = static_cast<uint8_t>(getu("bridge", "threshold", 2));
        b.redeem_script_hex = get("bridge", "redeem_script_hex");
        b.address = get("bridge", "address");
        b.miner_fee_sats = getu("bridge", "miner_fee_sats", 10000);
        auto parse_list = [](std::string raw) {
            std::vector<std::string> out;
            raw = trim(raw);
            if (raw.size() >= 2 && raw.front() == '[') raw = raw.substr(1, raw.size() - 2);
            std::stringstream ss(raw);
            std::string item;
            while (std::getline(ss, item, ',')) {
                item = unquote(trim(item));
                if (!item.empty()) out.push_back(item);
            }
            return out;
        };
        b.pubkey_hex = parse_list(tables["bridge"].count("pubkey_hex") ? tables["bridge"]["pubkey_hex"] : "");
        b.sign_wifs = parse_list(tables["bridge"].count("sign_wifs") ? tables["bridge"]["sign_wifs"] : "");
        cfg.bridge = b;
        }
    }
    if (cfg.network == NetworkKind::Mainnet) {
        for (const auto& alloc : cfg.genesis.allocations)
            if (alloc.amount != 0) throw Error("mainnet genesis has no premine");
    }
    if (cfg.chain_id.empty() || cfg.chain_id.size() > 64) throw Error("chain_id must be 1..=64 bytes");
    if (cfg.slot_ms == 0) throw Error("slot_ms must be > 0");
    return cfg;
}

Block build_genesis(const NodeConfig& cfg, const Keypair& sequencer) {
    auto parsed = detail::parse_genesis(cfg.genesis);
    if (sequencer.public_key != parsed.sequencer) throw Error("sequencer secret does not match the genesis sequencer account");
    auto emission = cfg.consensus.emission();
    auto [state, coinbase] = detail::genesis_state(parsed, sequencer.public_key, emission);
    Block block;
    block.chain_id = cfg.chain_id;
    block.height = 0;
    block.timestamp_ms = cfg.genesis_timestamp_ms;
    block.state_root = state.root();
    block.tx_root = merkle_root({});
    block.coinbase = coinbase;
    block.bits = cfg.consensus.pow_limit_bits;
    block.miner = sequencer.public_key;
    detail::mine_block(block);
    block.sign(sequencer);
    return block;
}

struct Handle::Shared {
    struct VerifiedPow {
        Hash seed{};
        uint32_t bits = 0;
    };
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> stop{false};
    std::atomic<int> inflight{0};
    std::string rpc_url;
    std::unique_ptr<detail::Node> node;
    std::unique_ptr<P2pNode> p2p;
    int listen_fd = -1;
    bool ignore_peer_txs = false;

    std::mutex pow_cache_mu;
    std::map<Hash, VerifiedPow> verified_pow;
    std::deque<Hash> verified_pow_order;

    void note_verified_pow(const Hash& hash, const Hash& seed, uint32_t bits) {
        std::lock_guard lk(pow_cache_mu);
        if (verified_pow.emplace(hash, VerifiedPow{seed, bits}).second) {
            verified_pow_order.push_back(hash);
            while (verified_pow_order.size() > 4096) {
                verified_pow.erase(verified_pow_order.front());
                verified_pow_order.pop_front();
            }
        }
    }

    bool take_verified_pow(const Hash& hash, const Hash& seed, uint32_t bits) {
        std::lock_guard lk(pow_cache_mu);
        auto it = verified_pow.find(hash);
        if (it == verified_pow.end()) return false;
        bool ok = (it->second.seed == seed && it->second.bits == bits);
        verified_pow.erase(it);
        return ok;
    }
    SnapshotCatalog snapshot_catalog;
    std::mutex backfill_mu;
    std::optional<std::pair<uint64_t, Hash>> backfill_inflight;
};

namespace {

// M-3: admin methods (generate, faucet) require the local RPC token when one is set.
// The token is auto-generated by start-mining.sh into a 0600 file and handed to the
// miner UI, so only local, authorized callers can mine or use the faucet. Empty token
// keeps the old behavior so regtest/testnet dev flows are unaffected.
void require_admin_token(detail::Node& node, const nlohmann::json& params) {
    if (node.cfg.rpc_token.empty()) {
        if (node.cfg.network == NetworkKind::Mainnet)
            throw Error("admin RPC methods are disabled on mainnet until rpc_token is configured");
        return;
    }
    std::string given;
    if (params.is_object() && params.contains("token") && params["token"].is_string()) given = params["token"].get<std::string>();
    else if (params.is_array() && !params.empty() && params[0].is_object() && params[0].contains("token") && params[0]["token"].is_string())
        given = params[0]["token"].get<std::string>();
    if (!constant_time_equal(given, node.cfg.rpc_token)) throw Error("admin method requires the local RPC token");
}

nlohmann::json full_block_json(detail::Node& node, const Block& block) {
    nlohmann::json txs = nlohmann::json::array();
    for (const auto& tx : block.txs) {
        nlohmann::json tj = {{"hash", hex_encode(tx.hash())},
                       {"kind", kind_str(tx.kind)},
                       {"sender", encode_address(tx.sender)},
                       {"receiver", encode_address(tx.receiver)},
                       {"amount", std::to_string(tx.amount)},
                       {"fee", std::to_string(tx.fee)},
                       {"nonce", tx.nonce},
                       {"sig_scheme", sig_scheme_str(tx.sig_scheme)},
                       {"post_quantum", tx.is_pq()}};
        if (tx.is_defi()) tj["defi_op"] = defi_op_str(tx.defi_op);
        if (tx.is_stark()) tj["stark_op"] = stark_op_str(tx.stark_op);
        txs.push_back(std::move(tj));
    }
    auto block_bytes = block.to_bytes();
    return {{"height", block.height},
            {"hash", hex_encode(block.hash())},
            {"parent", hex_encode(block.parent)},
            {"slot", block.slot},
            {"timestamp_ms", block.timestamp_ms},
            {"state_root", hex_encode(block.state_root)},
            {"tx_root", hex_encode(block.tx_root)},
            {"waves", block.waves},
            {"miner", encode_address(block.miner)},
            {"coinbase", std::to_string(block.coinbase)},
            {"coinbase_tch", format_amount(block.coinbase)},
            {"tx_count", block.txs.size()},
            {"txs", txs},
            {"hex", hex_encode(block_bytes.data(), block_bytes.size())},
            {"finality", finality_str(node.finality_of(block.height))}};
}

nlohmann::json block_summary_json(detail::Node& node, const Block& block) {
    return {{"height", block.height},
            {"hash", hex_encode(block.hash())},
            {"parent", hex_encode(block.parent)},
            {"timestamp_ms", block.timestamp_ms},
            {"tx_count", block.txs.size()},
            {"waves", block.waves},
            {"miner", encode_address(block.miner)},
            {"coinbase", std::to_string(block.coinbase)},
            {"coinbase_tch", format_amount(block.coinbase)},
            {"finality", finality_str(node.finality_of(block.height))}};
}

// Soft-receipt status of one tx, from this node's point of view. Read-only.
//   state: "confirmed" (in a block on our best chain), "conflicted" (another signed tx spends the same
//   sender nonce), "mempool" (valid, waiting for a block), or "unknown".
nlohmann::json tx_status_json(const detail::Node& node, const Hash& hash) {
    nlohmann::json r = {{"hash", hex_encode(hash)},
                        {"state", "unknown"},
                        {"peers_seen", 0},
                        {"first_seen", nullptr},
                        {"local", false},
                        {"confirmations", 0},
                        {"block_height", nullptr},
                        {"block_hash", nullptr},
                        {"conflicts_with", nlohmann::json::array()},
                        {"tip_height", node.tip().height}};
    if (auto it = node.seen_txs.find(hash); it != node.seen_txs.end()) {
        r["peers_seen"] = it->second.peers.size();
        r["first_seen"] = it->second.first_seen_ms;
        r["local"] = it->second.local;
    }
    bool is_conflicted = false;
    if (auto c = node.conflicted.find(hash); c != node.conflicted.end()) {
        if (auto slot = node.nonce_slots.find(c->second); slot != node.nonce_slots.end()) {
            for (const auto& other : slot->second)
                if (other != hash) r["conflicts_with"].push_back(hex_encode(other));
            is_conflicted = slot->second.size() > 1;
        }
    }
    if (auto it = node.receipts.find(hash); it != node.receipts.end()) {
        uint64_t tip = node.tip().height;
        uint64_t conf = tip >= it->second.block_height ? tip - it->second.block_height + 1 : 0;
        r["state"] = "confirmed";
        r["confirmations"] = conf;
        r["block_height"] = it->second.block_height;
        r["block_hash"] = hex_encode(it->second.block_hash);
        uint64_t need = node.cfg.payment_confirmations;
        uint64_t amount = 0;
        if (auto bit = node.blocks.find(it->second.block_height); bit != node.blocks.end()) {
            for (const auto& tx : bit->second.txs) {
                if (tx.hash() == hash) {
                    amount = tx.amount;
                    break;
                }
            }
        }
        if (amount >= node.cfg.large_payment_threshold) need = node.cfg.large_payment_confirmations;
        r["amount"] = std::to_string(amount);
        r["required_confirmations"] = need;
        r["label"] = conf >= need
                         ? "Confirmed (" + std::to_string(conf) + " confirmations)"
                         : "In a block, " + std::to_string(conf) + (conf == 1 ? " confirmation" : " confirmations") +
                               " (wait for " + std::to_string(need) + ")";
        return r;
    }
    bool pooled = node.in_mempool(hash);
    if (is_conflicted) {
        r["state"] = "conflicted";
        r["in_mempool"] = pooled;
        r["label"] = "Warning: another payment from the same sender uses the same nonce. Only one can confirm. Wait for a block.";
        return r;
    }
    if (pooled) {
        r["state"] = "mempool";
        size_t peers = r["peers_seen"].get<size_t>();
        r["label"] = "Soft receipt: valid and waiting for a block" +
                     (peers ? ", seen from " + std::to_string(peers) + (peers == 1 ? " peer" : " peers") : std::string()) +
                     ". Not final until mined.";
        return r;
    }
    if (auto it = node.rejections.find(hash); it != node.rejections.end()) r["rejected_reason"] = it->second;
    r["label"] = "Not known to this node";
    return r;
}

double work_to_double(const Hash& be) {
    double d = 0;
    for (uint8_t b : be) d = d * 256.0 + b;
    return d;
}

// Public mining stats, estimated from the last 'window' blocks on our best chain. Read-only.
nlohmann::json network_stats_json(const detail::Node& node, const Handle::Shared& shared, uint64_t window) {
    const Block& tip = node.tip();
    auto pow = node.cfg.consensus.pow();
    auto hex_bits = [](uint32_t bits) {
        std::ostringstream os;
        os << std::hex << std::setw(8) << std::setfill('0') << bits;
        return os.str();
    };
    double limit_work = work_to_double(block_work(pow.pow_limit_bits));
    double tip_work_one = work_to_double(block_work(tip.bits));
    nlohmann::json r = {{"height", tip.height},
                        {"tip_hash", hex_encode(tip.hash())},
                        {"tip_time_ms", tip.timestamp_ms},
                        {"bits", hex_bits(tip.bits)},
                        {"difficulty", limit_work > 0 ? tip_work_one / limit_work : 0.0},
                        {"expected_hashes_per_block", tip_work_one},
                        {"target_spacing_secs", pow.target_spacing_secs},
                        {"retarget_interval", pow.retarget_interval},
                        {"next_retarget_height", (tip.height / std::max<uint64_t>(pow.retarget_interval, 1) + 1) * std::max<uint64_t>(pow.retarget_interval, 1)},
                        {"window_blocks", 0},
                        {"avg_block_time_secs", nullptr},
                        {"est_hashrate_hps", nullptr},
                        {"mempool", node.mempool.size()},
                        {"peers", 0},
                        {"inbound", 0},
                        {"outbound", 0}};
    uint64_t n = std::min<uint64_t>(window, tip.height);
    if (n >= 1) {
        auto first = node.blocks.find(tip.height - n);
        if (first != node.blocks.end()) {
            double work = 0;
            for (uint64_t ht = tip.height - n + 1; ht <= tip.height; ++ht)
                if (auto it = node.blocks.find(ht); it != node.blocks.end()) work += work_to_double(block_work(it->second.bits));
            double span = (static_cast<double>(tip.timestamp_ms) - static_cast<double>(first->second.timestamp_ms)) / 1000.0;
            r["window_blocks"] = n;
            if (span > 0) {
                r["avg_block_time_secs"] = span / static_cast<double>(n);
                r["est_hashrate_hps"] = work / span;
            }
        }
    }
    if (shared.p2p) {
        auto st = shared.p2p->stats();
        r["peers"] = st.inbound + st.outbound;
        r["inbound"] = st.inbound;
        r["outbound"] = st.outbound;
    }
    return r;
}


nlohmann::json covenant_json(const Covenant& c) {
    nlohmann::json j = {
        {"id", encode_vault_id(c.id)},
        {"kind", covenant_kind_str(c.kind)},
        {"owner", encode_address(c.owner)},
        {"balance", std::to_string(c.balance)},
        {"balance_tch", format_amount(c.balance)},
        {"created_height", c.created_height},
        {"closed", c.closed},
    };
    if (c.kind == CovenantKind::Inherit) {
        j["beneficiary"] = encode_address(c.beneficiary);
        j["inactivity_blocks"] = c.inactivity_blocks;
        j["last_active_height"] = c.last_active_height;
        j["claimable_height"] = c.last_active_height + c.inactivity_blocks;
    } else if (c.kind == CovenantKind::Clawback) {
        j["recovery_address"] = encode_address(c.recovery_address);
        j["delay_blocks"] = c.delay_blocks;
        j["pending_spend"] = c.pending_spend;
        if (c.pending_spend) {
            j["pending_destination"] = encode_address(c.pending_destination);
            j["pending_amount"] = std::to_string(c.pending_amount);
            j["pending_amount_tch"] = format_amount(c.pending_amount);
            j["pending_unlock_height"] = c.pending_unlock_height;
        }
    } else if (c.kind == CovenantKind::Multisig) {
        j["threshold"] = c.threshold;
        nlohmann::json signers = nlohmann::json::array();
        for (const auto& s : c.signers) signers.push_back(encode_address(s));
        j["signers"] = std::move(signers);
        j["next_proposal_id"] = c.next_proposal_id;
        nlohmann::json props = nlohmann::json::array();
        for (const auto& [pid, p] : c.proposals) {
            nlohmann::json apps = nlohmann::json::array();
            for (const auto& a : p.approvals) apps.push_back(encode_address(a));
            props.push_back({{"id", p.id},
                             {"recipient", encode_address(p.recipient)},
                             {"amount", std::to_string(p.amount)},
                             {"amount_tch", format_amount(p.amount)},
                             {"approvals", std::move(apps)},
                             {"approval_count", p.approvals.size()},
                             {"executed", p.executed}});
        }
        j["proposals"] = std::move(props);
    } else if (c.kind == CovenantKind::Htlc) {
        j["recipient"] = encode_address(c.htlc_recipient);
        j["hashlock"] = hex_encode(c.hashlock);
        j["timelock_height"] = c.timelock_height;
    }
    return j;
}

nlohmann::json token_json(const Token& t) {
    return {{"ca", encode_token_ca(t.ca)},
            {"name", t.name},
            {"symbol", t.symbol},
            {"decimals", t.decimals},
            {"creator", encode_address(t.creator)},
            {"total_supply", std::to_string(t.total_supply)},
            {"max_supply", std::to_string(t.max_supply)},
            {"mintable", t.mintable},
            {"created_height", t.created_height}};
}

nlohmann::json dex_pool_json(const DexPool& p, const State& state) {
    nlohmann::json j = {
        {"pool_id", encode_pool_id(p.pool_id)},
        {"token_ca", encode_token_ca(p.token_ca)},
        {"tch_reserve", std::to_string(p.tch_reserve)},
        {"tch_reserve_tch", format_amount(p.tch_reserve)},
        {"token_reserve", std::to_string(p.token_reserve)},
        {"total_lp_shares", std::to_string(p.total_lp_shares)},
        {"fee_bps", kDexFeeBps},
        {"created_height", p.created_height},
    };
    if (auto it = state.tokens.find(p.token_ca); it != state.tokens.end()) {
        j["token_symbol"] = it->second.symbol;
        j["token_name"] = it->second.name;
        j["token_decimals"] = it->second.decimals;
    }
    return j;
}

nlohmann::json pending_tx_json(const detail::Node& node, const Transaction& tx) {
    auto st = tx_status_json(node, tx.hash());
    st["kind"] = kind_str(tx.kind);
    st["sender"] = encode_address(tx.sender);
    st["receiver"] = encode_address(tx.receiver);
    st["amount"] = std::to_string(tx.amount);
    st["fee"] = std::to_string(tx.fee);
    st["nonce"] = tx.nonce;
    st["sig_scheme"] = sig_scheme_str(tx.sig_scheme);
    st["post_quantum"] = tx.is_pq();
    if (tx.is_defi()) st["defi_op"] = defi_op_str(tx.defi_op);
    if (tx.is_stark()) st["stark_op"] = stark_op_str(tx.stark_op);
    return st;
}

uint64_t uint_arg(const nlohmann::json& v, uint64_t dflt) {
    if (v.is_number_unsigned()) return v.get<uint64_t>();
    if (v.is_number_integer()) { auto x = v.get<long long>(); return x < 0 ? dflt : static_cast<uint64_t>(x); }
    if (v.is_string()) { const auto& t = v.get<std::string>(); if (!t.empty()) { try { return std::stoull(t); } catch (...) {} } }
    return dflt;
}

nlohmann::json dispatch(const std::string& body, Handle::Shared& shared) {
    if (json_nesting_exceeds(body, kMaxRpcNesting)) {
        return {{"jsonrpc", "2.0"}, {"id", nullptr},
                {"error", {{"code", -32600}, {"message", "request JSON nested too deeply"}}}};
    }
    auto request = nlohmann::json::parse(body, nullptr, false);
    if (request.is_discarded()) {
        return {{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", -32700}, {"message", "parse error"}}}};
    }
    auto id = request.contains("id") ? request["id"] : nlohmann::json(nullptr);
    std::string method = request.value("method", "");
    auto params = request.contains("params") ? request["params"] : nlohmann::json::object();
    try {
        nlohmann::json result;
        if (method == "tachyoncoin_gethashstats") {
            // Answered without the node lock, so it stays live while a nonce search is running.
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
            result = {{"hashes_total", std::to_string(hashes_tried_total())}, {"server_ms", std::to_string(ms)}};
            return {{"jsonrpc", "2.0"}, {"id", id}, {"result", result}, {"__id_keep", true}};
        }
        std::unique_lock lock(shared.mu);
        detail::Node& node = *shared.node;
        if (method == "tachyoncoin_getChainHead") {
            auto& tip = node.tip();
            result = {{"chain_id", node.cfg.chain_id},
                      {"mode", node.cfg.mode},
                      {"height", tip.height},
                      {"state_root", hex_encode(tip.state_root)},
                      {"block_hash", hex_encode(tip.hash())},
                      {"genesis_hash", hex_encode(node.genesis_hash)},
                      {"sequencer", encode_address(node.parsed.sequencer)},
                      {"slot_ms", node.cfg.slot_ms},
                      {"finality_confirmations", node.cfg.finality_confirmations},
                      {"payment_confirmations", node.cfg.payment_confirmations},
                      {"large_payment_confirmations", node.cfg.large_payment_confirmations},
                      {"large_payment_threshold", std::to_string(node.cfg.large_payment_threshold)},
                      {"large_payment_threshold_tch", format_amount(node.cfg.large_payment_threshold)},
                      {"min_fee", std::to_string(node.current_min_fee())},
                      {"pq_activation_height", node.cfg.consensus.pq_activation_height},
                      {"pq_active", tip.height >= node.cfg.consensus.pq_activation_height},
                      {"defi_activation_height", node.cfg.consensus.defi_activation_height},
                      {"defi_active", tip.height >= node.cfg.consensus.defi_activation_height},
                      {"randomx_activation_height", node.cfg.consensus.randomx_activation_height},
                      {"randomx_active", node.randomx_active(tip.height + 1)},
                      {"stark_activation_height", node.cfg.consensus.stark_activation_height},
                      {"stark_active", tip.height >= node.cfg.consensus.stark_activation_height},
                      {"dag_activation_height", node.cfg.consensus.dag_activation_height},
                      {"dag_active", node.dag_active(tip.height)},
                      {"stark_pi_mldsa_ctx_activation_height", node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"stark_pi_mldsa_ctx_active", tip.height >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"stark_pi_mldsa_ctx_next_active",
                       (tip.height + 1) >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"pq_sig_ctx", tip.height + 1 >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height
                                         ? kPqTxCtxV2
                                         : ""},
                      {"blue_score", node.ghostdag.count(tip.hash()) ? node.ghostdag[tip.hash()].blue_score : tip.height},
                      {"dag_tips_count", node.dag_tips.size()}};
        } else if (method == "tachyoncoin_getsupply") {
            auto em = node.cfg.consensus.emission();
            uint64_t height = node.tip().height;
            uint64_t current_reward = em.subsidy_at(height);
            uint64_t next_reward = em.subsidy_at(height + 1);
            if (node.dag_active(height)) {
                uint64_t score = height;
                if (auto gd = node.ghostdag.find(node.tip().hash()); gd != node.ghostdag.end()) score = gd->second.blue_score;
                current_reward = dag_blue_subsidy(em, score, node.cfg.consensus.dag_activation_height, node.state.tch_minted, true);
                next_reward = dag_blue_subsidy(em, score + 1, node.cfg.consensus.dag_activation_height, node.state.tch_minted, true);
            }
            result = {{"circulating", std::to_string(node.state.tch_minted)},
                      {"circulating_tch", format_amount(node.state.tch_minted)},
                      {"burned", std::to_string(node.state.tch_burned)},
                      {"burned_tch", format_amount(node.state.tch_burned)},
                      {"max", std::to_string(em.max_supply)},
                      {"max_tch", format_amount(em.max_supply)},
                      {"current_reward", std::to_string(current_reward)},
                      {"current_reward_tch", format_amount(current_reward)},
                      {"next_block_reward", std::to_string(next_reward)},
                      {"next_halving_height", em.next_halving_height(height)},
                      {"height", height},
                      {"halving_interval", em.halving_interval},
                      {"initial_subsidy", std::to_string(em.initial_subsidy)}};
        } else if (method == "tachyoncoin_getmininginfo") {
            auto pow = node.cfg.consensus.pow();
            auto& tip = node.tip();
            uint32_t next_bits = tip.bits;
            try {
                next_bits = node.expected_bits(tip.height + 1, tip.hash());
            } catch (...) {
            }
            uint64_t interval = std::max<uint64_t>(pow.retarget_interval, 1);
            result = {{"height", tip.height},
                      {"bits", [&] {
                           std::ostringstream os;
                           os << std::hex << std::setw(8) << std::setfill('0') << tip.bits;
                           return os.str();
                       }()},
                      {"next_bits", [&] {
                           std::ostringstream os;
                           os << std::hex << std::setw(8) << std::setfill('0') << next_bits;
                           return os.str();
                       }()},
                      {"chainwork", hex_encode(node.tip_work())},
                      {"retarget_interval", pow.retarget_interval},
                      {"target_spacing_secs", pow.target_spacing_secs},
                      {"next_retarget_height", (tip.height / interval + 1) * interval},
                      {"pow_limit_bits", [&] {
                           std::ostringstream os;
                           os << std::hex << std::setw(8) << std::setfill('0') << pow.pow_limit_bits;
                           return os.str();
                       }()},
                      {"mining", node.cfg.consensus.mine},
                      {"pow_algorithm", node.randomx_active(tip.height + 1) ? "randomx" : "sha256d"},
                      {"randomx_activation_height", node.cfg.consensus.randomx_activation_height},
                      {"randomx_active", node.randomx_active(tip.height + 1)},
                      {"randomx_mode", randomx_mode_name(randomx_mode())},
                      {"randomx_fast_ready", randomx_fast_ready()},
                      {"randomx_fast_initializing", randomx_fast_initializing()},
                      {"randomx_epoch_blocks", kRandomXEpochBlocks},
                      {"randomx_seed_lag", kRandomXSeedLag},
                      {"randomx_seed_height", node.randomx_active(tip.height + 1)
                                                  ? randomx_seed_height(tip.height + 1, node.cfg.consensus.randomx_activation_height)
                                                  : 0},
                      {"randomx_seed", node.randomx_active(tip.height + 1)
                                           ? hex_encode(node.randomx_seed_for(tip.height + 1, tip.hash()))
                                           : ""},
                      {"dag_activation_height", node.cfg.consensus.dag_activation_height},
                      {"dag_active", node.dag_active(tip.height + 1)},
                      {"blue_score", node.ghostdag.count(tip.hash()) ? node.ghostdag[tip.hash()].blue_score : tip.height},
                      {"dag_tips_count", node.dag_tips.size()},
                      {"ghostdag_k", node.cfg.consensus.ghostdag_k},
                      {"target_block_time_ms", node.dag_active(tip.height + 1) ? kDagTargetBlockTimeMs
                                                                              : node.cfg.consensus.target_spacing_secs * 1000}};
        } else if (method == "tachyoncoin_generate") {
            require_admin_token(node, params);
            if (!node.cfg.is_leader()) throw Error("only the leader mines");
            uint64_t count = 1;
            auto v = arg(params, "blocks", 0);
            if (v.is_number()) count = std::min<uint64_t>(v.get<uint64_t>(), 50);
            nlohmann::json hashes = nlohmann::json::array();
            for (uint64_t i = 0; i < count; ++i) hashes.push_back(hex_encode(node.force_mine(now_ms() + i * 1000, &lock)));
            result = {{"blocks", hashes}};
        } else if (method == "tachyoncoin_getBlockTemplate") {
            require_admin_token(node, params);
            std::optional<Pubkey> miner_override;
            auto mv = arg(params, "miner", 0);
            if (mv.is_string() && !mv.get<std::string>().empty()) {
                miner_override = decode_address(mv.get<std::string>());
            }
            result = node.build_block_template(now_ms(), miner_override);
        } else if (method == "tachyoncoin_submitBlock") {
            require_admin_token(node, params);
            auto bh = arg(params, "block_hex", 99);
            if (bh.is_string() && !bh.get<std::string>().empty()) {
                auto [res, accepted_hash] = node.submit_raw_block(bh.get<std::string>());
                if (shared.p2p) shared.p2p->announce_block(accepted_hash);
                shared.cv.notify_all();
                result = std::move(res);
            } else {
                auto tid = arg(params, "template_id", 0);
                if (!tid.is_string() || tid.get<std::string>().empty())
                    throw Error("submitBlock requires template_id (or block_hex)");
                auto nv = arg(params, "nonce", 1);
                uint64_t nonce_val = 0;
                if (nv.is_number_unsigned()) nonce_val = nv.get<uint64_t>();
                else if (nv.is_number_integer()) {
                    int64_t si = nv.get<int64_t>();
                    if (si < 0) throw Error("nonce must be non-negative");
                    nonce_val = static_cast<uint64_t>(si);
                } else if (nv.is_string()) {
                    std::string ns = nv.get<std::string>();
                    int base = (ns.size() > 2 && ns[0] == '0' && (ns[1] == 'x' || ns[1] == 'X')) ? 16 : 10;
                    nonce_val = std::stoull(ns, nullptr, base);
                } else {
                    throw Error("submitBlock requires nonce");
                }
                std::optional<uint64_t> ts_opt;
                auto tsv = arg(params, "timestamp_ms", 2);
                if (tsv.is_number_unsigned()) ts_opt = tsv.get<uint64_t>();
                else if (tsv.is_string() && !tsv.get<std::string>().empty()) ts_opt = std::stoull(tsv.get<std::string>());
                auto [res, accepted_hash] = node.submit_block_template(tid.get<std::string>(), nonce_val, ts_opt);
                if (shared.p2p) shared.p2p->announce_block(accepted_hash);
                shared.cv.notify_all();
                result = std::move(res);
            }
        } else if (method == "tachyoncoin_verifyPow") {
            auto hh = arg(params, "header_hex", 0);
            if (!hh.is_string() || hh.get<std::string>().empty()) throw Error("verifyPow requires header_hex");
            auto hdr = hex_decode(hh.get<std::string>());
            std::string algo = "sha256d";
            auto av = arg(params, "pow_algorithm", 1);
            if (av.is_string() && !av.get<std::string>().empty()) algo = av.get<std::string>();
            Hash target{};
            auto tv = arg(params, "target_hex", 2);
            auto bv = arg(params, "bits", 3);
            if (tv.is_string() && !tv.get<std::string>().empty()) {
                target = parse_hash(tv.get<std::string>());
            } else if (bv.is_number_unsigned()) {
                target = compact_to_target(bv.get<uint32_t>());
            } else {
                throw Error("verifyPow requires target_hex or bits");
            }
            Hash h{};
            if (algo == "randomx") {
                auto sv = arg(params, "randomx_seed_hex", 4);
                if (!sv.is_string() || sv.get<std::string>().empty()) throw Error("verifyPow randomx requires randomx_seed_hex");
                Hash seed = parse_hash(sv.get<std::string>());
                h = randomx_hash(seed, hdr.data(), hdr.size());
            } else {
                h = sha256d(hdr.data(), hdr.size());
            }
            bool ok = hash_meets_target(h, target);
            result = {{"valid", ok}, {"meets_target", ok}, {"hash_hex", hex_encode(h)}};
        } else if (method == "tachyoncoin_estimatefee" || method == "tachyoncoin_estimateFee") {
            const uint64_t floor = node.current_min_fee();
            std::vector<uint64_t> rates;
            for (const auto& m : node.mempool) {
                const uint64_t w = std::max<uint64_t>(tx_weight(m.tx), 1);
                rates.push_back((m.tx.fee * 1000) / w);
            }
            uint64_t median_rate = 0;
            if (!rates.empty()) {
                std::sort(rates.begin(), rates.end());
                median_rate = rates[rates.size() / 2];
            }
            uint64_t sample_weight = 200;
            if (!node.mempool.empty()) sample_weight = tx_weight(node.mempool.front().tx);
            if (params.is_object() && params.contains("weight")) {
                uint64_t asked = 0;
                if (params["weight"].is_number_unsigned()) asked = params["weight"].get<uint64_t>();
                else if (params["weight"].is_number_integer() && params["weight"].get<int64_t>() > 0)
                    asked = static_cast<uint64_t>(params["weight"].get<int64_t>());
                else if (params["weight"].is_string()) asked = std::stoull(params["weight"].get<std::string>());
                const uint64_t cap = node.cfg.consensus.max_block_weight ? node.cfg.consensus.max_block_weight : kMaxBlockWeight;
                if (asked > 0 && asked <= cap) sample_weight = asked;
            } else if (params.is_object() && params.contains("scheme")) {
                const std::string scheme = params["scheme"].is_string() ? params["scheme"].get<std::string>() : "";
                if (scheme == "ml-dsa-44" || scheme == "mldsa44" || scheme == "pq") sample_weight = 4100;
            }
            const uint64_t rec = recommended_fee(floor, sample_weight, median_rate);
            uint64_t tip_weight = block_weight(node.tip());
            result = {{"min_fee", std::to_string(floor)},
                      {"min_fee_tch", format_amount(floor)},
                      {"base_min_fee", std::to_string(kBaseMinFee)},
                      {"fee_market_active", node.randomx_active(node.tip().height + 1)},
                      {"median_fee_rate_milli", std::to_string(median_rate)},
                      {"recommended_fee", std::to_string(rec)},
                      {"recommended_fee_rate_milli", std::to_string(median_rate == 0 ? (floor * 1000) / sample_weight : median_rate)},
                      {"sample_tx_weight", sample_weight},
                      {"tip_block_weight", tip_weight},
                      {"max_block_weight", node.cfg.consensus.max_block_weight},
                      {"max_block_bytes", node.cfg.consensus.max_block_bytes},
                      {"mempool", node.mempool.size()},
                      {"note", "Fees are TCH base units. 100% of fees go to the miner. The 30,000,000 TCH cap is unchanged."}};
        } else if (method == "tachyoncoin_getFeeSchedule") {
            auto q = quote_fee(node.cfg.fees.schedule(), node.cfg.display_btc_price_usd);
            const uint64_t floor = node.current_min_fee();
            result = {{"execution_fee", std::to_string(q.execution_fee)},
                      {"anchor_share", std::to_string(q.anchor_share)},
                      {"min_fee", std::to_string(floor)},
                      {"min_fee_tch", format_amount(floor)},
                      {"quoted_min_fee", std::to_string(q.total_sats)},
                      {"anchor_vbytes", q.anchor_vbytes},
                      {"sat_per_vb", q.sat_per_vb},
                      {"anchor_cost_sats", std::to_string(q.anchor_cost_sats)},
                      {"spread_txs", q.spread_txs},
                      {"display_btc_price_usd", q.btc_price_usd},
                      {"min_fee_usd", q.format_usd()},
                      {"under_one_cent", q.is_subcent()},
                      {"note", "USD uses display_btc_price_usd. Fees are TCH. 1 xSAT base unit is 1 satoshi by federation policy."}};
        } else if (method == "tachyoncoin_getBlockByHeight") {
            uint64_t height = uint_arg(arg(params, "height", 0), 0);
            auto it = node.blocks.find(height);
            if (it == node.blocks.end()) throw Error("no block at height " + std::to_string(height));
            result = full_block_json(node, it->second);
        } else if (method == "tachyoncoin_getBlockByHash") {
            Hash h = parse_hash(arg(params, "hash", 0).get<std::string>());
            auto bit = node.by_hash.find(h);
            if (bit == node.by_hash.end()) throw Error("no block with that hash on the main chain");
            auto it = node.blocks.find(bit->second);
            if (it == node.blocks.end() || it->second.hash() != h) throw Error("no block with that hash on the main chain");
            result = full_block_json(node, it->second);
        } else if (method == "tachyoncoin_getRecentBlocks") {
            uint64_t tip = node.tip().height;
            uint64_t before = uint_arg(arg(params, "before", 0), tip);
            if (before > tip) before = tip;
            uint64_t limit = std::min<uint64_t>(std::max<uint64_t>(uint_arg(arg(params, "limit", 1), 20), 1), 50);
            nlohmann::json arr = nlohmann::json::array();
            uint64_t h = before;
            for (uint64_t n = 0; n < limit; ++n) {
                auto it = node.blocks.find(h);
                if (it != node.blocks.end()) arr.push_back(block_summary_json(node, it->second));
                if (h == 0) break;
                --h;
            }
            nlohmann::json next = nullptr;
            if (!arr.empty()) {
                uint64_t last = arr.back()["height"].get<uint64_t>();
                if (last > 0) next = last - 1;
            }
            result = {{"tip", tip}, {"count", arr.size()}, {"blocks", arr}, {"next_before", next}};
        } else if (method == "tachyoncoin_getRecentTransactions") {
            uint64_t tip = node.tip().height;
            uint64_t before = uint_arg(arg(params, "before", 0), tip);
            if (before > tip) before = tip;
            uint64_t limit = std::min<uint64_t>(std::max<uint64_t>(uint_arg(arg(params, "limit", 1), 20), 1), 50);
            const uint64_t kScanCap = 5000;  // bound work per call (M-5 spirit)
            nlohmann::json arr = nlohmann::json::array();
            uint64_t h = before;
            uint64_t scanned = 0;
            uint64_t last_h = before;
            while (true) {
                auto it = node.blocks.find(h);
                if (it != node.blocks.end()) {
                    const auto& b = it->second;
                    for (const auto& tx : b.txs) {
                        nlohmann::json tj = {{"hash", hex_encode(tx.hash())},
                                       {"kind", kind_str(tx.kind)},
                                       {"sender", encode_address(tx.sender)},
                                       {"receiver", encode_address(tx.receiver)},
                                       {"amount", std::to_string(tx.amount)},
                                       {"fee", std::to_string(tx.fee)},
                                       {"sig_scheme", sig_scheme_str(tx.sig_scheme)},
                                       {"post_quantum", tx.is_pq()},
                                       {"height", b.height},
                                       {"block_hash", hex_encode(b.hash())},
                                       {"timestamp_ms", b.timestamp_ms}};
                        if (tx.is_defi()) tj["defi_op"] = defi_op_str(tx.defi_op);
        if (tx.is_stark()) tj["stark_op"] = stark_op_str(tx.stark_op);
                        arr.push_back(std::move(tj));
                        if (arr.size() >= limit) break;
                    }
                }
                last_h = h;
                if (arr.size() >= limit) break;
                if (h == 0) break;
                --h;
                ++scanned;
                if (scanned >= kScanCap) break;
            }
            nlohmann::json next = nullptr;
            if (last_h > 0) next = last_h - 1;
            result = {{"tip", tip}, {"count", arr.size()}, {"txs", arr}, {"scanned", scanned}, {"next_before", next}};
        } else if (method == "tachyoncoin_getTransaction") {
            auto key = arg(params, "hash", 0);
            if (key.is_null()) key = arg(params, "tx", 0);
            Hash hash = parse_hash(key.get<std::string>());
            if (auto it = node.rejections.find(hash); it != node.rejections.end()) {
                result = {{"hash", hex_encode(hash)}, {"status", "rejected"}, {"reason", it->second}};
            } else if (auto it = node.receipts.find(hash); it != node.receipts.end()) {
                uint64_t conf = node.tip().height >= it->second.block_height
                                    ? node.tip().height - it->second.block_height + 1 : 0;
                Finality fin = node.finality_of(it->second.block_height);
                std::string lbl = fin == Finality::Soft
                    ? ("Received by node, not yet confirmed (" + std::to_string(conf) +
                       (conf == 1 ? " confirmation)" : " confirmations)"))
                    : (std::string("Final: ") + finality_str(fin) + " (" + std::to_string(conf) + " confirmations)");
                result = {{"hash", hex_encode(hash)},
                          {"status", "included"},
                          {"confirmations", conf},
                          {"label", lbl},
                          {"finality", finality_str(fin)},
                          {"block_height", it->second.block_height},
                          {"block_hash", hex_encode(it->second.block_hash)},
                          {"state_root", hex_encode(it->second.state_root)},
                          {"latency_ms", it->second.latency_ms}};
                if (it->second.preconf) {
                    result["preconfirmation"] = nlohmann::json{{"signature", hex_encode(it->second.preconf->data(), 64)},
                                                                {"sequencer", encode_address(node.parsed.sequencer)}};
                }
            } else {
                bool pending = false;
                for (const auto& m : node.mempool)
                    if (m.tx.hash() == hash) pending = true;
                result = {{"hash", hex_encode(hash)}, {"status", pending ? "pending" : "unknown"}};
                if (pending) result["label"] = "Received by node, not yet confirmed";
            }
        } else if (method == "tachyoncoin_getCovenant") {
            auto vid = decode_vault_id(arg(params, "id", 0).get<std::string>());
            auto it = node.state.covenants.find(vid);
            if (it == node.state.covenants.end()) throw Error("covenant not found");
            result = covenant_json(it->second);
        } else if (method == "tachyoncoin_listCovenants") {
            auto addr_p = arg(params, "address", 0);
            std::optional<Pubkey> filter;
            if (!addr_p.is_null() && addr_p.is_string() && !addr_p.get<std::string>().empty()) {
                filter = parse_account(addr_p.get<std::string>());
            }
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& [vid, c] : node.state.covenants) {
                if (filter) {
                    bool match = (c.owner == *filter) ||
                                 (c.kind == CovenantKind::Inherit && c.beneficiary == *filter) ||
                                 (c.kind == CovenantKind::Clawback &&
                                  (c.recovery_address == *filter || (c.pending_spend && c.pending_destination == *filter))) ||
                                 (c.kind == CovenantKind::Multisig &&
                                  std::find(c.signers.begin(), c.signers.end(), *filter) != c.signers.end()) ||
                                 (c.kind == CovenantKind::Htlc && c.htlc_recipient == *filter);
                    if (!match) continue;
                }
                arr.push_back(covenant_json(c));
            }
            result = {{"count", arr.size()}, {"covenants", std::move(arr)}};
        } else if (method == "tachyoncoin_getToken") {
            auto ca_p = arg(params, "ca", 0);
            if (ca_p.is_null()) ca_p = arg(params, "token_ca", 0);
            auto ca = decode_token_ca(ca_p.get<std::string>());
            auto it = node.state.tokens.find(ca);
            if (it == node.state.tokens.end()) throw Error("token not found");
            result = token_json(it->second);
        } else if (method == "tachyoncoin_listTokens") {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& [ca, t] : node.state.tokens) arr.push_back(token_json(t));
            result = {{"count", arr.size()}, {"tokens", std::move(arr)}};
        } else if (method == "tachyoncoin_getTokenBalances") {
            auto address = parse_account(arg(params, "address", 0).get<std::string>());
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& [k, bal] : node.state.token_balances) {
                if (k.second != address || bal == 0) continue;
                nlohmann::json row = {{"ca", encode_token_ca(k.first)}, {"balance", std::to_string(bal)}};
                if (auto tit = node.state.tokens.find(k.first); tit != node.state.tokens.end()) {
                    row["symbol"] = tit->second.symbol;
                    row["name"] = tit->second.name;
                    row["decimals"] = tit->second.decimals;
                }
                arr.push_back(std::move(row));
            }
            result = {{"address", encode_address(address)}, {"count", arr.size()}, {"balances", std::move(arr)}};
        } else if (method == "tachyoncoin_getDexPool") {
            auto id_p = arg(params, "ca", 0);
            if (id_p.is_null()) id_p = arg(params, "token_ca", 0);
            if (id_p.is_null()) id_p = arg(params, "pool_id", 0);
            std::string s = id_p.get<std::string>();
            const DexPool* found = nullptr;
            if (s.rfind(kPoolIdPrefix, 0) == 0) {
                auto pid = decode_pool_id(s);
                for (const auto& [ca, p] : node.state.dex_pools) {
                    if (p.pool_id == pid) { found = &p; break; }
                }
            } else {
                auto ca = decode_token_ca(s);
                auto it = node.state.dex_pools.find(ca);
                if (it != node.state.dex_pools.end()) found = &it->second;
            }
            if (!found) throw Error("dex pool not found");
            result = dex_pool_json(*found, node.state);
        } else if (method == "tachyoncoin_listDexPools") {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& [ca, p] : node.state.dex_pools) arr.push_back(dex_pool_json(p, node.state));
            result = {{"count", arr.size()}, {"pools", std::move(arr)}};
        } else if (method == "tachyoncoin_quoteDexSwap") {
            auto ca_p = arg(params, "ca", 0);
            if (ca_p.is_null()) ca_p = arg(params, "token_ca", 0);
            auto ca = decode_token_ca(ca_p.get<std::string>());
            auto dir_p = arg(params, "direction", 1);
            uint8_t dir = 0;
            if (dir_p.is_string()) {
                auto ds = dir_p.get<std::string>();
                if (ds == "tch_to_token" || ds == "0") dir = 0;
                else if (ds == "token_to_tch" || ds == "1") dir = 1;
                else throw Error("invalid swap direction");
            } else {
                uint64_t dv = uint_arg(dir_p, 99);
                if (dv > 1) throw Error("invalid swap direction");
                dir = static_cast<uint8_t>(dv);
            }
            uint64_t amt_in = uint_arg(arg(params, "amount_in", 2), 0);
            auto q = node.state.quote_dex_swap(ca, dir, amt_in);
            result = {{"token_ca", encode_token_ca(ca)},
                      {"direction", dir == 0 ? "tch_to_token" : "token_to_tch"},
                      {"amount_in", std::to_string(q.amount_in)},
                      {"amount_out", std::to_string(q.amount_out)},
                      {"reserve_in", std::to_string(q.reserve_in)},
                      {"reserve_out", std::to_string(q.reserve_out)},
                      {"new_reserve_in", std::to_string(q.new_reserve_in)},
                      {"new_reserve_out", std::to_string(q.new_reserve_out)},
                      {"fee_bps", q.fee_bps},
                      {"price_impact_bps", q.price_impact_bps}};
        } else if (method == "tachyoncoin_getDagInfo") {
            auto& tip = node.tip();
            auto git = node.ghostdag.find(tip.hash());
            result = {{"dag_activation_height", node.cfg.consensus.dag_activation_height},
                      {"dag_active", node.dag_active(tip.height) || node.dag_active(tip.height + 1)},
                      {"k", node.cfg.consensus.ghostdag_k},
                      {"max_parents", kMaxDagParents},
                      {"target_block_time_ms", kDagTargetBlockTimeMs},
                      {"daa_window", kDagDaaWindow},
                      {"emission_scale", kDagEmissionScale},
                      {"tip_count", node.dag_tips.size()},
                      {"virtual_tip", hex_encode(tip.hash())},
                      {"blue_score", git == node.ghostdag.end() ? tip.height : git->second.blue_score},
                      {"blue_work", git == node.ghostdag.end() ? hex_encode(Hash{}) : hex_encode(git->second.blue_work)}};
        } else if (method == "tachyoncoin_getDagTips") {
            nlohmann::json tips = nlohmann::json::array();
            for (const auto& h : node.dag_tips) {
                auto git = node.ghostdag.find(h);
                tips.push_back({{"hash", hex_encode(h)},
                                {"blue_score", git == node.ghostdag.end() ? 0 : git->second.blue_score},
                                {"blue_work", git == node.ghostdag.end() ? hex_encode(Hash{}) : hex_encode(git->second.blue_work)}});
            }
            result = {{"tips", tips}, {"count", node.dag_tips.size()}};
        } else if (method == "tachyoncoin_getBlockGhostdag") {
            auto hash_j = arg(params, "hash", 0);
            if (hash_j.is_null()) hash_j = arg(params, "block_hash", 0);
            Hash hash = parse_hash(hash_j.get<std::string>());
            auto git = node.ghostdag.find(hash);
            if (git == node.ghostdag.end()) throw Error("unknown block");
            auto hexes = [](const std::vector<Hash>& hs) {
                nlohmann::json a = nlohmann::json::array();
                for (const auto& h : hs) a.push_back(hex_encode(h));
                return a;
            };
            result = {{"hash", hex_encode(hash)},
                      {"selected_parent", hex_encode(git->second.selected_parent)},
                      {"blue_score", git->second.blue_score},
                      {"blue_work", hex_encode(git->second.blue_work)},
                      {"mergeset_blues", hexes(git->second.mergeset_blues)},
                      {"mergeset_reds", hexes(git->second.mergeset_reds)},
                      {"parent_hashes", hexes(git->second.parent_hashes)},
                      {"is_blue", git->second.is_blue}};
        } else if (method == "tachyoncoin_getStarkStatus") {
            result = {{"stark_activation_height", node.cfg.consensus.stark_activation_height},
                      {"stark_active", node.tip().height >= node.cfg.consensus.stark_activation_height},
                      {"stark_pi_mldsa_ctx_activation_height", node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"stark_pi_mldsa_ctx_active",
                       node.tip().height >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"stark_pi_mldsa_ctx_next_active",
                       (node.tip().height + 1) >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height},
                      {"stark_public_input_rule",
                       node.tip().height >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height ? 2 : 1},
                      {"stark_public_input_rule_next",
                       (node.tip().height + 1) >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height ? 2 : 1},
                      {"pq_sig_ctx", (node.tip().height + 1) >= node.cfg.consensus.stark_pi_mldsa_ctx_activation_height
                                         ? kPqTxCtxV2
                                         : ""},
                      {"field", "goldilocks"},
                      {"hash", "sha256"},
                      {"fri_queries", kStarkFriQueries},
                      {"security_bits", kStarkSecurityBits},
                      {"rollup_count", node.state.rollups.size()},
                      {"shielded_escrow", std::to_string(node.state.shielded_escrow)},
                      {"shielded_root", std::to_string(node.state.shielded_tree.root())},
                      {"shielded_notes", node.state.shielded_tree.next_index()}};
        } else if (method == "tachyoncoin_getRollup") {
            auto id = decode_rollup_id(arg(params, "id", 0).get<std::string>());
            auto it = node.state.rollups.find(id);
            if (it == node.state.rollups.end()) throw Error("rollup not found");
            const auto& r = it->second;
            result = {{"id", encode_rollup_id(r.id)},
                      {"operator", encode_address(r.operator_pk)},
                      {"state_root", hex_encode(r.state_root)},
                      {"vk", hex_encode(r.vk)},
                      {"da_commitment", hex_encode(r.da_commitment)},
                      {"authority", std::to_string(r.authority)},
                      {"escrow", std::to_string(r.escrow)},
                      {"batches", r.batches},
                      {"tx_count", r.last_tx_count}};
        } else if (method == "tachyoncoin_listRollups") {
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& [id, r] : node.state.rollups) {
                arr.push_back({{"id", encode_rollup_id(id)},
                               {"state_root", hex_encode(r.state_root)},
                               {"escrow", std::to_string(r.escrow)},
                               {"batches", r.batches}});
            }
            result = arr;
        } else if (method == "tachyoncoin_getShieldedPool") {
            result = {{"escrow", std::to_string(node.state.shielded_escrow)},
                      {"root", std::to_string(node.state.shielded_tree.root())},
                      {"notes", node.state.shielded_tree.next_index()},
                      {"nullifiers", node.state.shielded_nullifiers.size()},
                      {"roots", node.state.shielded_roots.size()}};
        } else if (method == "tachyoncoin_checkNullifier") {
            uint64_t nul = uint_arg(arg(params, "nullifier", 0), 0);
            result = {{"nullifier", std::to_string(nul)}, {"spent", node.state.shielded_nullifiers.count(nul) != 0}};
        } else if (method == "tachyoncoin_verifyStarkProof") {
            std::string air_name = arg(params, "air", 0).get<std::string>();
            AirKind air = AirKind::Fibonacci;
            if (air_name == "rollup_batch") air = AirKind::RollupBatch;
            else if (air_name == "rollup_withdraw") air = AirKind::RollupWithdraw;
            else if (air_name == "shielded_spend") air = AirKind::ShieldedSpend;
            else if (air_name != "fibonacci") throw Error("unknown stark air");
            std::vector<uint64_t> pub;
            for (const auto& v : arg(params, "public_inputs", 1)) pub.push_back(uint_arg(v, 0));
            auto proof = hex_decode(arg(params, "proof", 2).get<std::string>());
            std::string err;
            bool ok = stark_verify(air, pub, proof, &err);
            result = {{"ok", ok}, {"error", err}};
        } else if (method == "tachyoncoin_getAccount") {
            auto address = parse_account(arg(params, "address", 0).get<std::string>());
            auto account = node.state.account(address);
            result = {{"address", encode_address(address)},
                      {"balance", std::to_string(account.balance)},
                      {"balance_tch", format_amount(account.balance)},
                      {"xsat", std::to_string(account.xsat)},
                      {"xsat_amount", format_amount(account.xsat)},
                      {"nonce", account.nonce},
                      {"account_type", is_pq_account(address) ? "pq-mldsa44" : "ed25519"}};
        } else if (method == "tachyoncoin_sendTransaction" || method == "tachyoncoin_sendRawTransaction") {
            auto tx_param = arg(params, "tx", 0);
            if (tx_param.is_null()) tx_param = arg(params, "raw_tx", 0);
            auto raw = hex_decode(tx_param.get<std::string>());
            auto tx = Transaction::from_bytes(raw);
            Hash hash = tx.hash();
            auto res = node.try_admit(std::move(tx), true, 0, true);
            // Relay to peers: accepted txs, and a newly seen double-spend once so others can flag it.
            if (shared.p2p && (res.code == detail::AdmitCode::Accepted || res.code == detail::AdmitCode::ConflictNew))
                shared.p2p->announce_tx(hash, 0);
            if (res.code != detail::AdmitCode::Accepted) throw Error(res.error);
            shared.cv.notify_all();
            result = nlohmann::json{{"status", "pending"}, {"tx_hash", hex_encode(hash)}};
            // Only wait for inclusion when this node is actually mining. A seed or
            // idle miner with mine=false leaves the tx in the mempool.
            if (node.cfg.consensus.mine) result["__wait"] = hex_encode(hash);
        } else if (method == "tachyoncoin_faucet") {
            if (node.cfg.network == NetworkKind::Mainnet) throw Error("faucet is disabled on mainnet");
            require_admin_token(node, params);
            auto address = parse_account(arg(params, "address", 0).get<std::string>());
            uint64_t amount = 0;
            auto base = arg(params, "amount_base", 1);
            if (base.is_number()) amount = base.get<uint64_t>();
            else amount = parse_decimal_amount(arg(params, "amount", 1).get<std::string>());
            Hash hash = node.enqueue_faucet(address, amount);
            shared.cv.notify_all();
            result = {{"status", "pending"}, {"tx_hash", hex_encode(hash)}};
            if (node.cfg.consensus.mine) result["__wait"] = hex_encode(hash);
        } else if (method == "tachyoncoin_getBatchesAfter") {
            uint64_t after = arg(params, "after", 0).is_number() ? arg(params, "after", 0).get<uint64_t>() : 0;
            result = nlohmann::json::array();
            for (const auto& b : node.batches)
                if (b.header.number > after) result.push_back(batch_json(b));
        } else if (method == "tachyoncoin_getBatch") {
            uint64_t number = arg(params, "number", 0).get<uint64_t>();
            const LiveBatch* found = nullptr;
            for (const auto& b : node.batches)
                if (b.header.number == number) found = &b;
            if (!found) throw Error("no batch " + std::to_string(number));
            result = batch_json(*found);
        } else if (method == "tachyoncoin_getMerkleProof") {
            auto address = parse_account(arg(params, "address", 0).get<std::string>());
            const LiveBatch* batch = nullptr;
            for (auto it = node.batches.rbegin(); it != node.batches.rend(); ++it) {
                if (it->finality == Finality::Anchored || it->finality == Finality::Finalized) {
                    batch = &(*it);
                    break;
                }
            }
            if (!batch) throw Error("no batch has been anchored on the settlement chain yet");
            auto snap = node.snapshot_at(batch->header.last_height);
            auto proof = snap.prove(address);
            auto current = node.state.account(address);
            nlohmann::json siblings = nlohmann::json::array();
            for (const auto& s : proof.siblings) siblings.push_back(hex_encode(s));
            result = {{"address", encode_address(address)},
                      {"anchored_balance", std::to_string(proof.balance)},
                      {"anchored_balance_tch", format_amount(proof.balance)},
                      {"anchored_xsat", std::to_string(proof.xsat)},
                      {"anchored_nonce", proof.nonce},
                      {"current_balance", std::to_string(current.balance)},
                      {"current_balance_tch", format_amount(current.balance)},
                      {"current_nonce", current.nonce},
                      {"leaf", hex_encode(proof.leaf)},
                      {"siblings", siblings},
                      {"state_root", hex_encode(proof.root)},
                      {"batch_number", batch->header.number},
                      {"batch_hash", hex_encode(batch->batch_hash)},
                      {"anchor_txid", batch->anchor_txid ? nlohmann::json(*batch->anchor_txid) : nlohmann::json(nullptr)},
                      {"finality", finality_str(batch->finality)},
                      {"confirmations", batch->confirmations}};
        } else if (method == "tachyoncoin_getBridgeInfo") {
            if (!node.cfg.bridge) {
                result = {{"enabled", false}};
            } else {
                result = {{"enabled", true},
                          {"address", node.cfg.bridge->address},
                          {"threshold", node.cfg.bridge->threshold},
                          {"members", node.cfg.bridge->pubkey_hex},
                          {"redeem_script_hex", node.cfg.bridge->redeem_script_hex},
                          {"miner_fee_sats", node.cfg.bridge->miner_fee_sats},
                          {"paused", node.bridge_paused},
                          {"pause_reason", node.pause_reason ? nlohmann::json(*node.pause_reason) : nlohmann::json(nullptr)},
                          {"peg", "1 xSAT base unit = 1 satoshi, enforced by the federation, not by Bitcoin script"}};
            }
        } else if (method == "tachyoncoin_getWithdrawal") {
            auto key = arg(params, "tx", 0);
            if (key.is_null()) key = arg(params, "hash", 0);
            Hash hash = parse_hash(key.get<std::string>());
            auto it = node.withdrawals.find(hash);
            if (it == node.withdrawals.end()) throw Error("withdrawal not found");
            auto& w = it->second;
            result = {{"tx_hash", hex_encode(w.tx_hash)},
                      {"amount", std::to_string(w.amount)},
                      {"amount_tch", format_amount(w.amount)},
                      {"btc_address", w.btc_address},
                      {"height", w.height},
                      {"finality", finality_str(node.finality_of(w.height))},
                      {"payout_txid", w.payout_txid ? nlohmann::json(*w.payout_txid) : nlohmann::json(nullptr)},
                      {"error", w.error ? nlohmann::json(*w.error) : nlohmann::json(nullptr)}};
        } else if (method == "tachyoncoin_getTxStatus") {
            auto key = arg(params, "hash", 0);
            if (key.is_null()) key = arg(params, "tx", 0);
            if (!key.is_string()) throw Error("hash required");
            result = tx_status_json(node, parse_hash(key.get<std::string>()));
        } else if (method == "tachyoncoin_getTxStatuses") {
            auto list = arg(params, "hashes", 0);
            if (!list.is_array()) throw Error("hashes must be an array");
            if (list.size() > 50) throw Error("at most 50 hashes per call");
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& v : list) {
                if (!v.is_string()) throw Error("hashes must be strings");
                arr.push_back(tx_status_json(node, parse_hash(v.get<std::string>())));
            }
            result = {{"statuses", arr}, {"tip_height", node.tip().height}};
        } else if (method == "tachyoncoin_getPendingTransactions") {
            auto address = parse_account(arg(params, "address", 0).get<std::string>());
            uint64_t limit = std::min<uint64_t>(std::max<uint64_t>(uint_arg(arg(params, "limit", 1), 50), 1), 50);
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& m : node.mempool) {
                if (arr.size() >= limit) break;
                if (m.tx.sender == address || m.tx.receiver == address) arr.push_back(pending_tx_json(node, m.tx));
            }
            for (const auto& [h, tx] : node.conflict_txs) {
                if (arr.size() >= limit) break;
                if (tx.sender == address || tx.receiver == address) arr.push_back(pending_tx_json(node, tx));
            }
            result = {{"address", encode_address(address)}, {"count", arr.size()}, {"txs", arr}, {"tip_height", node.tip().height}};
        } else if (method == "tachyoncoin_getNetworkStats") {
            uint64_t window = std::min<uint64_t>(std::max<uint64_t>(uint_arg(arg(params, "window", 0), 30), 1), 144);
            result = network_stats_json(node, shared, window);
        } else if (method == "tachyoncoin_getMempoolInfo") {
            size_t local = 0;
            for (const auto& m : node.mempool)
                if (auto it = node.seen_txs.find(m.tx.hash()); it != node.seen_txs.end() && it->second.local) ++local;
            result = {{"size", node.mempool.size()},
                      {"max_size", detail::kMaxMempool},
                      {"local", local},
                      {"conflict_slots", node.nonce_slots.size()},
                      {"expiry_hours", detail::kMempoolExpiryMs / 3600000},
                      {"max_stark_proof_bytes", node.cfg.mempool.max_stark_proof_bytes},
                      {"stark_verify_global_budget", node.cfg.mempool.stark_verify_global_budget},
                      {"stark_verify_peer_budget", node.cfg.mempool.stark_verify_peer_budget},
                      {"stark_verify_local_reserve", node.cfg.mempool.stark_verify_local_reserve},
                      {"stark_verify_window_ms", node.cfg.mempool.stark_verify_window_ms}};
        } else if (method == "tachyoncoin_getPeerInfo") {
            // Local RPC only (lists peer IPs); the public gateway does not forward it.
            nlohmann::json arr = nlohmann::json::array();
            if (shared.p2p) {
                for (const auto& p : shared.p2p->peers())
                    arr.push_back({{"id", p.id}, {"addr", p.addr}, {"inbound", p.inbound}, {"version", p.version},
                                   {"relay", p.version >= 2 ? "txinv" : "tx-push"}, {"ready", p.ready},
                                   {"listen_port", p.listen_port}, {"ban_score", p.ban_score},
                                   {"connected_ms", p.connected_ms}, {"txs_received", p.txs_received},
                                   {"blocks_received", p.blocks_received},
                                   {"height", p.height},
                                   {"encrypted", p.encrypted},
                                   {"session_id", p.session_id},
                                   {"peer_identity", p.peer_identity}});
            }
            result = {{"count", arr.size()}, {"peers", arr}};
        } else if (method == "tachyoncoin_getNetworkInfo") {
            nlohmann::json net = {{"p2p", static_cast<bool>(shared.p2p)}, {"protocol_version", kP2pProtocolVersion}};
            net["p2p_encryption"] = shared.node->cfg.p2p_encryption;
            if (shared.p2p) {
                auto st = shared.p2p->stats();
                net["listen"] = shared.p2p->bound();
                net["inbound"] = st.inbound;
                net["outbound"] = st.outbound;
                net["known_addresses"] = st.known_addresses;
                net["banned"] = st.banned;
                net["tx_requests_in_flight"] = st.tx_requests_in_flight;
                net["seeds"] = st.seeds;
                net["persistent_peers"] = st.persistent_peers;
                net["compact_blocks_sent"] = st.compact_blocks_sent;
                net["compact_blocks_received"] = st.compact_blocks_received;
                net["mempool_hit_count"] = st.mempool_hit_count;
                net["missing_tx_recoveries"] = st.missing_tx_recoveries;
            }
            net["height"] = node.tip().height;
            net["mempool"] = node.mempool.size();
            net["undo_reorgs_count"] = node.undo_reorgs_count;
            net["fallback_replay_reorgs_count"] = node.fallback_replay_reorgs_count;
            auto sp = node.sync_progress();
            if (sp.peer_height) net["peer_height"] = *sp.peer_height;
            else net["peer_height"] = nullptr;
            net["syncing"] = sp.syncing;
            net["sync_phase"] = sp.phase;
            if (sp.progress_pct) net["sync_progress_pct"] = std::round(*sp.progress_pct * 100.0) / 100.0;
            else net["sync_progress_pct"] = nullptr;
            net["sync_blocks_per_sec"] = std::round(sp.blocks_per_sec * 100.0) / 100.0;
            if (sp.eta_seconds) net["sync_eta_seconds"] = *sp.eta_seconds;
            else net["sync_eta_seconds"] = nullptr;
            net["sync_stalled"] = sp.stalled;
            result = net;
        } else if (method == "tachyoncoin_getP2pStats") {
            nlohmann::json net = {{"p2p", static_cast<bool>(shared.p2p)}, {"protocol_version", kP2pProtocolVersion}};
            if (shared.p2p) {
                auto st = shared.p2p->stats();
                net["listen"] = shared.p2p->bound();
                net["inbound"] = st.inbound;
                net["outbound"] = st.outbound;
                net["persistent_peers"] = st.persistent_peers;
                net["compact_blocks_sent"] = st.compact_blocks_sent;
                net["compact_blocks_received"] = st.compact_blocks_received;
                net["mempool_hit_count"] = st.mempool_hit_count;
                net["missing_tx_recoveries"] = st.missing_tx_recoveries;
                net["orphan_pool"] = st.orphan_pool;
                net["parent_asks"] = st.parent_asks;
                net["known_addresses"] = st.known_addresses;
                net["banned"] = st.banned;
            }
            net["undo_reorgs_count"] = node.undo_reorgs_count;
            net["fallback_replay_reorgs_count"] = node.fallback_replay_reorgs_count;
            net["height"] = node.tip().height;
            net["mempool"] = node.mempool.size();
            result = net;
        } else if (method == "tachyoncoin_status") {
            result = {{"height", node.tip().height}, {"mode", node.cfg.mode}};
        } else {
            throw Error("unknown method " + method);
        }
        if (result.contains("__wait")) {
            Hash hash = parse_hash(result["__wait"].get<std::string>());
            result = {{"__wait_hash", hex_encode(hash)}};
        }
        return {{"jsonrpc", "2.0"}, {"id", id}, {"result", result}, {"__id_keep", true}};
    } catch (const std::exception& e) {
        return {{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", -32000}, {"message", e.what()}}}};
    }
}

SubmitResult wait_for(Handle::Shared& shared, const Hash& hash, uint64_t timeout_ms) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::unique_lock lock(shared.mu);
    while (true) {
        detail::Node& node = *shared.node;
        if (auto it = node.receipts.find(hash); it != node.receipts.end()) {
            SubmitResult r;
            r.tx_hash = hash;
            r.block_height = it->second.block_height;
            r.block_hash = it->second.block_hash;
            r.state_root = it->second.state_root;
            r.latency_ms = it->second.latency_ms;
            r.preconf_signature = it->second.preconf.value_or(Sig{});
            r.sequencer = node.parsed.sequencer;
            return r;
        }
        if (auto it = node.rejections.find(hash); it != node.rejections.end()) throw Error(it->second);
        if (std::chrono::steady_clock::now() >= deadline) throw Error("timed out waiting for the transaction to enter a block");
        shared.cv.wait_until(lock, deadline);
    }
}

nlohmann::json submit_json(const SubmitResult& result) {
    return {{"status", "soft"},
            {"finality", "soft"},
            {"tx_hash", hex_encode(result.tx_hash)},
            {"block_height", result.block_height},
            {"block_hash", hex_encode(result.block_hash)},
            {"state_root", hex_encode(result.state_root)},
            {"latency_ms", result.latency_ms},
            {"preconfirmation",
             {{"signature", hex_encode(result.preconf_signature.data(), 64)},
              {"sequencer", encode_address(result.sequencer)}}}};
}

void send_all(int fd, const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

void send_rpc_reply(int fd, int status, const char* reason, const std::string& dumped) {
    std::string raw = "HTTP/1.1 " + std::to_string(status) + " " + reason +
                      "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(dumped.size()) +
                      "\r\nConnection: close\r\n\r\n" + dumped;
    send_all(fd, raw);
}

std::string rpc_error_json(int code, const std::string& message) {
    nlohmann::json err = {{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", code}, {"message", message}}}};
    return err.dump();
}

void handle_rpc_connection(int fd, std::shared_ptr<Handle::Shared> shared) {
    try {
        auto req = read_http(fd);
        auto response = dispatch(req.body, *shared);
        if (response.contains("result") && response["result"].is_object() && response["result"].contains("__wait_hash")) {
            Hash hash = parse_hash(response["result"]["__wait_hash"].get<std::string>());
            uint64_t timeout = std::max<uint64_t>(1000, shared->node->cfg.slot_ms * 4);
            auto result = wait_for(*shared, hash, timeout);
            auto id = response["id"];
            response = {{"jsonrpc", "2.0"}, {"id", id}, {"result", submit_json(result)}};
        }
        if (response.contains("__id_keep")) response.erase("__id_keep");
        send_rpc_reply(fd, 200, "OK", response.dump());
    } catch (const HttpReject& r) {
        const char* reason = r.status == 403 ? "Forbidden" : r.status == 413 ? "Payload Too Large" : "Bad Request";
        send_rpc_reply(fd, r.status, reason, rpc_error_json(-32600, r.message));
    } catch (const std::exception& e) {
        send_rpc_reply(fd, 200, "OK", rpc_error_json(-32000, e.what()));
    }
    ::close(fd);
}

void serve(int listen_fd, std::shared_ptr<Handle::Shared> shared) {
    while (!shared->stop.load()) {
        // poll(), unlike select()+FD_SET, keeps accepting after the process has opened
        // more than FD_SETSIZE descriptors (LevelDB plus peer sockets on a long-lived seed).
        pollfd pfd{};
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        int ready = poll(&pfd, 1, 200);
        if (ready <= 0) continue;
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd < 0) continue;
        tachyoncoin::set_nosigpipe(fd);
        // M-3: time out slow or stalled clients.
        timeval io{kRpcIoTimeoutSecs, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));
        // Refuse immediately when the handler pool is full. Waiting here stops accept()
        // and lets the kernel listen backlog fill, which shows up as NODE OFFLINE.
        if (shared->inflight.load() >= kMaxRpcConnections || shared->stop.load()) {
            if (!shared->stop.load())
                send_rpc_reply(fd, 503, "Service Unavailable", rpc_error_json(-32000, "too many RPC connections, try again"));
            ::close(fd);
            continue;
        }
        // Detach each worker so the accept loop never stalls waiting to join a long-running
        // RPC call (e.g. tachyoncoin_generate or wait_for). Shutdown waits for inflight == 0.
        shared->inflight.fetch_add(1);
        try {
            std::thread([fd, shared] {
                try {
                    handle_rpc_connection(fd, shared);
                } catch (...) {
                    ::close(fd);
                }
                shared->inflight.fetch_sub(1);
            }).detach();
        } catch (const std::exception&) {
            shared->inflight.fetch_sub(1);
            ::close(fd);
        }
    }
    while (shared->inflight.load() > 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
}

void bitcoin_tick(Handle::Shared& shared, BitcoinRpc& rpc, const BitcoinConfig& cfg, bool& checked) {
    if (!checked) {
        try {
            auto chain = rpc.assert_safe_chain(cfg.network);
            log_line("info", "settlement chain is " + chain);
            checked = true;
        } catch (const std::exception& e) {
            std::string msg = e.what();
            if (msg.find("refusing") != std::string::npos) {
                std::lock_guard lock(shared.mu);
                shared.node->btc_fatal = msg;
            }
            throw;
        }
    }
    {
        std::lock_guard lock(shared.mu);
        if (shared.node->btc_fatal) return;
    }
    std::string bridge_addr;
    uint64_t required = 6;
    std::vector<std::string> known;
    {
        std::lock_guard lock(shared.mu);
        if (shared.node->cfg.bridge) bridge_addr = shared.node->cfg.bridge->address;
        required = shared.node->cfg.finality_confirmations;
        for (const auto& b : shared.node->batches)
            if (b.anchor_txid) known.push_back(*b.anchor_txid);
    }
    uint64_t tip = rpc.block_count();
    std::vector<AnchorObservation> anchors;
    std::vector<SeenDeposit> deposits;
    std::vector<BridgeUtxo> utxos;
    if (!bridge_addr.empty()) std::tie(anchors, deposits, utxos) = scan_range(rpc, 0, tip, bridge_addr);
    std::vector<TxObs> observations;
    for (const auto& txid : known) {
        try {
            observations.push_back(rpc.observe_txid(cfg.anchor_wallet, txid, required));
        } catch (const std::exception& e) {
            log_line("warn", std::string("observe ") + txid + ": " + e.what());
        }
    }
    std::optional<AnchorJob> job;
    std::optional<PayoutJob> payout;
    {
        std::lock_guard lock(shared.mu);
        shared.node->utxos = utxos;
        shared.node->refresh_anchors(anchors, observations);
        if (!bridge_addr.empty()) shared.node->consider_deposits(deposits);
        job = shared.node->take_anchor_job();
    }
    if (job) {
        std::optional<std::string> txid;
        std::optional<std::string> err;
        try {
            txid = rpc.send_opreturn(cfg.anchor_wallet, job->payload.data(), job->payload.size());
        } catch (const std::exception& e) {
            err = e.what();
        }
        std::lock_guard lock(shared.mu);
        shared.node->note_anchor(job->number, txid, err);
    }
    {
        std::lock_guard lock(shared.mu);
        payout = shared.node->take_payout();
    }
    if (payout) {
        BridgeConfig bridge;
        {
            std::lock_guard lock(shared.mu);
            bridge = *shared.node->cfg.bridge;
        }
        std::optional<std::string> txid;
        std::string err;
        try {
            if (payout->amount <= bridge.miner_fee_sats) throw Error("amount does not cover the miner fee");
            uint64_t total = 0;
            for (const auto& u : payout->inputs) total += u.sats;
            if (total < payout->amount) throw Error("bridge utxo set cannot cover the withdrawal");
            std::vector<std::pair<std::string, uint64_t>> outputs{{payout->btc_address, payout->amount - bridge.miner_fee_sats}};
            uint64_t change = total - payout->amount;
            if (change > 546) outputs.emplace_back(bridge.address, change);
            std::vector<SpendInput> inputs;
            for (const auto& u : payout->inputs) inputs.push_back({u.txid, u.vout, u.sats, u.script_pubkey_hex});
            txid = rpc.sign_and_send_multisig(inputs, outputs, bridge.sign_wifs, bridge.redeem_script_hex);
        } catch (const std::exception& e) {
            err = e.what();
        }
        std::lock_guard lock(shared.mu);
        shared.node->finish_payout(payout->tx_hash, txid, err);
    }
}

void sync_follower(Handle::Shared& shared, const std::string& peer, const std::optional<BitcoinRpc>& rpc) {
    uint64_t local_height = 0;
    std::string local_genesis;
    std::optional<BridgeConfig> bridge;
    uint64_t required = 6;
    {
        std::lock_guard lock(shared.mu);
        if (shared.node->cfg.is_leader()) return;
        if (shared.node->sync_halted) throw Error(*shared.node->sync_halted);
        local_height = shared.node->tip().height;
        local_genesis = hex_encode(shared.node->genesis_hash);
        bridge = shared.node->cfg.bridge;
        required = shared.node->cfg.finality_confirmations;
    }
    auto head = l2_call(peer, "tachyoncoin_getChainHead", nlohmann::json::object());
    if (head.value("genesis_hash", "") != local_genesis) {
        std::lock_guard lock(shared.mu);
        shared.node->sync_halted = "peer genesis does not match local genesis";
        throw Error("peer genesis does not match local genesis");
    }
    uint64_t remote_height = head.value("height", 0);
    uint64_t height = local_height;
    while (height < remote_height) {
        auto block_json = l2_call(peer, "tachyoncoin_getBlockByHeight", {{"height", height + 1}});
        auto bytes = hex_decode(block_json.value("hex", ""));
        auto block = Block::from_bytes(bytes);
        if (rpc && bridge) {
            for (const auto& tx : block.txs) {
                if (tx.kind != TxKind::Deposit || !tx.btc_txid) continue;
                try {
                    auto [confs, raw] = rpc->raw_transaction(hex_encode(*tx.btc_txid));
                    if (confs < static_cast<int64_t>(required)) throw Error("deposit confirmations");
                    uint64_t paid = 0;
                    bool recipient_ok = false;
                    for (const auto& vout : raw.vouts) {
                        if (vout.address && *vout.address == bridge->address) paid += vout.sats;
                        if (vout.kind == "nulldata") {
                            auto payload = opreturn_payload_hex(vout.script_hex);
                            if (!payload) continue;
                            try {
                                auto marker = DepositMarker::decode(payload->data(), payload->size());
                                if (marker.recipient == tx.receiver) recipient_ok = true;
                            } catch (...) {
                            }
                        }
                    }
                    if (!recipient_ok || paid != tx.amount) throw Error("deposit does not match the credit");
                } catch (const Error& e) {
                    if (std::string(e.what()).find("does not match") != std::string::npos) {
                        std::lock_guard lock(shared.mu);
                        shared.node->sync_halted = e.what();
                    }
                    throw;
                }
            }
        }
        detail::Node::PowJob pow;
        {
            std::lock_guard lock(shared.mu);
            if (shared.node->tip().height >= block.height) {
                height = shared.node->tip().height;
                continue;
            }
            if (shared.node->all_blocks.count(block.hash())) {
                height = shared.node->tip().height;
                continue;
            }
            pow = shared.node->pow_job(block);
        }
        detail::Node::verify_pow_job(pow);
        std::lock_guard lock(shared.mu);
        if (shared.node->tip().height >= block.height) {
            height = shared.node->tip().height;
            continue;
        }
        shared.node->accept_block(std::move(block), true, true);
        height = shared.node->tip().height;
        shared.cv.notify_all();
    }
    uint64_t have = 0;
    {
        std::lock_guard lock(shared.mu);
        if (!shared.node->batches.empty()) have = shared.node->batches.back().header.number;
    }
    auto remote = l2_call(peer, "tachyoncoin_getBatchesAfter", {{"after", have}});
    if (!remote.is_array()) return;
    for (const auto& value : remote) {
        auto live = batch_from_json(value);
        std::lock_guard lock(shared.mu);
        bool exists = false;
        for (const auto& b : shared.node->batches)
            if (b.header.number == live.header.number) exists = true;
        if (exists) continue;
        shared.node->check_batch(live);
        shared.node->da.put(shared.node->blob_bytes(live.header.first_height, live.header.last_height, live.header.number));
        auto dumped = batch_json(live).dump();
        shared.node->store.put_batch(live.header.number, std::vector<uint8_t>(dumped.begin(), dumped.end()));
        shared.node->batches.push_back(std::move(live));
    }
}

void slot_loop(std::shared_ptr<Handle::Shared> shared) {
    std::optional<BitcoinRpc> rpc;
    BitcoinConfig btc_cfg;
    bool have_btc = false;
    {
        std::lock_guard lock(shared->mu);
        if (shared->node->cfg.bitcoin) {
            btc_cfg = *shared->node->cfg.bitcoin;
            have_btc = true;
        }
    }
    if (have_btc) rpc = BitcoinRpc(btc_cfg.rpc_url, btc_cfg.rpc_user, btc_cfg.rpc_password);
    auto last_btc = std::chrono::steady_clock::now() - std::chrono::seconds(10);
    bool chain_checked = false;
    while (!shared->stop.load()) {
        {
            std::unique_lock lock(shared->mu);
            try {
                shared->node->maybe_prune(now_ms());
                shared->node->produce(now_ms(), &lock);
                shared->node->maybe_seal(now_ms());
                shared->node->maybe_log_sync_progress();
            } catch (const std::exception& e) {
                log_line("error", e.what());
            }
            shared->cv.notify_all();
        }
        std::string peer;
        {
            std::lock_guard lock(shared->mu);
            peer = shared->node->cfg.peer_url;
        }
        if (!peer.empty()) {
            try {
                sync_follower(*shared, peer, rpc);
            } catch (const std::exception& e) {
                log_line("warn", std::string("follower sync: ") + e.what());
            }
        }
        if (rpc && std::chrono::steady_clock::now() - last_btc >= std::chrono::milliseconds(400)) {
            last_btc = std::chrono::steady_clock::now();
            try {
                bitcoin_tick(*shared, *rpc, btc_cfg, chain_checked);
            } catch (const std::exception& e) {
                log_line("warn", std::string("settlement watcher: ") + e.what());
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

// Splits "host:port". Supports "[::1]:port" and a bare IPv6 literal without a port.
void split_listen(const std::string& listen, std::string& host, int& port) {
    if (!listen.empty() && listen.front() == '[') {
        auto close = listen.find(']');
        if (close == std::string::npos) throw Error("bad listen address " + listen);
        host = listen.substr(1, close - 1);
        port = (close + 1 < listen.size() && listen[close + 1] == ':') ? std::stoi(listen.substr(close + 2)) : 0;
        return;
    }
    auto colon = listen.rfind(':');
    if (colon != std::string::npos && listen.find(':') != colon) {
        // Bare IPv6. "::1:<port>" is the loopback address plus a port; anything else has no port.
        std::string tail = listen.substr(colon + 1);
        if (lower_copy(listen.substr(0, colon)) == "::1" && !tail.empty() &&
            tail.find_first_not_of("0123456789") == std::string::npos) {
            host = "::1";
            port = std::stoi(tail);
            return;
        }
        host = listen;
        port = 0;
        return;
    }
    host = colon == std::string::npos ? "127.0.0.1" : listen.substr(0, colon);
    port = colon == std::string::npos ? 0 : std::stoi(listen.substr(colon + 1));
}

bool is_loopback_listen_host(const std::string& host) {
    std::string h = lower_copy(host);
    if (h == "localhost" || h == "::1") return true;
    in_addr a{};
    return inet_pton(AF_INET, h.c_str(), &a) == 1 && (ntohl(a.s_addr) >> 24) == 127;
}

int bind_listen(const std::string& listen, std::string& bound) {
    std::string host;
    int port = 0;
    split_listen(listen, host, port);
    if (host.empty()) host = "127.0.0.1";
    std::string h = lower_copy(host);
    // H-2: "localhost" used to fail inet_pton and silently bind 0.0.0.0. Map it to loopback.
    if (h == "localhost") h = "127.0.0.1";
    if (h == "::1") {
        int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) throw Error("socket");
        tachyoncoin::set_nosigpipe(fd);
        int yes = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, "::1", &addr.sin6_addr) != 1) { ::close(fd); throw Error("bad listen address " + listen); }
        if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) { ::close(fd); throw Error(std::string("bind ") + listen); }
        if (::listen(fd, 64) < 0) { ::close(fd); throw Error("listen"); }
        socklen_t len = sizeof(addr);
        getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
        if (!IN6_IS_ADDR_LOOPBACK(&addr.sin6_addr)) { ::close(fd); throw Error("RPC bind is not loopback: " + listen); }
        bound = "[::1]:" + std::to_string(ntohs(addr.sin6_port));
        return fd;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    // H-2: never fall back to the wildcard address when the host is not an IPv4 literal.
    if (inet_pton(AF_INET, h.c_str(), &addr.sin_addr) != 1)
        throw Error("listen host must be an IP address or localhost, not \"" + host + "\"");
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw Error("socket");
    tachyoncoin::set_nosigpipe(fd);
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) { ::close(fd); throw Error(std::string("bind ") + listen); }
    if (::listen(fd, 64) < 0) { ::close(fd); throw Error("listen"); }
    socklen_t len = sizeof(addr);
    getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    bound = host + ":" + std::to_string(ntohs(addr.sin_port));
    return fd;
}

}  // namespace

Handle::~Handle() { stop(); }
Handle::Handle(Handle&& other) noexcept
    : shared(std::move(other.shared)), threads(std::move(other.threads)), stopped(other.stopped.load()) {}
Handle& Handle::operator=(Handle&& other) noexcept {
    if (this != &other) {
        stop();
        shared = std::move(other.shared);
        threads = std::move(other.threads);
        stopped.store(other.stopped.load());
    }
    return *this;
}
void Handle::stop() {
    if (!shared || stopped.exchange(true)) return;
    shared->stop.store(true);
    shared->cv.notify_all();
    if (shared->p2p) shared->p2p->stop();
    if (shared->listen_fd >= 0) {
        ::shutdown(shared->listen_fd, SHUT_RDWR);
        ::close(shared->listen_fd);
        shared->listen_fd = -1;
    }
    for (auto& t : threads)
        if (t.joinable()) t.join();
    threads.clear();
    if (shared && shared->node) {
        try {
            std::lock_guard lock(shared->mu);
            shared->node->write_snapshot(true);
        } catch (...) {
        }
    }
    if (shared) shared->node.reset();
}
std::string Handle::rpc_url() const { return shared->rpc_url; }
HeadView Handle::head() const {
    std::lock_guard lock(shared->mu);
    HeadView h;
    h.height = shared->node->tip().height;
    h.state_root = shared->node->tip().state_root;
    h.block_hash = shared->node->tip().hash();
    h.genesis_hash = shared->node->genesis_hash;
    h.chain_id = shared->node->cfg.chain_id;
    return h;
}
Account Handle::account(const Pubkey& address) const {
    std::lock_guard lock(shared->mu);
    return shared->node->state.account(address);
}
uint64_t Handle::min_fee() const {
    std::lock_guard lock(shared->mu);
    return shared->node->current_min_fee();
}
FeeSchedule Handle::fee_schedule() const {
    std::lock_guard lock(shared->mu);
    return shared->node->cfg.fees.schedule();
}
uint64_t Handle::display_btc_price_usd() const {
    std::lock_guard lock(shared->mu);
    return shared->node->cfg.display_btc_price_usd;
}
std::tuple<uint64_t, uint64_t, uint64_t> Handle::supply() const {
    std::lock_guard lock(shared->mu);
    auto em = shared->node->cfg.consensus.emission();
    uint64_t reward = em.subsidy_at(shared->node->tip().height);
    if (shared->node->dag_active(shared->node->tip().height)) {
        uint64_t score = shared->node->tip().height;
        if (auto gd = shared->node->ghostdag.find(shared->node->tip().hash()); gd != shared->node->ghostdag.end())
            score = gd->second.blue_score;
        reward = dag_blue_subsidy(em, score, shared->node->cfg.consensus.dag_activation_height, shared->node->state.tch_minted, true);
    }
    return {shared->node->state.tch_minted, em.max_supply, reward};
}
std::optional<BlockSummary> Handle::block_summary(uint64_t height) const {
    std::lock_guard lock(shared->mu);
    auto it = shared->node->blocks.find(height);
    if (it == shared->node->blocks.end()) return std::nullopt;
    BlockSummary s;
    s.height = it->second.height;
    s.hash = it->second.hash();
    s.waves = it->second.waves;
    s.tx_count = it->second.txs.size();
    s.state_root = it->second.state_root;
    s.parent = it->second.parent;
    return s;
}
Hash Handle::admit(Transaction tx) {
    auto raw = tx.to_bytes();
    (void)raw;
    std::lock_guard lock(shared->mu);
    auto res = shared->node->try_admit(std::move(tx), true, 0, true);
    if (shared->p2p && (res.code == detail::AdmitCode::Accepted || res.code == detail::AdmitCode::ConflictNew))
        shared->p2p->announce_tx(res.hash, 0);  // queued; the relay thread does the network I/O
    if (res.code != detail::AdmitCode::Accepted) throw Error(res.error);
    return res.hash;
}
std::string Handle::testing_admit(Transaction tx, uint64_t peer, bool local) {
    std::lock_guard lock(shared->mu);
    auto res = shared->node->try_admit(std::move(tx), true, peer, local);
    if (res.code == detail::AdmitCode::Accepted) return {};
    return res.error;
}
SubmitResult Handle::wait_tx(Hash hash, uint64_t timeout_ms) { return wait_for(*shared, hash, timeout_ms); }
SubmitResult Handle::submit(Transaction tx) {
    auto hash = admit(std::move(tx));
    return wait_tx(hash, std::max<uint64_t>(1000, shared->node->cfg.slot_ms * 4));
}
SubmitResult Handle::faucet(Pubkey to, uint64_t amount) {
    Hash hash;
    {
        std::lock_guard lock(shared->mu);
        hash = shared->node->enqueue_faucet(to, amount);
    }
    return wait_tx(hash, std::max<uint64_t>(1000, shared->node->cfg.slot_ms * 4));
}
State Handle::state() const {
    std::lock_guard lock(shared->mu);
    return shared->node->state;
}
Block Handle::tip() const {
    std::lock_guard lock(shared->mu);
    return shared->node->tip();
}
Block Handle::genesis() const {
    std::lock_guard lock(shared->mu);
    return shared->node->blocks.at(0);
}
void Handle::testing_force_mine(uint64_t now) {
    std::unique_lock lock(shared->mu);
    shared->node->force_mine(now, &lock);
}
std::string Handle::testing_accept(Block block) {
    std::lock_guard lock(shared->mu);
    try {
        bool extended = shared->node->accept_block(std::move(block));
        return extended ? "extended" : "stored";
    } catch (const std::exception& e) {
        return std::string("error: ") + e.what();
    }
}
Hash Handle::tip_work() const {
    std::lock_guard lock(shared->mu);
    return shared->node->tip_work();
}
Hash Handle::work_of(const Hash& block_hash) const {
    std::lock_guard lock(shared->mu);
    auto it = shared->node->work.find(block_hash);
    return it == shared->node->work.end() ? Hash{} : it->second;
}
Pubkey Handle::sequencer_pubkey() const {
    std::lock_guard lock(shared->mu);
    return shared->node->parsed.sequencer;
}
std::string Handle::p2p_bound() const { return shared && shared->p2p ? shared->p2p->bound() : std::string(); }
void Handle::testing_ignore_peer_txs(bool ignore) {
    std::lock_guard lock(shared->mu);
    shared->ignore_peer_txs = ignore;
}
void Handle::testing_hold_block_sync(bool hold) {
    if (shared && shared->p2p) shared->p2p->testing_hold_block_sync(hold);
}
void Handle::testing_set_mining_sync_stall_ms(int64_t ms) {
    if (!shared || !shared->node) return;
    std::lock_guard lock(shared->mu);
    shared->node->mining_sync_stall_ms = ms < 0 ? 0 : ms;
}
Handle::MemoryStats Handle::memory_stats() const {
    MemoryStats out;
    if (!shared || !shared->node) return out;
    std::lock_guard lock(shared->mu);
    const auto& n = *shared->node;
    out.all_blocks = n.all_blocks.size();
    out.known_blocks = n.all_blocks.known_size();
    out.dag_states = n.dag_states.size();
    out.snapshots = n.snapshots.size();
    out.undos = n.undos.size();
    out.past_index = n.past_index.size();
    for (const auto& [_, s] : n.past_index) out.past_hashes += s ? s->size() : 0;
#ifdef __linux__
    std::ifstream f("/proc/self/statm");
    uint64_t total = 0, res = 0;
    if (f >> total >> res) out.rss_kb = res * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)) / 1024;
#endif
    return out;
}
void Handle::testing_drop_undo(const Hash& block_hash) {
    std::lock_guard lock(shared->mu);
    shared->node->undos.erase(block_hash);
    shared->node->store.delete_undo(block_hash);
}
uint64_t Handle::undo_reorgs_count() const {
    std::lock_guard lock(shared->mu);
    return shared->node->undo_reorgs_count;
}
uint64_t Handle::fallback_replay_reorgs_count() const {
    std::lock_guard lock(shared->mu);
    return shared->node->fallback_replay_reorgs_count;
}
Hash Handle::export_snapshot(const std::string& output_path) const {
    std::lock_guard lock(shared->mu);
    auto snap = shared->node->build_snapshot_v2();
    auto bytes = snap.to_bytes();
    write_snapshot_file_atomic(output_path, bytes);
    return ChainSnapshotV2::file_sha256(bytes);
}
uint64_t Handle::earliest_available_height() const {
    std::lock_guard lock(shared->mu);
    return shared->node->earliest_available_height();
}
std::vector<PeerInfo> Handle::p2p_peers() const {
    if (!shared || !shared->p2p) return {};
    return shared->p2p->peers();
}
void Handle::refresh_snapshot_catalog() {
    if (!shared) return;
    shared->snapshot_catalog.refresh();
    if (shared->p2p) shared->p2p->broadcast_snapshot_advertisement();
}

SnapshotExportResult export_snapshot(NodeConfig cfg, const std::string& output_path) {
    if (cfg.data_dir.empty()) throw Error("export_snapshot requires data_dir");
    if (output_path.empty()) throw Error("export_snapshot requires output_path");
    cfg.consensus.mine = false;
    cfg.p2p_enabled = false;
    auto node = std::make_unique<detail::Node>(std::move(cfg));
    auto snap = node->build_snapshot_v2();
    auto bytes = snap.to_bytes();
    write_snapshot_file_atomic(output_path, bytes);
    SnapshotExportResult res;
    res.height = snap.height;
    res.block_hash = snap.block_hash;
    res.state_root = snap.state_root;
    res.file_sha256 = ChainSnapshotV2::file_sha256(bytes);
    res.bytes = bytes.size();
    return res;
}

SnapshotImportResult import_snapshot(NodeConfig cfg, const std::string& source) {
    namespace fs = std::filesystem;
    if (cfg.data_dir.empty()) throw Error("import_snapshot requires data_dir");
    if (source.empty()) throw Error("import_snapshot requires a snapshot file path or URL");

    fs::path dst(cfg.data_dir);
    if (fs::exists(dst)) {
        if (!fs::is_directory(dst)) {
            throw Error("refusing to import snapshot: data_dir exists and is not a directory: " + cfg.data_dir);
        }
        if (!fs::is_empty(dst)) {
            throw Error("refusing to import snapshot into non-empty data_dir: " + cfg.data_dir);
        }
    }

    auto raw = fetch_snapshot_bytes(source);
    const Hash file_hash = ChainSnapshotV2::file_sha256(raw);
    ChainSnapshotV2 snap = ChainSnapshotV2::from_bytes(raw);
    if (snap.network != cfg.network) {
        throw Error("snapshot network does not match config network");
    }

    // Resolve and verify expected genesis block for this config.
    Block expected_genesis;
    if (cfg.network == NetworkKind::Mainnet && (!cfg.genesis_block_hex || cfg.genesis_block_hex->empty())) {
        auto graw = mainnet_genesis_bytes();
        if (!graw) throw Error("mainnet genesis block is not installed");
        expected_genesis = Block::from_bytes(*graw);
    } else if (cfg.genesis_block_hex && !cfg.genesis_block_hex->empty()) {
        expected_genesis = Block::from_bytes(hex_decode(*cfg.genesis_block_hex));
    } else if (!cfg.keys.sequencer_secret.empty()) {
        auto seq = Keypair::from_secret(parse_hash(cfg.keys.sequencer_secret));
        expected_genesis = build_genesis(cfg, seq);
    } else {
        throw Error("genesis_block_hex is required to verify snapshot genesis");
    }
    if (snap.genesis_hash != expected_genesis.hash()) {
        throw Error("snapshot genesis hash does not match this config");
    }

    // Index recent blocks and extract the continuous selected chain ending at snap.block_hash.
    std::map<Hash, const SnapshotBlockEntry*> by_hash;
    for (const auto& e : snap.recent_blocks) by_hash[e.hash] = &e;
    if (!by_hash.count(snap.block_hash)) throw Error("snapshot is missing tip block");

    std::vector<const SnapshotBlockEntry*> selected_chain_entries;
    {
        Hash cursor = snap.block_hash;
        std::set<Hash> seen;
        while (cursor != Hash{} && seen.insert(cursor).second) {
            auto it = by_hash.find(cursor);
            if (it == by_hash.end()) break;
            selected_chain_entries.push_back(it->second);
            Hash next = it->second->ghostdag.selected_parent;
            if (next == Hash{}) next = it->second->block.parent;
            cursor = next;
        }
    }
    if (selected_chain_entries.empty()) throw Error("snapshot selected chain is empty");
    std::reverse(selected_chain_entries.begin(), selected_chain_entries.end());
    const uint64_t base_height = selected_chain_entries.front()->block.height;
    if (selected_chain_entries.back()->block.height != snap.height) {
        throw Error("snapshot selected chain tip height mismatch");
    }
    for (size_t i = 0; i < selected_chain_entries.size(); ++i) {
        if (selected_chain_entries[i]->block.height != base_height + i) {
            throw Error("snapshot selected chain has a height gap");
        }
    }

    // Stage into a sibling directory on the same filesystem for an atomic switch.
    fs::path abs_dst = fs::weakly_canonical(dst);
    fs::path parent = abs_dst.parent_path();
    if (!parent.empty()) fs::create_directories(parent);
    fs::path staging = parent / ("." + abs_dst.filename().string() + ".import." + std::to_string(now_ms()) + ".tmp");
    std::error_code cleanup_ec;
    fs::remove_all(staging, cleanup_ec);

    try {
        fs::create_directories(staging / "da");
        {
            Store store((staging / "chain.leveldb").string());
            std::vector<std::pair<uint64_t, std::vector<uint8_t>>> puts;
            puts.reserve(selected_chain_entries.size() + 1);
            if (base_height > 0) puts.emplace_back(0, expected_genesis.to_bytes());
            for (const auto* e : selected_chain_entries) {
                puts.emplace_back(e->block.height, e->block.to_bytes());
            }
            store.commit_chain_index(snap.height, puts, {}, {});

            for (const auto& e : snap.recent_blocks) {
                store.put_dag_block(e.hash, e.block.to_bytes());
                store.put_ghostdag(e.hash, e.ghostdag.to_bytes());
                if (e.undo) store.put_undo(e.hash, e.undo->to_bytes());
            }
            if (snap.has_randomx_seed && snap.randomx_seed_block) {
                store.put_dag_block(snap.randomx_seed_hash, snap.randomx_seed_block->to_bytes());
            }

            std::vector<Hash> tip_hashes;
            ChainSnapshot v1;
            v1.height = snap.height;
            v1.tip_hash = snap.block_hash;
            v1.state_root = snap.state_root;
            v1.virtual_tip = snap.virtual_tip == Hash{} ? snap.block_hash : snap.virtual_tip;
            v1.genesis_hash = snap.genesis_hash;
            v1.state = snap.state;
            for (const auto& t : snap.tips) {
                tip_hashes.push_back(t.hash);
                store.put_ghostdag(t.hash, t.ghostdag.to_bytes());
                v1.dag_tips.push_back(t.hash);
                v1.tip_states.emplace_back(t.hash, t.state);
            }
            if (tip_hashes.empty()) {
                tip_hashes.push_back(snap.block_hash);
                v1.dag_tips.push_back(snap.block_hash);
                v1.tip_states.emplace_back(snap.block_hash, snap.state);
            }
            store.put_dag_tips(tip_hashes);
            store.put_snapshot(snap.height, v1.to_bytes());
            store.put_snapshot_tip(snap.height);

            SnapshotBaseMeta meta;
            meta.snapshot_height = snap.height;
            meta.base_height = base_height;
            meta.snapshot_hash = snap.block_hash;
            meta.state_root = snap.state_root;
            meta.fee_floor = snap.fee_floor;
            meta.fee_window = snap.fee_window;
            meta.has_randomx_seed = snap.has_randomx_seed;
            meta.randomx_seed_height = snap.randomx_seed_height;
            meta.randomx_seed_hash = snap.randomx_seed_hash;
            for (const auto& t : snap.tips) {
                meta.tip_fees.push_back({t.hash, t.fee_floor, t.fee_window});
            }
            meta.past_tx_hashes = snap.past_tx_hashes;
            store.put_snapshot_meta(meta.to_bytes());
        }

        // Atomic switch: remove empty target directory if present, then rename staging -> dst.
        if (fs::exists(dst)) {
            if (!fs::is_empty(dst)) {
                throw Error("refusing to import snapshot: data_dir became non-empty during staging");
            }
            fs::remove(dst);
        }
        fs::rename(staging, dst);
    } catch (...) {
        fs::remove_all(staging, cleanup_ec);
        throw;
    }

    SnapshotImportResult res;
    res.height = snap.height;
    res.block_hash = snap.block_hash;
    res.state_root = snap.state_root;
    res.file_sha256 = file_hash;
    res.base_height = base_height;
    res.bytes = raw.size();
    return res;
}

namespace {

Block resolve_expected_genesis(const NodeConfig& cfg) {
    if (cfg.network == NetworkKind::Mainnet && (!cfg.genesis_block_hex || cfg.genesis_block_hex->empty())) {
        auto graw = mainnet_genesis_bytes();
        if (!graw) throw Error("mainnet genesis block is not installed");
        return Block::from_bytes(*graw);
    }
    if (cfg.genesis_block_hex && !cfg.genesis_block_hex->empty()) {
        return Block::from_bytes(hex_decode(*cfg.genesis_block_hex));
    }
    if (!cfg.keys.sequencer_secret.empty()) {
        auto seq = Keypair::from_secret(parse_hash(cfg.keys.sequencer_secret));
        return build_genesis(cfg, seq);
    }
    throw Error("genesis_block_hex is required to resolve genesis for P2P snapshot sync");
}

bool p2p_fetch_and_import_snapshot(const NodeConfig& cfg) {
    if (!cfg.snapshot_sync || !cfg.p2p_enabled || cfg.data_dir.empty()) return false;
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::exists(cfg.data_dir, ec) && !fs::is_empty(cfg.data_dir, ec)) {
        return false;  // existing datadir; skip snapshot bootstrap
    }

    SnapshotTrustPolicy trust;
    trust.network = cfg.network;
    if (!cfg.snapshot_hash.empty()) {
        try {
            trust.user_hash = parse_hash(cfg.snapshot_hash);
        } catch (const std::exception& e) {
            log_line("warn", std::string("snapshot-sync: invalid --snapshot-hash (falling back to IBD): ") + e.what());
            return false;
        }
    }
    trust.user_height = cfg.snapshot_height;
    if (!trust.has_any_trusted()) {
        log_line("warn", "snapshot-sync: no trusted snapshot hash configured; refusing snapshot sync and falling back to normal IBD");
        return false;
    }

    Block expected_genesis = resolve_expected_genesis(cfg);
    fs::path staging_file = fs::path(cfg.data_dir + ".p2p-snap.tmp");
    if (staging_file.has_parent_path()) fs::create_directories(staging_file.parent_path(), ec);
    fs::remove(staging_file, ec);

    auto np = network_params(cfg.network);
    P2pConfig pc;
    pc.magic = np.magic;
    pc.default_port = np.p2p_port;
    pc.bind_host = "127.0.0.1";
    pc.bind_port = 0;  // ephemeral port during snapshot bootstrap
    pc.genesis = expected_genesis.hash();
    pc.addnode = cfg.addnode;
    pc.connect = cfg.connect_peers;
    pc.dns_seeds = cfg.dns_seeds;
    pc.seed_nodes = cfg.seed_nodes;
    pc.encryption = parse_p2p_encryption(cfg.p2p_encryption);
    pc.identity_pins = cfg.p2p_pins;
    pc.height = [] { return uint64_t{0}; };

    std::unique_ptr<P2pNode> temp_p2p;
    SnapshotDownloaderConfig dcfg;
    dcfg.trust = trust;
    dcfg.output_path = staging_file.string();
    dcfg.send_get_manifest = [&temp_p2p](uint64_t pid, const Hash& h) {
        return temp_p2p && temp_p2p->send_get_snapshot_manifest(pid, h);
    };
    dcfg.send_get_chunk = [&temp_p2p](uint64_t pid, const Hash& h, uint32_t idx) {
        return temp_p2p && temp_p2p->send_get_snapshot_chunk(pid, h, idx);
    };
    dcfg.on_bad_peer = [&temp_p2p](uint64_t pid, int pts, const std::string& reason) {
        if (temp_p2p) temp_p2p->penalize_peer(pid, pts, reason);
    };
    SnapshotDownloader downloader(std::move(dcfg));

    pc.on_snapshot_ad = [&downloader](uint64_t pid, const SnapshotAdvertisement& ad) {
        downloader.on_peer_advertisement(pid, ad, static_cast<int64_t>(now_ms()));
    };
    pc.on_snapshot_manifest = [&downloader](uint64_t pid, const SnapshotManifest& m) {
        downloader.on_manifest(pid, m, static_cast<int64_t>(now_ms()));
    };
    pc.on_snapshot_chunk = [&downloader](uint64_t pid, const SnapshotChunkResponse& c) {
        downloader.on_chunk(pid, c, static_cast<int64_t>(now_ms()));
    };
    pc.on_peer_disconnected = [&downloader](uint64_t pid) {
        downloader.on_peer_disconnected(pid);
    };

    temp_p2p = std::make_unique<P2pNode>(std::move(pc));
    temp_p2p->testing_hold_block_sync(true);
    temp_p2p->start();

    const int64_t deadline = static_cast<int64_t>(now_ms()) + static_cast<int64_t>(cfg.snapshot_sync_timeout_ms);
    while (static_cast<int64_t>(now_ms()) < deadline) {
        auto st = downloader.state();
        if (st == SnapshotDownloadState::Completed || st == SnapshotDownloadState::Failed) break;
        downloader.tick(static_cast<int64_t>(now_ms()));
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    temp_p2p->stop();
    temp_p2p.reset();

    if (downloader.state() != SnapshotDownloadState::Completed) {
        fs::remove(staging_file, ec);
        log_line("warn", "snapshot-sync: could not fetch trusted snapshot over P2P (" +
                         (downloader.error().empty() ? std::string("timeout or no trusted peer") : downloader.error()) +
                         "); falling back to normal IBD");
        return false;
    }

    try {
        auto res = import_snapshot(cfg, staging_file.string());
        fs::remove(staging_file, ec);
        log_line("info", "snapshot-sync: imported P2P snapshot height=" + std::to_string(res.height) +
                         " base_height=" + std::to_string(res.base_height) +
                         " sha256=" + hex_encode(res.file_sha256));
        return true;
    } catch (const std::exception& e) {
        fs::remove(staging_file, ec);
        log_line("warn", std::string("snapshot-sync: staged import failed (falling back to IBD): ") + e.what());
        return false;
    }
}

void backfill_loop(std::shared_ptr<Handle::Shared> shared) {
    while (!shared->stop.load()) {
        uint64_t interval_ms = 250;
        std::optional<std::pair<uint64_t, Hash>> target;
        bool busy_with_tip = false;
        {
            std::lock_guard lock(shared->mu);
            interval_ms = std::max<uint64_t>(20, shared->node->cfg.backfill_interval_ms);
            target = shared->node->next_backfill_target();
        }
        if (!target) {
            break;  // backfill complete
        }
        if (shared->p2p) {
            auto peers = shared->p2p->peers();
            if (auto med = median_ready_peer_height(peers)) {
                uint64_t local_h = 0;
                {
                    std::lock_guard lock(shared->mu);
                    local_h = shared->node->tip().height;
                }
                if (local_h + 2 < *med) busy_with_tip = true;
            } else {
                busy_with_tip = true;
            }
        }
        if (!busy_with_tip && shared->p2p) {
            {
                std::lock_guard block(shared->backfill_mu);
                shared->backfill_inflight = target;
            }
            shared->p2p->request_backfill_block(target->first, target->second);
        }
        std::unique_lock lk(shared->mu);
        shared->cv.wait_for(lk, std::chrono::milliseconds(interval_ms), [&] { return shared->stop.load(); });
    }
}

}  // namespace

Handle start(NodeConfig cfg) {
    p2p_fetch_and_import_snapshot(cfg);
    if (cfg.network == NetworkKind::Mainnet) {
        std::string host;
        int port = 0;
        split_listen(cfg.listen, host, port);
        if (!is_loopback_listen_host(host))
            throw Error("mainnet RPC must listen on loopback (127.0.0.1), not " + host);
    }
    // Bind RPC only after bootstrap so a slow restart cannot fill the listen
    // backlog and hang clients. Connection attempts during startup are refused.
    auto node = std::make_unique<detail::Node>(std::move(cfg));
    std::string bound;
    int fd = bind_listen(node->cfg.listen, bound);
    auto shared = std::make_shared<Handle::Shared>();
    shared->rpc_url = "http://" + bound;
    shared->listen_fd = fd;
    shared->node = std::move(node);
    Handle handle;
    handle.shared = shared;
    if (shared->node->cfg.p2p_enabled && !shared->node->cfg.p2p_listen.empty()) {
        P2pConfig pc;
        auto np = network_params(shared->node->cfg.network);
        auto spec = shared->node->cfg.p2p_listen;
        auto colon = spec.rfind(':');
        pc.magic = np.magic;
        pc.default_port = np.p2p_port;
        pc.bind_host = colon == std::string::npos ? spec : spec.substr(0, colon);
        pc.bind_port = colon == std::string::npos ? np.p2p_port : static_cast<uint16_t>(std::stoi(spec.substr(colon + 1)));
        pc.genesis = shared->node->genesis_hash;
        pc.addnode = shared->node->cfg.addnode;
        pc.connect = shared->node->cfg.connect_peers;
        pc.dns_seeds = shared->node->cfg.dns_seeds;
        pc.seed_nodes = shared->node->cfg.seed_nodes;
        pc.encryption = parse_p2p_encryption(shared->node->cfg.p2p_encryption);
        pc.identity_pins = shared->node->cfg.p2p_pins;
        // Extra seeds, one HOST:PORT per line, in <datadir>/seeds.txt (lines starting with # are skipped).
        if (!shared->node->cfg.data_dir.empty()) {
            std::ifstream seeds(shared->node->cfg.data_dir + "/seeds.txt");
            std::string line;
            while (seeds && std::getline(seeds, line) && pc.seed_nodes.size() < 64) {
                line = detail::trim(line);
                if (!line.empty() && line[0] != '#') pc.seed_nodes.push_back(line);
            }
            pc.peers_file = shared->node->cfg.data_dir + "/peers.json";
            pc.identity_file = shared->node->cfg.data_dir + "/p2p_identity";
        }
        pc.max_reorg_depth = kMaxReorgDepth;
        pc.height = [shared] {
            std::lock_guard lock(shared->mu);
            return shared->node->tip().height;
        };
        pc.tip_hash = [shared] {
            std::lock_guard lock(shared->mu);
            return shared->node->tip().hash();
        };
        pc.dag_tips = [shared] {
            std::lock_guard lock(shared->mu);
            return std::vector<Hash>(shared->node->dag_tips.begin(), shared->node->dag_tips.end());
        };
        pc.mempool_txs = [shared] {
            std::lock_guard lock(shared->mu);
            std::vector<Transaction> out;
            out.reserve(shared->node->mempool.size());
            for (const auto& m : shared->node->mempool) out.push_back(m.tx);
            return out;
        };
        pc.block_height = [shared](const Hash& hash) {
            std::lock_guard lock(shared->mu);
            auto it = shared->node->by_hash.find(hash);
            return it == shared->node->by_hash.end() ? std::optional<uint64_t>{} : std::optional<uint64_t>{it->second};
        };
        pc.hashes_after = [shared](uint64_t have) {
            std::lock_guard lock(shared->mu);
            uint64_t floor_h = shared->node->earliest_available_height();
            if (floor_h > 0 && have + 1 < floor_h) return std::vector<Hash>{};
            std::vector<Hash> out;
            for (uint64_t h = have + 1; h <= shared->node->tip().height && out.size() < 64; ++h) {
                auto it = shared->node->blocks.find(h);
                if (it == shared->node->blocks.end()) break;
                out.push_back(it->second.hash());
            }
            return out;
        };
        pc.have_block = [shared](const Hash& hash) {
            std::lock_guard lock(shared->mu);
            return shared->node->all_blocks.count(hash) != 0;
        };
        pc.block_bytes = [shared](const Hash& hash) {
            // Serves selected-chain blocks and stored side-DAG blocks. getdata is by hash, so a
            // peer that is missing a merge parent can fetch that parent even when it is not on
            // our selected chain. hashes_after stays selected-chain-only for IBD paging.
            std::lock_guard lock(shared->mu);
            auto it = shared->node->all_blocks.find(hash);
            if (it == shared->node->all_blocks.end()) return std::optional<std::vector<uint8_t>>{};
            return std::optional<std::vector<uint8_t>>{it->second.to_bytes()};
        };
        pc.preverify_block = [shared](const std::vector<uint8_t>& raw) {
            try {
                Block block = Block::from_bytes(raw);
                Hash hash = block.hash();
                Hash seed{};
                {
                    std::lock_guard lock(shared->mu);
                    auto& n = *shared->node;
                    if (!n.randomx_active(block.height) || n.all_blocks.count(hash)) return;
                    const uint64_t seed_h = randomx_seed_height(block.height, n.cfg.consensus.randomx_activation_height);
                    if (n.all_blocks.count(block.parent)) {
                        seed = n.randomx_seed_for(block.height, block.parent);
                    } else if (n.virtual_tip != Hash{} && !n.blocks.empty() && seed_h <= n.tip().height &&
                               block.height <= n.tip().height + 1024) {
                        seed = n.ancestor_hash(n.virtual_tip, seed_h);
                    } else {
                        return;
                    }
                }
                auto header = block.pow_preimage();
                if (randomx_header_meets(seed, header.data(), header.size(), block.bits)) {
                    shared->note_verified_pow(hash, seed, block.bits);
                }
            } catch (...) {
            }
        };
        pc.on_block = [shared](const std::vector<uint8_t>& raw) {
            try {
                Block block = Block::from_bytes(raw);
                Hash hash = block.hash();
                detail::Node::PowJob pow;
                {
                    std::lock_guard lock(shared->mu);
                    if (shared->node->all_blocks.count(hash)) return BlockVerdict::Ok;
                    // Missing parents are an orphan, not a validation failure. Skip RandomX/SHA
                    // until the parents are present so an orphan flood cannot pin hashing threads.
                    if (!shared->node->parents_known(block)) return BlockVerdict::Orphan;
                    // Parent lookup and the bits/seed snapshot stay under the lock. The
                    // RandomX/SHA hash itself runs unlocked so RPC can still answer.
                    pow = shared->node->pow_job(block);
                }
                if (!pow.randomx || !shared->take_verified_pow(hash, pow.seed, pow.bits)) {
                    detail::Node::verify_pow_job(pow);
                }
                std::lock_guard lock(shared->mu);
                shared->node->accept_block(std::move(block), true, true);
                shared->cv.notify_all();
                return BlockVerdict::Ok;
            } catch (const BlockBodyError& e) {
                // The txs do not match the header's tx_root (or are a CVE-2012-2459 mutation). The sender
                // handed us bytes no honest node relays, so it costs ban points, but the block HASH is
                // not remembered as bad: the real block with this hash is still welcome from anyone else.
                log_line("warn", std::string("p2p block: ") + e.what());
                return BlockVerdict::BadBody;
            } catch (const std::exception& e) {
                std::string m = e.what();
                if (m == "block parent is not known" || m.find("unknown parent") != std::string::npos ||
                    m.find("missing") != std::string::npos)
                    return BlockVerdict::Orphan;
                log_line("warn", std::string("p2p block: ") + m);
                // Only provably bad blocks cost ban points; clock skew, deep reorgs and races do not.
                static const char* bad[] = {"proof of work", "proof-of-work", "merkle", "state root", "wave count",
                                            "checkpoint", "duplicate transaction", "chain id"};
                for (const char* b : bad)
                    if (m.find(b) != std::string::npos) return BlockVerdict::Invalid;
                return BlockVerdict::Ok;
            }
        };
        pc.on_tx = [shared](const std::vector<uint8_t>& raw, uint64_t peer, Hash& hash_out) {
            Transaction tx;
            try {
                tx = Transaction::from_bytes(raw);
            } catch (...) {
                return TxVerdict::Invalid;
            }
            hash_out = tx.hash();
            std::lock_guard lock(shared->mu);
            if (shared->ignore_peer_txs) return TxVerdict::Rejected;
            auto res = shared->node->try_admit(std::move(tx), true, peer, false);
            switch (res.code) {
                case detail::AdmitCode::Accepted:
                    shared->cv.notify_all();
                    return TxVerdict::Accepted;
                case detail::AdmitCode::ConflictNew: return TxVerdict::ConflictNew;
                case detail::AdmitCode::Known:
                case detail::AdmitCode::ConflictKnown: return TxVerdict::Known;
                case detail::AdmitCode::Rejected: return TxVerdict::Rejected;
                case detail::AdmitCode::Invalid: return TxVerdict::Invalid;
                case detail::AdmitCode::Deferred: return TxVerdict::Deferred;
            }
            return TxVerdict::Invalid;
        };
        pc.have_tx = [shared](const Hash& h) {
            std::lock_guard lock(shared->mu);
            auto& n = *shared->node;
            return n.included.count(h) || n.conflict_txs.count(h) || n.in_mempool(h);
        };
        pc.tx_bytes = [shared](const Hash& h) {
            std::lock_guard lock(shared->mu);
            auto& n = *shared->node;
            if (auto* t = n.mempool_tx(h)) return std::optional<std::vector<uint8_t>>{t->to_bytes()};
            if (auto it = n.conflict_txs.find(h); it != n.conflict_txs.end())
                return std::optional<std::vector<uint8_t>>{it->second.to_bytes()};
            return std::optional<std::vector<uint8_t>>{};
        };
        pc.tx_seen = [shared](const Hash& h, uint64_t peer) {
            std::lock_guard lock(shared->mu);
            auto& n = *shared->node;
            // Only track hashes we can vouch for, so announcements of made-up hashes cost nothing.
            if (n.in_mempool(h) || n.included.count(h) || n.conflict_txs.count(h)) n.note_seen(h, peer, false);
        };
        pc.relay_candidates = [shared] {
            std::lock_guard lock(shared->mu);
            auto& n = *shared->node;
            std::vector<std::pair<Hash, bool>> out;
            out.reserve(n.mempool.size());
            for (const auto& m : n.mempool) {
                Hash h = m.tx.hash();
                auto it = n.seen_txs.find(h);
                out.emplace_back(h, it != n.seen_txs.end() && it->second.local);
            }
            return out;
        };
        shared->snapshot_catalog.configure(shared->node->cfg.data_dir, shared->node->cfg.snapshot_chunk_size);
        shared->snapshot_catalog.refresh();
        shared->node->on_auto_snapshot_written = [shared] {
            shared->snapshot_catalog.refresh();
            if (shared->p2p) shared->p2p->broadcast_snapshot_advertisement();
        };
        pc.snapshot_advertisement = [shared] {
            uint64_t earliest = shared->node->earliest_available_height();
            return shared->snapshot_catalog.advertisement(earliest);
        };
        pc.snapshot_manifest = [shared](const Hash& file_sha256) {
            return shared->snapshot_catalog.manifest(file_sha256);
        };
        pc.snapshot_chunk = [shared](const Hash& file_sha256, uint32_t idx) {
            return shared->snapshot_catalog.read_chunk(file_sha256, idx);
        };
        pc.on_backfill_block = [shared](const std::vector<uint8_t>& raw) {
            std::optional<std::pair<uint64_t, Hash>> inflight;
            {
                std::lock_guard block(shared->backfill_mu);
                inflight = shared->backfill_inflight;
            }
            if (!inflight) return false;
            try {
                Block blk = Block::from_bytes(raw);
                if (blk.hash() != inflight->second) return false;
                bool done_all = false;
                {
                    std::lock_guard lock(shared->mu);
                    if (!shared->node->accept_backfill_block(blk)) return false;
                    done_all = (shared->node->earliest_available_height() == 0);
                }
                {
                    std::lock_guard block(shared->backfill_mu);
                    shared->backfill_inflight.reset();
                }
                if (done_all && shared->p2p) {
                    shared->p2p->broadcast_snapshot_advertisement();
                }
                shared->cv.notify_all();
                return true;
            } catch (...) {
                return false;
            }
        };
        shared->p2p = std::make_unique<P2pNode>(std::move(pc));
        if (shared->node->cfg.testing_hold_block_sync) shared->p2p->testing_hold_block_sync(true);
        shared->p2p->start();
        if (shared->node->cfg.backfill_history && shared->node->earliest_available_height() > 0) {
            handle.threads.emplace_back([shared] { backfill_loop(shared); });
        }
        shared->node->network_peer_height = [shared]() -> std::optional<uint64_t> {
            if (!shared->p2p) return std::nullopt;
            return median_ready_peer_height(shared->p2p->peers());
        };
    }
    handle.threads.emplace_back([fd, shared] { serve(fd, shared); });
    handle.threads.emplace_back([shared] { slot_loop(shared); });
    log_line("info", "tachyoncoin listening on " + shared->rpc_url);
    return handle;
}

nlohmann::json l2_call(const std::string& url, const std::string& method, const nlohmann::json& params) {
    nlohmann::json body = {{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", params}};
    auto value = http_json(url, body, std::nullopt);
    return value;
}

std::string handle_rpc_request(std::string_view body) {
    static std::mutex mu;
    static auto shared = [] {
        auto dir = std::filesystem::temp_directory_path() / ("tachyoncoin-fuzz-rpc-" + std::to_string(::getpid()));
        std::filesystem::remove_all(dir);
        std::array<uint8_t, 32> seed{};
        seed[0] = 0x11;
        auto seq = Keypair::from_secret(seed);
        seed[0] = 0x22;
        auto prover = Keypair::from_secret(seed);
        seed[0] = 0x33;
        auto faucet = Keypair::from_secret(seed);
        seed[0] = 0x44;
        auto fed = Keypair::from_secret(seed);
        std::string text =
            "chain_id = \"tachyoncoin-fuzz\"\ndata_dir = \"" + dir.string() +
            "\"\nlisten = \"127.0.0.1:9\"\nmode = \"leader\"\nslot_ms = 400\n"
            "genesis_timestamp_ms = 1700000000000\nenable_faucet = true\n"
            "[fees]\nexecution_fee = 1\nanchor_vbytes = 202\nsat_per_vb = 50\nspread_txs = 4096\n"
            "[consensus]\npow_limit_bits = 545259519\n"
            "[genesis]\nsequencer = \"" +
            seq.address() + "\"\nprover = \"" + prover.address() + "\"\nfaucet = \"" + faucet.address() +
            "\"\nfederation = \"" + fed.address() + "\"\nfee_collector = \"" + seq.address() +
            "\"\n[[genesis.allocations]]\naddress = \"" + faucet.address() +
            "\"\namount = 0\n[keys]\nsequencer_secret = \"" + hex_encode(seq.secret.data(), 32) +
            "\"\nprover_secret = \"" + hex_encode(prover.secret.data(), 32) + "\"\nfaucet_secret = \"" +
            hex_encode(faucet.secret.data(), 32) + "\"\nfederation_secret = \"" + hex_encode(fed.secret.data(), 32) +
            "\"\n";
        auto held = std::make_shared<Handle::Shared>();
        held->node = std::make_unique<detail::Node>(NodeConfig::from_toml(text));
        return held;
    }();
    std::lock_guard lock(mu);
    if (body.size() > 1 << 20) {
        return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"request too large\"}}";
    }
    return dispatch(std::string(body), *shared).dump();
}

}  // namespace tachyoncoin
