#include "tachyoncoin/snapshot.hpp"

#include "tachyoncoin/snapshot_sync.hpp"

#include "tachyoncoin/common.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>

namespace tachyoncoin {
namespace {

void append_hash(std::vector<uint8_t>& out, const Hash& h) { out.insert(out.end(), h.begin(), h.end()); }
void append_id(std::vector<uint8_t>& out, const Id20& id) { out.insert(out.end(), id.begin(), id.end()); }
void append_bool(std::vector<uint8_t>& out, bool v) { out.push_back(v ? 1 : 0); }

void write_account(std::vector<uint8_t>& out, const Account& a) {
    append_u64(out, a.balance);
    append_u64(out, a.xsat);
    append_u64(out, a.nonce);
}
Account read_account(Reader& r) {
    Account a;
    a.balance = r.u64();
    a.xsat = r.u64();
    a.nonce = r.u64();
    return a;
}

void write_covenant(std::vector<uint8_t>& out, const Covenant& c) {
    append_id(out, c.id);
    out.push_back(static_cast<uint8_t>(c.kind));
    append_hash(out, c.owner);
    append_u64(out, c.balance);
    append_u64(out, c.created_height);
    append_bool(out, c.closed);
    append_hash(out, c.beneficiary);
    append_u64(out, c.inactivity_blocks);
    append_u64(out, c.last_active_height);
    append_hash(out, c.recovery_address);
    append_u64(out, c.delay_blocks);
    append_bool(out, c.pending_spend);
    append_hash(out, c.pending_destination);
    append_u64(out, c.pending_amount);
    append_u64(out, c.pending_unlock_height);
    out.push_back(c.threshold);
    append_u32(out, static_cast<uint32_t>(c.signers.size()));
    for (const auto& s : c.signers) append_hash(out, s);
    append_u64(out, c.next_proposal_id);
    append_u32(out, static_cast<uint32_t>(c.proposals.size()));
    for (const auto& [id, p] : c.proposals) {
        append_u64(out, p.id);
        append_hash(out, p.recipient);
        append_u64(out, p.amount);
        append_u32(out, static_cast<uint32_t>(p.approvals.size()));
        for (const auto& a : p.approvals) append_hash(out, a);
        append_bool(out, p.executed);
        (void)id;
    }
    append_hash(out, c.htlc_recipient);
    append_hash(out, c.hashlock);
    append_u64(out, c.timelock_height);
}

Covenant read_covenant(Reader& r) {
    Covenant c;
    c.id = r.arr20();
    c.kind = static_cast<CovenantKind>(r.u8());
    c.owner = r.arr32();
    c.balance = r.u64();
    c.created_height = r.u64();
    c.closed = r.u8() != 0;
    c.beneficiary = r.arr32();
    c.inactivity_blocks = r.u64();
    c.last_active_height = r.u64();
    c.recovery_address = r.arr32();
    c.delay_blocks = r.u64();
    c.pending_spend = r.u8() != 0;
    c.pending_destination = r.arr32();
    c.pending_amount = r.u64();
    c.pending_unlock_height = r.u64();
    c.threshold = r.u8();
    auto ns = r.u32();
    if (ns > 64) throw Error("malformed snapshot: too many covenant signers");
    for (uint32_t i = 0; i < ns; ++i) c.signers.push_back(r.arr32());
    c.next_proposal_id = r.u64();
    auto np = r.u32();
    if (np > 10000) throw Error("malformed snapshot: too many proposals");
    for (uint32_t i = 0; i < np; ++i) {
        MultisigProposal p;
        p.id = r.u64();
        p.recipient = r.arr32();
        p.amount = r.u64();
        auto na = r.u32();
        if (na > 64) throw Error("malformed snapshot: too many approvals");
        for (uint32_t j = 0; j < na; ++j) p.approvals.insert(r.arr32());
        p.executed = r.u8() != 0;
        c.proposals.emplace(p.id, std::move(p));
    }
    c.htlc_recipient = r.arr32();
    c.hashlock = r.arr32();
    c.timelock_height = r.u64();
    return c;
}

void write_token(std::vector<uint8_t>& out, const Token& t) {
    append_id(out, t.ca);
    append_str(out, t.name);
    append_str(out, t.symbol);
    out.push_back(t.decimals);
    append_hash(out, t.creator);
    append_u64(out, t.total_supply);
    append_u64(out, t.max_supply);
    append_bool(out, t.mintable);
    append_u64(out, t.created_height);
}
Token read_token(Reader& r) {
    Token t;
    t.ca = r.arr20();
    t.name = r.str();
    t.symbol = r.str();
    t.decimals = r.u8();
    t.creator = r.arr32();
    t.total_supply = r.u64();
    t.max_supply = r.u64();
    t.mintable = r.u8() != 0;
    t.created_height = r.u64();
    return t;
}

void write_pool(std::vector<uint8_t>& out, const DexPool& p) {
    append_id(out, p.pool_id);
    append_id(out, p.token_ca);
    append_u64(out, p.tch_reserve);
    append_u64(out, p.token_reserve);
    append_u64(out, p.total_lp_shares);
    append_u64(out, p.created_height);
}
DexPool read_pool(Reader& r) {
    DexPool p;
    p.pool_id = r.arr20();
    p.token_ca = r.arr20();
    p.tch_reserve = r.u64();
    p.token_reserve = r.u64();
    p.total_lp_shares = r.u64();
    p.created_height = r.u64();
    return p;
}

void write_rollup(std::vector<uint8_t>& out, const RollupInstance& r) {
    append_id(out, r.id);
    append_hash(out, r.operator_pk);
    append_hash(out, r.state_root);
    append_hash(out, r.vk);
    append_hash(out, r.da_commitment);
    append_u64(out, r.authority);
    append_u64(out, r.escrow);
    append_u64(out, r.batches);
    append_u64(out, r.last_tx_count);
    append_u64(out, r.created_height);
}
RollupInstance read_rollup(Reader& r) {
    RollupInstance x;
    x.id = r.arr20();
    x.operator_pk = r.arr32();
    x.state_root = r.arr32();
    x.vk = r.arr32();
    x.da_commitment = r.arr32();
    x.authority = r.u64();
    x.escrow = r.u64();
    x.batches = r.u64();
    x.last_tx_count = r.u64();
    x.created_height = r.u64();
    return x;
}

void write_state(std::vector<uint8_t>& out, const State& st) {
    append_u64(out, st.tch_minted);
    append_u64(out, st.tch_burned);
    append_u64(out, st.shielded_escrow);
    append_u32(out, static_cast<uint32_t>(st.accounts.size()));
    for (const auto& [addr, acct] : st.accounts) {
        append_hash(out, addr);
        write_account(out, acct);
    }
    append_u32(out, static_cast<uint32_t>(st.deposits.size()));
    for (const auto& h : st.deposits) append_hash(out, h);
    append_u32(out, static_cast<uint32_t>(st.covenants.size()));
    for (const auto& [id, c] : st.covenants) {
        (void)id;
        write_covenant(out, c);
    }
    append_u32(out, static_cast<uint32_t>(st.tokens.size()));
    for (const auto& [ca, t] : st.tokens) {
        (void)ca;
        write_token(out, t);
    }
    append_u32(out, static_cast<uint32_t>(st.token_balances.size()));
    for (const auto& [k, bal] : st.token_balances) {
        append_id(out, k.first);
        append_hash(out, k.second);
        append_u64(out, bal);
    }
    append_u32(out, static_cast<uint32_t>(st.dex_pools.size()));
    for (const auto& [ca, p] : st.dex_pools) {
        (void)ca;
        write_pool(out, p);
    }
    append_u32(out, static_cast<uint32_t>(st.lp_balances.size()));
    for (const auto& [k, bal] : st.lp_balances) {
        append_id(out, k.first);
        append_hash(out, k.second);
        append_u64(out, bal);
    }
    append_u32(out, static_cast<uint32_t>(st.rollups.size()));
    for (const auto& [id, r] : st.rollups) {
        (void)id;
        write_rollup(out, r);
    }
    append_u32(out, static_cast<uint32_t>(st.shielded_roots.size()));
    for (auto v : st.shielded_roots) append_u64(out, v);
    append_u32(out, static_cast<uint32_t>(st.shielded_nullifiers.size()));
    for (auto v : st.shielded_nullifiers) append_u64(out, v);
    const auto& leaves = st.shielded_tree.leaves();
    append_u32(out, static_cast<uint32_t>(leaves.size()));
    for (auto leaf : leaves) append_u64(out, leaf);
    if (!st.rollup_nullifiers.empty()) {
        append_u32(out, static_cast<uint32_t>(st.rollup_nullifiers.size()));
        for (const auto& [rid, nul] : st.rollup_nullifiers) {
            append_id(out, rid);
            append_u64(out, nul);
        }
    }
}

State read_state(Reader& r) {
    State st;
    st.tch_minted = r.u64();
    st.tch_burned = r.u64();
    st.shielded_escrow = r.u64();
    auto na = r.u32();
    if (na > 10'000'000) throw Error("malformed snapshot: too many accounts");
    for (uint32_t i = 0; i < na; ++i) {
        Pubkey addr = r.arr32();
        st.accounts.emplace(addr, read_account(r));
    }
    auto nd = r.u32();
    if (nd > 10'000'000) throw Error("malformed snapshot: too many deposits");
    for (uint32_t i = 0; i < nd; ++i) st.deposits.insert(r.arr32());
    auto nc = r.u32();
    if (nc > 1'000'000) throw Error("malformed snapshot: too many covenants");
    for (uint32_t i = 0; i < nc; ++i) {
        Covenant c = read_covenant(r);
        st.covenants.emplace(c.id, std::move(c));
    }
    auto nt = r.u32();
    if (nt > 1'000'000) throw Error("malformed snapshot: too many tokens");
    for (uint32_t i = 0; i < nt; ++i) {
        Token t = read_token(r);
        st.tokens.emplace(t.ca, std::move(t));
    }
    auto ntb = r.u32();
    if (ntb > 10'000'000) throw Error("malformed snapshot: too many token balances");
    for (uint32_t i = 0; i < ntb; ++i) {
        Id20 ca = r.arr20();
        Pubkey owner = r.arr32();
        st.token_balances.emplace(std::make_pair(ca, owner), r.u64());
    }
    auto np = r.u32();
    if (np > 1'000'000) throw Error("malformed snapshot: too many pools");
    for (uint32_t i = 0; i < np; ++i) {
        DexPool p = read_pool(r);
        st.dex_pools.emplace(p.token_ca, std::move(p));
    }
    auto nlp = r.u32();
    if (nlp > 10'000'000) throw Error("malformed snapshot: too many lp balances");
    for (uint32_t i = 0; i < nlp; ++i) {
        Id20 pool = r.arr20();
        Pubkey owner = r.arr32();
        st.lp_balances.emplace(std::make_pair(pool, owner), r.u64());
    }
    auto nr = r.u32();
    if (nr > 1'000'000) throw Error("malformed snapshot: too many rollups");
    for (uint32_t i = 0; i < nr; ++i) {
        RollupInstance x = read_rollup(r);
        st.rollups.emplace(x.id, std::move(x));
    }
    auto nsr = r.u32();
    if (nsr > 10'000'000) throw Error("malformed snapshot: too many shielded roots");
    for (uint32_t i = 0; i < nsr; ++i) st.shielded_roots.insert(r.u64());
    auto nn = r.u32();
    if (nn > 10'000'000) throw Error("malformed snapshot: too many nullifiers");
    for (uint32_t i = 0; i < nn; ++i) st.shielded_nullifiers.insert(r.u64());
    auto nl = r.u32();
    if (nl > (1u << kShieldedTreeDepth)) throw Error("malformed snapshot: shielded tree overflow");
    std::vector<uint64_t> leaves;
    leaves.reserve(nl);
    for (uint32_t i = 0; i < nl; ++i) leaves.push_back(r.u64());
    st.shielded_tree.restore(std::move(leaves));
    if (!r.done()) {
        auto nrn = r.u32();
        if (nrn > 10'000'000) throw Error("malformed snapshot: too many rollup nullifiers");
        for (uint32_t i = 0; i < nrn; ++i) {
            Id20 rid = r.arr20();
            st.rollup_nullifiers.emplace(rid, r.u64());
        }
    }
    return st;
}

}  // namespace

std::vector<uint8_t> State::to_bytes() const {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 't', 'e', '.', 'v', '1'};
    write_state(out, *this);
    return out;
}

State State::from_bytes(const std::vector<uint8_t>& bytes) {
    Reader r(bytes);
    r.expect("TACH.state.v1");
    State st = read_state(r);
    if (!r.done()) throw Error("malformed state trailing bytes");
    return st;
}

std::vector<uint8_t> ChainSnapshot::to_bytes() const {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 's', 'n', 'a', 'p', '.', 'v', '1'};
    append_u64(out, height);
    append_hash(out, tip_hash);
    append_hash(out, state_root);
    append_hash(out, virtual_tip);
    append_hash(out, genesis_hash);
    auto raw = state.to_bytes();
    append_u32(out, static_cast<uint32_t>(raw.size()));
    out.insert(out.end(), raw.begin(), raw.end());
    append_u32(out, static_cast<uint32_t>(dag_tips.size()));
    for (const auto& h : dag_tips) append_hash(out, h);
    append_u32(out, static_cast<uint32_t>(tip_states.size()));
    for (const auto& [h, st] : tip_states) {
        append_hash(out, h);
        auto sb = st.to_bytes();
        append_u32(out, static_cast<uint32_t>(sb.size()));
        out.insert(out.end(), sb.begin(), sb.end());
    }
    Hash checksum = sha256(out);
    out.insert(out.end(), checksum.begin(), checksum.end());
    return out;
}

ChainSnapshot ChainSnapshot::from_bytes(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < 12 + 32) throw Error("malformed snapshot");
    std::vector<uint8_t> body(bytes.begin(), bytes.end() - 32);
    Hash expect{};
    std::memcpy(expect.data(), bytes.data() + body.size(), 32);
    if (sha256(body) != expect) throw Error("snapshot checksum mismatch");
    Reader r(body);
    r.expect("TACH.snap.v1");
    ChainSnapshot s;
    s.height = r.u64();
    s.tip_hash = r.arr32();
    s.state_root = r.arr32();
    s.virtual_tip = r.arr32();
    s.genesis_hash = r.arr32();
    auto n = r.u32();
    if (n > 512 * 1024 * 1024) throw Error("malformed snapshot: state too large");
    auto raw = r.bytes(n);
    s.state = State::from_bytes(raw);
    auto nt = r.u32();
    if (nt > 1024) throw Error("malformed snapshot: too many dag tips");
    for (uint32_t i = 0; i < nt; ++i) s.dag_tips.push_back(r.arr32());
    auto ns = r.u32();
    if (ns > 1024) throw Error("malformed snapshot: too many tip states");
    for (uint32_t i = 0; i < ns; ++i) {
        Hash h = r.arr32();
        auto sn = r.u32();
        if (sn > 512 * 1024 * 1024) throw Error("malformed snapshot: tip state too large");
        s.tip_states.emplace_back(h, State::from_bytes(r.bytes(sn)));
    }
    if (!r.done()) throw Error("malformed snapshot trailing bytes");
    if (s.state.root() != s.state_root) throw Error("snapshot state root mismatch");
    return s;
}


namespace {

constexpr size_t kHeaderStateRootOffset = 100;
constexpr size_t kMaxSnapshotFileBytes = 512 * 1024 * 1024;

size_t curl_write_vec(void* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::vector<uint8_t>*>(userdata);
    const size_t n = size * nmemb;
    if (out->size() + n > kMaxSnapshotFileBytes) return 0;
    const auto* p = static_cast<const uint8_t*>(ptr);
    out->insert(out->end(), p, p + n);
    return n;
}

bool is_http_url(const std::string& s) {
    return s.rfind("http://", 0) == 0 || s.rfind("https://", 0) == 0;
}

Hash header_state_root_at_offset(const Block& b) {
    auto hdr = b.pow_header();
    Hash root{};
    std::memcpy(root.data(), hdr.data() + kHeaderStateRootOffset, 32);
    return root;
}

void write_u64_vec(std::vector<uint8_t>& out, const std::vector<uint64_t>& v) {
    append_u32(out, static_cast<uint32_t>(v.size()));
    for (uint64_t x : v) append_u64(out, x);
}

std::vector<uint64_t> read_u64_vec(Reader& r, uint32_t max_len) {
    auto n = r.u32();
    if (n > max_len) throw Error("malformed snapshot: vector too large");
    std::vector<uint64_t> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) out.push_back(r.u64());
    return out;
}

}  // namespace

Hash ChainSnapshotV2::file_sha256(const std::vector<uint8_t>& bytes) { return sha256(bytes); }

std::vector<uint8_t> ChainSnapshotV2::to_bytes() const {
    if (version != kSnapshotFormatVersion) throw Error("unsupported snapshot v2 version");
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 's', 'n', 'a', 'p', '.', 'v', '2'};
    append_u32(out, version);
    out.push_back(static_cast<uint8_t>(network));
    append_hash(out, genesis_hash);
    append_u64(out, height);
    append_hash(out, block_hash);
    append_hash(out, state_root);
    append_hash(out, virtual_tip);

    auto state_raw = state.to_bytes();
    append_u32(out, static_cast<uint32_t>(state_raw.size()));
    out.insert(out.end(), state_raw.begin(), state_raw.end());

    append_u64(out, fee_floor);
    write_u64_vec(out, fee_window);

    append_bool(out, has_randomx_seed);
    if (has_randomx_seed) {
        append_u64(out, randomx_seed_height);
        append_hash(out, randomx_seed_hash);
        append_bool(out, randomx_seed_block.has_value());
        if (randomx_seed_block) {
            auto sb = randomx_seed_block->to_bytes();
            append_u32(out, static_cast<uint32_t>(sb.size()));
            out.insert(out.end(), sb.begin(), sb.end());
        }
    }

    // Sort tips canonically by hash for deterministic output.
    std::vector<size_t> tip_order(tips.size());
    for (size_t i = 0; i < tips.size(); ++i) tip_order[i] = i;
    std::sort(tip_order.begin(), tip_order.end(), [&](size_t a, size_t b) { return tips[a].hash < tips[b].hash; });
    append_u32(out, static_cast<uint32_t>(tip_order.size()));
    for (size_t idx : tip_order) {
        const auto& t = tips[idx];
        append_hash(out, t.hash);
        auto gd = t.ghostdag.to_bytes();
        append_u32(out, static_cast<uint32_t>(gd.size()));
        out.insert(out.end(), gd.begin(), gd.end());
        append_hash(out, t.cumulative_work);
        auto st = t.state.to_bytes();
        append_u32(out, static_cast<uint32_t>(st.size()));
        out.insert(out.end(), st.begin(), st.end());
        append_u64(out, t.fee_floor);
        write_u64_vec(out, t.fee_window);
    }

    // Sort recent blocks canonically by (height, hash).
    std::vector<size_t> blk_order(recent_blocks.size());
    for (size_t i = 0; i < recent_blocks.size(); ++i) blk_order[i] = i;
    std::sort(blk_order.begin(), blk_order.end(), [&](size_t a, size_t b) {
        if (recent_blocks[a].block.height != recent_blocks[b].block.height)
            return recent_blocks[a].block.height < recent_blocks[b].block.height;
        return recent_blocks[a].hash < recent_blocks[b].hash;
    });
    append_u32(out, static_cast<uint32_t>(blk_order.size()));
    for (size_t idx : blk_order) {
        const auto& entry = recent_blocks[idx];
        append_hash(out, entry.hash);
        auto bb = entry.block.to_bytes();
        append_u32(out, static_cast<uint32_t>(bb.size()));
        out.insert(out.end(), bb.begin(), bb.end());
        auto gd = entry.ghostdag.to_bytes();
        append_u32(out, static_cast<uint32_t>(gd.size()));
        out.insert(out.end(), gd.begin(), gd.end());
        append_hash(out, entry.cumulative_work);
        append_bool(out, entry.undo.has_value());
        if (entry.undo) {
            auto ub = entry.undo->to_bytes();
            append_u32(out, static_cast<uint32_t>(ub.size()));
            out.insert(out.end(), ub.begin(), ub.end());
        }
    }

    // Sort and deduplicate past tx hashes for deterministic output.
    std::vector<Hash> sorted_txs = past_tx_hashes;
    std::sort(sorted_txs.begin(), sorted_txs.end());
    sorted_txs.erase(std::unique(sorted_txs.begin(), sorted_txs.end()), sorted_txs.end());
    append_u32(out, static_cast<uint32_t>(sorted_txs.size()));
    for (const auto& h : sorted_txs) append_hash(out, h);

    Hash checksum = sha256(out);
    out.insert(out.end(), checksum.begin(), checksum.end());
    return out;
}

ChainSnapshotV2 ChainSnapshotV2::from_bytes(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < 12 + 32) throw Error("malformed snapshot v2");
    std::vector<uint8_t> body(bytes.begin(), bytes.end() - 32);
    Hash expect{};
    std::memcpy(expect.data(), bytes.data() + body.size(), 32);
    if (sha256(body) != expect) throw Error("snapshot v2 checksum mismatch");

    Reader r(body);
    r.expect("TACH.snap.v2");
    ChainSnapshotV2 s;
    s.version = r.u32();
    if (s.version != kSnapshotFormatVersion) throw Error("unsupported snapshot v2 version");
    uint8_t net_raw = r.u8();
    if (net_raw > static_cast<uint8_t>(NetworkKind::Regtest)) throw Error("malformed snapshot v2: invalid network");
    s.network = static_cast<NetworkKind>(net_raw);
    s.genesis_hash = r.arr32();
    s.height = r.u64();
    s.block_hash = r.arr32();
    s.state_root = r.arr32();
    s.virtual_tip = r.arr32();

    auto sn = r.u32();
    if (sn > kMaxSnapshotFileBytes) throw Error("malformed snapshot v2: state too large");
    s.state = State::from_bytes(r.bytes(sn));

    s.fee_floor = r.u64();
    s.fee_window = read_u64_vec(r, 64);

    s.has_randomx_seed = r.u8() != 0;
    if (s.has_randomx_seed) {
        s.randomx_seed_height = r.u64();
        s.randomx_seed_hash = r.arr32();
        bool has_blk = r.u8() != 0;
        if (has_blk) {
            auto bn = r.u32();
            if (bn > 16 * 1024 * 1024) throw Error("malformed snapshot v2: seed block too large");
            s.randomx_seed_block = Block::from_bytes(r.bytes(bn));
        }
    }

    auto nt = r.u32();
    if (nt > 1024) throw Error("malformed snapshot v2: too many tips");
    s.tips.reserve(nt);
    for (uint32_t i = 0; i < nt; ++i) {
        SnapshotTipEntry t;
        t.hash = r.arr32();
        auto gn = r.u32();
        if (gn > 16 * 1024 * 1024) throw Error("malformed snapshot v2: tip ghostdag too large");
        t.ghostdag = GhostdagData::from_bytes(r.bytes(gn));
        t.cumulative_work = r.arr32();
        auto stn = r.u32();
        if (stn > kMaxSnapshotFileBytes) throw Error("malformed snapshot v2: tip state too large");
        t.state = State::from_bytes(r.bytes(stn));
        t.fee_floor = r.u64();
        t.fee_window = read_u64_vec(r, 64);
        s.tips.push_back(std::move(t));
    }

    auto nb = r.u32();
    if (nb > 65536) throw Error("malformed snapshot v2: too many recent blocks");
    s.recent_blocks.reserve(nb);
    for (uint32_t i = 0; i < nb; ++i) {
        SnapshotBlockEntry e;
        e.hash = r.arr32();
        auto bn = r.u32();
        if (bn > 16 * 1024 * 1024) throw Error("malformed snapshot v2: block too large");
        e.block = Block::from_bytes(r.bytes(bn));
        if (e.block.hash() != e.hash) throw Error("malformed snapshot v2: block hash mismatch");
        auto gn = r.u32();
        if (gn > 16 * 1024 * 1024) throw Error("malformed snapshot v2: block ghostdag too large");
        e.ghostdag = GhostdagData::from_bytes(r.bytes(gn));
        e.cumulative_work = r.arr32();
        bool has_undo = r.u8() != 0;
        if (has_undo) {
            auto un = r.u32();
            if (un > 64 * 1024 * 1024) throw Error("malformed snapshot v2: undo too large");
            e.undo = BlockUndo::from_bytes(r.bytes(un));
        }
        s.recent_blocks.push_back(std::move(e));
    }

    auto ntx = r.u32();
    if (ntx > 50'000'000) throw Error("malformed snapshot v2: too many past tx hashes");
    s.past_tx_hashes.reserve(ntx);
    for (uint32_t i = 0; i < ntx; ++i) s.past_tx_hashes.push_back(r.arr32());

    if (!r.done()) throw Error("malformed snapshot v2 trailing bytes");

    // Verify RandomX seed block if present.
    if (s.has_randomx_seed && s.randomx_seed_block) {
        if (s.randomx_seed_block->hash() != s.randomx_seed_hash ||
            s.randomx_seed_block->height != s.randomx_seed_height) {
            throw Error("snapshot v2 RandomX seed block mismatch");
        }
    }

    // Recompute State::root() and require it to match both the snapshot state_root
    // and the tip block header's state_root (header offset 100).
    const Hash computed_root = s.state.root();
    if (computed_root != s.state_root) throw Error("snapshot v2 state root mismatch");

    const Block* tip_block = nullptr;
    for (const auto& e : s.recent_blocks) {
        if (e.hash == s.block_hash) {
            tip_block = &e.block;
            break;
        }
    }
    if (!tip_block) throw Error("snapshot v2 missing tip block in recent_blocks");
    if (tip_block->height != s.height) throw Error("snapshot v2 tip block height mismatch");
    const Hash hdr_root = header_state_root_at_offset(*tip_block);
    if (hdr_root != s.state_root || computed_root != hdr_root) {
        throw Error("snapshot v2 state root does not match tip header");
    }

    // Verify tip states match their block headers when present in recent_blocks.
    for (const auto& t : s.tips) {
        for (const auto& e : s.recent_blocks) {
            if (e.hash == t.hash) {
                if (t.state.root() != header_state_root_at_offset(e.block)) {
                    throw Error("snapshot v2 tip state root mismatch");
                }
                break;
            }
        }
    }
    return s;
}

std::vector<uint8_t> SnapshotBaseMeta::to_bytes() const {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 's', 'm', 'e', 't', 'a', '.', '1'};
    append_u64(out, snapshot_height);
    append_u64(out, base_height);
    append_hash(out, snapshot_hash);
    append_hash(out, state_root);
    append_u64(out, fee_floor);
    write_u64_vec(out, fee_window);
    append_bool(out, has_randomx_seed);
    if (has_randomx_seed) {
        append_u64(out, randomx_seed_height);
        append_hash(out, randomx_seed_hash);
    }
    append_u32(out, static_cast<uint32_t>(tip_fees.size()));
    for (const auto& tf : tip_fees) {
        append_hash(out, tf.hash);
        append_u64(out, tf.fee_floor);
        write_u64_vec(out, tf.fee_window);
    }
    append_u32(out, static_cast<uint32_t>(past_tx_hashes.size()));
    for (const auto& h : past_tx_hashes) append_hash(out, h);
    Hash checksum = sha256(out);
    out.insert(out.end(), checksum.begin(), checksum.end());
    return out;
}

SnapshotBaseMeta SnapshotBaseMeta::from_bytes(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < 12 + 32) throw Error("malformed snapshot metadata");
    std::vector<uint8_t> body(bytes.begin(), bytes.end() - 32);
    Hash expect{};
    std::memcpy(expect.data(), bytes.data() + body.size(), 32);
    if (sha256(body) != expect) throw Error("snapshot metadata checksum mismatch");
    Reader r(body);
    r.expect("TACH.smeta.1");
    SnapshotBaseMeta m;
    m.snapshot_height = r.u64();
    m.base_height = r.u64();
    m.snapshot_hash = r.arr32();
    m.state_root = r.arr32();
    m.fee_floor = r.u64();
    m.fee_window = read_u64_vec(r, 64);
    m.has_randomx_seed = r.u8() != 0;
    if (m.has_randomx_seed) {
        m.randomx_seed_height = r.u64();
        m.randomx_seed_hash = r.arr32();
    }
    auto ntf = r.u32();
    if (ntf > 1024) throw Error("malformed snapshot metadata: too many tip fees");
    m.tip_fees.reserve(ntf);
    for (uint32_t i = 0; i < ntf; ++i) {
        TipFee tf;
        tf.hash = r.arr32();
        tf.fee_floor = r.u64();
        tf.fee_window = read_u64_vec(r, 64);
        m.tip_fees.push_back(std::move(tf));
    }
    auto ntx = r.u32();
    if (ntx > 50'000'000) throw Error("malformed snapshot metadata: too many tx hashes");
    m.past_tx_hashes.reserve(ntx);
    for (uint32_t i = 0; i < ntx; ++i) m.past_tx_hashes.push_back(r.arr32());
    if (!r.done()) throw Error("malformed snapshot metadata trailing bytes");
    return m;
}

void write_snapshot_file_atomic(const std::string& path, const std::vector<uint8_t>& bytes) {
    namespace fs = std::filesystem;
    fs::path dst(path);
    if (dst.has_parent_path()) fs::create_directories(dst.parent_path());
    fs::path tmp = dst;
    tmp += ".tmp." + std::to_string(now_ms());
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) throw Error("failed to open snapshot temp file: " + tmp.string());
        if (!bytes.empty()) out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        out.flush();
        if (!out) {
            std::error_code ec;
            fs::remove(tmp, ec);
            throw Error("failed to write snapshot temp file: " + tmp.string());
        }
    }
    std::error_code ec;
    fs::rename(tmp, dst, ec);
    if (ec) {
        fs::remove(tmp, ec);
        throw Error("failed to rename snapshot file into place: " + dst.string());
    }
}

std::vector<uint8_t> read_snapshot_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw Error("failed to open snapshot file: " + path);
    auto sz = in.tellg();
    if (sz < 0 || static_cast<size_t>(sz) > kMaxSnapshotFileBytes) {
        throw Error("snapshot file size out of range: " + path);
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    if (sz > 0 && !in.read(reinterpret_cast<char*>(buf.data()), sz)) {
        throw Error("failed to read snapshot file: " + path);
    }
    return buf;
}

std::vector<uint8_t> fetch_snapshot_bytes(const std::string& source) {
    if (!is_http_url(source)) return read_snapshot_file(source);
    CURL* curl = curl_easy_init();
    if (!curl) throw Error("failed to initialize libcurl for snapshot download");
    std::vector<uint8_t> out;
    curl_easy_setopt(curl, CURLOPT_URL, source.c_str());
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 300L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_vec);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out);
    CURLcode rc = curl_easy_perform(curl);
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_easy_cleanup(curl);
    if (rc != CURLE_OK) {
        throw Error("failed to download snapshot from " + source + ": " + curl_easy_strerror(rc) +
                    " (HTTP " + std::to_string(http_code) + ")");
    }
    return out;
}

std::string snapshot_file_path(const std::string& dir, uint64_t height) {
    return (std::filesystem::path(dir) / ("snapshot-" + std::to_string(height) + ".tachsnap")).string();
}

std::vector<uint64_t> list_snapshot_file_heights(const std::string& dir) {
    namespace fs = std::filesystem;
    std::vector<uint64_t> heights;
    std::error_code ec;
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return heights;
    const std::string prefix = "snapshot-";
    const std::string suffix = ".tachsnap";
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file()) continue;
        std::string name = entry.path().filename().string();
        if (name.size() <= prefix.size() + suffix.size()) continue;
        if (name.rfind(prefix, 0) != 0) continue;
        if (name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) continue;
        std::string num = name.substr(prefix.size(), name.size() - prefix.size() - suffix.size());
        bool digits = !num.empty();
        for (char c : num)
            if (c < '0' || c > '9') digits = false;
        if (!digits) continue;
        try {
            heights.push_back(std::stoull(num));
        } catch (...) {
        }
    }
    std::sort(heights.begin(), heights.end());
    return heights;
}

void prune_snapshot_files(const std::string& dir, size_t keep) {
    auto heights = list_snapshot_file_heights(dir);
    if (heights.size() <= keep) return;
    // Snapshots pinned in the release table stay on disk so peers can keep
    // downloading them after newer automatic snapshots have been written.
    std::set<uint64_t> pinned;
    for (auto net : {NetworkKind::Mainnet, NetworkKind::Testnet, NetworkKind::Regtest}) {
        for (const auto& e : builtin_trusted_snapshots(net)) pinned.insert(e.height);
    }
    for (size_t i = 0; i + keep < heights.size(); ++i) {
        if (pinned.count(heights[i])) continue;
        std::error_code ec;
        std::filesystem::remove(snapshot_file_path(dir, heights[i]), ec);
    }
}

}  // namespace tachyoncoin
