#include "tachyoncoin/snapshot.hpp"

#include "tachyoncoin/common.hpp"

#include <cstring>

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

}  // namespace tachyoncoin
