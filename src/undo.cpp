#include "tachyoncoin/undo.hpp"

#include <cstring>
#include <stdexcept>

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

void write_hashes(std::vector<uint8_t>& out, const std::vector<Hash>& hs) {
    append_u32(out, static_cast<uint32_t>(hs.size()));
    for (const auto& h : hs) append_hash(out, h);
}
std::vector<Hash> read_hashes(Reader& r, uint32_t cap) {
    auto n = r.u32();
    if (n > cap) throw Error("malformed undo: too many hashes");
    std::vector<Hash> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) out.push_back(r.arr32());
    return out;
}

void write_u64s(std::vector<uint8_t>& out, const std::vector<uint64_t>& vs) {
    append_u32(out, static_cast<uint32_t>(vs.size()));
    for (auto v : vs) append_u64(out, v);
}
std::vector<uint64_t> read_u64s(Reader& r, uint32_t cap) {
    auto n = r.u32();
    if (n > cap) throw Error("malformed undo: too many integers");
    std::vector<uint64_t> out;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i) out.push_back(r.u64());
    return out;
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
    if (ns > 64) throw Error("malformed undo: too many covenant signers");
    for (uint32_t i = 0; i < ns; ++i) c.signers.push_back(r.arr32());
    c.next_proposal_id = r.u64();
    auto np = r.u32();
    if (np > 10000) throw Error("malformed undo: too many proposals");
    for (uint32_t i = 0; i < np; ++i) {
        MultisigProposal p;
        p.id = r.u64();
        p.recipient = r.arr32();
        p.amount = r.u64();
        auto na = r.u32();
        if (na > 64) throw Error("malformed undo: too many approvals");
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

bool account_eq(const Account& a, const Account& b) { return a == b; }
bool covenant_eq(const Covenant& a, const Covenant& b) {
    if (a.id != b.id || a.kind != b.kind || a.owner != b.owner || a.balance != b.balance ||
        a.created_height != b.created_height || a.closed != b.closed || a.beneficiary != b.beneficiary ||
        a.inactivity_blocks != b.inactivity_blocks || a.last_active_height != b.last_active_height ||
        a.recovery_address != b.recovery_address || a.delay_blocks != b.delay_blocks || a.pending_spend != b.pending_spend ||
        a.pending_destination != b.pending_destination || a.pending_amount != b.pending_amount ||
        a.pending_unlock_height != b.pending_unlock_height || a.threshold != b.threshold || a.signers != b.signers ||
        a.next_proposal_id != b.next_proposal_id || a.htlc_recipient != b.htlc_recipient || a.hashlock != b.hashlock ||
        a.timelock_height != b.timelock_height || a.proposals.size() != b.proposals.size())
        return false;
    for (const auto& [id, p] : a.proposals) {
        auto it = b.proposals.find(id);
        if (it == b.proposals.end() || it->second.recipient != p.recipient || it->second.amount != p.amount ||
            it->second.approvals != p.approvals || it->second.executed != p.executed)
            return false;
    }
    return true;
}
bool token_eq(const Token& a, const Token& b) {
    return a.ca == b.ca && a.name == b.name && a.symbol == b.symbol && a.decimals == b.decimals && a.creator == b.creator &&
           a.total_supply == b.total_supply && a.max_supply == b.max_supply && a.mintable == b.mintable &&
           a.created_height == b.created_height;
}
bool pool_eq(const DexPool& a, const DexPool& b) {
    return a.pool_id == b.pool_id && a.token_ca == b.token_ca && a.tch_reserve == b.tch_reserve &&
           a.token_reserve == b.token_reserve && a.total_lp_shares == b.total_lp_shares && a.created_height == b.created_height;
}
bool rollup_eq(const RollupInstance& a, const RollupInstance& b) {
    return a.id == b.id && a.operator_pk == b.operator_pk && a.state_root == b.state_root && a.vk == b.vk &&
           a.da_commitment == b.da_commitment && a.authority == b.authority && a.escrow == b.escrow && a.batches == b.batches &&
           a.last_tx_count == b.last_tx_count && a.created_height == b.created_height;
}

template <class Map, class Eq, class Pred>
void collect_changed(const Map& before, const Map& after, Eq eq, Pred pred) {
    for (const auto& [k, v] : after) {
        auto it = before.find(k);
        if (it == before.end() || !eq(it->second, v)) pred(k, it == before.end() ? nullptr : &it->second);
    }
    for (const auto& [k, v] : before) {
        if (!after.count(k)) pred(k, &v);
    }
}

}  // namespace

BlockUndo capture_undo(const State& before, const State& after, const Hash& block_hash, const Hash& prev_tip,
                       uint64_t prev_height, const Hash& prev_virtual_tip, const std::vector<Hash>& prev_dag_tips,
                       uint64_t prev_fee_floor, uint64_t prev_block_weight, uint64_t applied_block_weight,
                       const std::vector<Hash>& executed_added) {
    BlockUndo u;
    u.block_hash = block_hash;
    u.prev_tip = prev_tip;
    u.prev_state_root = before.root();
    u.prev_virtual_tip = prev_virtual_tip;
    u.prev_height = prev_height;
    u.prev_tch_minted = before.tch_minted;
    u.prev_tch_burned = before.tch_burned;
    u.prev_shielded_escrow = before.shielded_escrow;
    u.prev_shielded_leaves = before.shielded_tree.next_index();
    u.prev_fee_floor = prev_fee_floor;
    u.prev_block_weight = prev_block_weight;
    u.applied_block_weight = applied_block_weight;
    u.prev_dag_tips = prev_dag_tips;
    u.executed_added = executed_added;

    collect_changed(before.accounts, after.accounts, account_eq, [&](const Pubkey& k, const Account* prior) {
        AccountDelta d;
        d.address = k;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.accounts.push_back(d);
    });
    for (const auto& h : after.deposits)
        if (!before.deposits.count(h)) u.deposits.added.push_back(h);
    for (const auto& h : before.deposits)
        if (!after.deposits.count(h)) u.deposits.removed.push_back(h);
    collect_changed(before.covenants, after.covenants, covenant_eq, [&](const Id20& k, const Covenant* prior) {
        CovenantDelta d;
        d.id = k;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.covenants.push_back(d);
    });
    collect_changed(before.tokens, after.tokens, token_eq, [&](const Id20& k, const Token* prior) {
        TokenDelta d;
        d.ca = k;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.tokens.push_back(d);
    });
    collect_changed(
        before.token_balances, after.token_balances, [](uint64_t a, uint64_t b) { return a == b; },
        [&](const std::pair<Id20, Pubkey>& k, const uint64_t* prior) {
                        TokenBalanceDelta d;
                        d.ca = k.first;
                        d.owner = k.second;
                        d.existed = prior != nullptr;
                        if (prior) d.prior = *prior;
                        u.token_balances.push_back(d);
                    });
    collect_changed(before.dex_pools, after.dex_pools, pool_eq, [&](const Id20& k, const DexPool* prior) {
        DexPoolDelta d;
        d.pool_id = k;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.dex_pools.push_back(d);
    });
    collect_changed(before.lp_balances, after.lp_balances, [](uint64_t a, uint64_t b) { return a == b; },
                    [&](const std::pair<Id20, Pubkey>& k, const uint64_t* prior) {
        LpBalanceDelta d;
        d.pool_id = k.first;
        d.owner = k.second;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.lp_balances.push_back(d);
    });
    collect_changed(before.rollups, after.rollups, rollup_eq, [&](const Id20& k, const RollupInstance* prior) {
        RollupDelta d;
        d.id = k;
        d.existed = prior != nullptr;
        if (prior) d.prior = *prior;
        u.rollups.push_back(d);
    });
    for (auto v : after.shielded_roots)
        if (!before.shielded_roots.count(v)) u.shielded_roots.added.push_back(v);
    for (auto v : before.shielded_roots)
        if (!after.shielded_roots.count(v)) u.shielded_roots.removed.push_back(v);
    for (auto v : after.shielded_nullifiers)
        if (!before.shielded_nullifiers.count(v)) u.shielded_nullifiers.added.push_back(v);
    for (auto v : before.shielded_nullifiers)
        if (!after.shielded_nullifiers.count(v)) u.shielded_nullifiers.removed.push_back(v);
    for (const auto& v : after.rollup_nullifiers)
        if (!before.rollup_nullifiers.count(v)) u.rollup_nullifiers.added.push_back(v);
    for (const auto& v : before.rollup_nullifiers)
        if (!after.rollup_nullifiers.count(v)) u.rollup_nullifiers.removed.push_back(v);
    return u;
}

void apply_undo(State& state, const BlockUndo& undo, bool verify_root) {
    for (const auto& d : undo.accounts) {
        if (d.existed) state.accounts[d.address] = d.prior;
        else state.accounts.erase(d.address);
    }
    for (const auto& h : undo.deposits.added) state.deposits.erase(h);
    for (const auto& h : undo.deposits.removed) state.deposits.insert(h);
    for (const auto& d : undo.covenants) {
        if (d.existed) state.covenants[d.id] = d.prior;
        else state.covenants.erase(d.id);
    }
    for (const auto& d : undo.tokens) {
        if (d.existed) state.tokens[d.ca] = d.prior;
        else state.tokens.erase(d.ca);
    }
    for (const auto& d : undo.token_balances) {
        auto key = std::make_pair(d.ca, d.owner);
        if (d.existed) state.token_balances[key] = d.prior;
        else state.token_balances.erase(key);
    }
    for (const auto& d : undo.dex_pools) {
        if (d.existed) state.dex_pools[d.pool_id] = d.prior;
        else state.dex_pools.erase(d.pool_id);
    }
    for (const auto& d : undo.lp_balances) {
        auto key = std::make_pair(d.pool_id, d.owner);
        if (d.existed) state.lp_balances[key] = d.prior;
        else state.lp_balances.erase(key);
    }
    for (const auto& d : undo.rollups) {
        if (d.existed) state.rollups[d.id] = d.prior;
        else state.rollups.erase(d.id);
    }
    for (auto v : undo.shielded_roots.added) state.shielded_roots.erase(v);
    for (auto v : undo.shielded_roots.removed) state.shielded_roots.insert(v);
    for (auto v : undo.shielded_nullifiers.added) state.shielded_nullifiers.erase(v);
    for (auto v : undo.shielded_nullifiers.removed) state.shielded_nullifiers.insert(v);
    for (const auto& v : undo.rollup_nullifiers.added) state.rollup_nullifiers.erase(v);
    for (const auto& v : undo.rollup_nullifiers.removed) state.rollup_nullifiers.insert(v);
    if (state.shielded_tree.next_index() != undo.prev_shielded_leaves) {
        auto leaves = state.shielded_tree.leaves();
        if (undo.prev_shielded_leaves > leaves.size()) throw Error("undo shielded tree grew");
        leaves.resize(static_cast<size_t>(undo.prev_shielded_leaves));
        state.shielded_tree.restore(std::move(leaves));
    }
    state.tch_minted = undo.prev_tch_minted;
    state.tch_burned = undo.prev_tch_burned;
    state.shielded_escrow = undo.prev_shielded_escrow;
    if (verify_root && state.root() != undo.prev_state_root) throw Error("undo did not restore the previous state root");
}

std::vector<uint8_t> BlockUndo::to_bytes() const {
    std::vector<uint8_t> out;
    const char* magic = "TACH.undo.v1";
    out.insert(out.end(), magic, magic + 12);
    append_hash(out, block_hash);
    append_hash(out, prev_tip);
    append_hash(out, prev_state_root);
    append_hash(out, prev_virtual_tip);
    append_u64(out, prev_height);
    append_u64(out, prev_tch_minted);
    append_u64(out, prev_tch_burned);
    append_u64(out, prev_shielded_escrow);
    append_u64(out, prev_shielded_leaves);
    append_u64(out, prev_fee_floor);
    append_u64(out, prev_block_weight);
    append_u64(out, applied_block_weight);
    write_hashes(out, prev_dag_tips);
    write_hashes(out, executed_added);
    append_u32(out, static_cast<uint32_t>(accounts.size()));
    for (const auto& d : accounts) {
        append_hash(out, d.address);
        append_bool(out, d.existed);
        write_account(out, d.prior);
    }
    write_hashes(out, deposits.added);
    write_hashes(out, deposits.removed);
    append_u32(out, static_cast<uint32_t>(covenants.size()));
    for (const auto& d : covenants) {
        append_id(out, d.id);
        append_bool(out, d.existed);
        write_covenant(out, d.prior);
    }
    append_u32(out, static_cast<uint32_t>(tokens.size()));
    for (const auto& d : tokens) {
        append_id(out, d.ca);
        append_bool(out, d.existed);
        write_token(out, d.prior);
    }
    append_u32(out, static_cast<uint32_t>(token_balances.size()));
    for (const auto& d : token_balances) {
        append_id(out, d.ca);
        append_hash(out, d.owner);
        append_bool(out, d.existed);
        append_u64(out, d.prior);
    }
    append_u32(out, static_cast<uint32_t>(dex_pools.size()));
    for (const auto& d : dex_pools) {
        append_id(out, d.pool_id);
        append_bool(out, d.existed);
        write_pool(out, d.prior);
    }
    append_u32(out, static_cast<uint32_t>(lp_balances.size()));
    for (const auto& d : lp_balances) {
        append_id(out, d.pool_id);
        append_hash(out, d.owner);
        append_bool(out, d.existed);
        append_u64(out, d.prior);
    }
    append_u32(out, static_cast<uint32_t>(rollups.size()));
    for (const auto& d : rollups) {
        append_id(out, d.id);
        append_bool(out, d.existed);
        write_rollup(out, d.prior);
    }
    write_u64s(out, shielded_roots.added);
    write_u64s(out, shielded_roots.removed);
    write_u64s(out, shielded_nullifiers.added);
    write_u64s(out, shielded_nullifiers.removed);
    if (!rollup_nullifiers.added.empty() || !rollup_nullifiers.removed.empty()) {
        append_u32(out, static_cast<uint32_t>(rollup_nullifiers.added.size()));
        for (const auto& [rid, nul] : rollup_nullifiers.added) {
            append_id(out, rid);
            append_u64(out, nul);
        }
        append_u32(out, static_cast<uint32_t>(rollup_nullifiers.removed.size()));
        for (const auto& [rid, nul] : rollup_nullifiers.removed) {
            append_id(out, rid);
            append_u64(out, nul);
        }
    }
    return out;
}

BlockUndo BlockUndo::from_bytes(const std::vector<uint8_t>& bytes) {
    Reader r(bytes);
    r.expect("TACH.undo.v1");
    BlockUndo u;
    u.block_hash = r.arr32();
    u.prev_tip = r.arr32();
    u.prev_state_root = r.arr32();
    u.prev_virtual_tip = r.arr32();
    u.prev_height = r.u64();
    u.prev_tch_minted = r.u64();
    u.prev_tch_burned = r.u64();
    u.prev_shielded_escrow = r.u64();
    u.prev_shielded_leaves = r.u64();
    u.prev_fee_floor = r.u64();
    u.prev_block_weight = r.u64();
    u.applied_block_weight = r.u64();
    u.prev_dag_tips = read_hashes(r, 1024);
    u.executed_added = read_hashes(r, 20000);
    auto na = r.u32();
    if (na > 100000) throw Error("malformed undo: too many accounts");
    for (uint32_t i = 0; i < na; ++i) {
        AccountDelta d;
        d.address = r.arr32();
        d.existed = r.u8() != 0;
        d.prior = read_account(r);
        u.accounts.push_back(d);
    }
    u.deposits.added = read_hashes(r, 100000);
    u.deposits.removed = read_hashes(r, 100000);
    auto nc = r.u32();
    if (nc > 100000) throw Error("malformed undo: too many covenants");
    for (uint32_t i = 0; i < nc; ++i) {
        CovenantDelta d;
        d.id = r.arr20();
        d.existed = r.u8() != 0;
        d.prior = read_covenant(r);
        u.covenants.push_back(d);
    }
    auto nt = r.u32();
    if (nt > 100000) throw Error("malformed undo: too many tokens");
    for (uint32_t i = 0; i < nt; ++i) {
        TokenDelta d;
        d.ca = r.arr20();
        d.existed = r.u8() != 0;
        d.prior = read_token(r);
        u.tokens.push_back(d);
    }
    auto nb = r.u32();
    if (nb > 200000) throw Error("malformed undo: too many token balances");
    for (uint32_t i = 0; i < nb; ++i) {
        TokenBalanceDelta d;
        d.ca = r.arr20();
        d.owner = r.arr32();
        d.existed = r.u8() != 0;
        d.prior = r.u64();
        u.token_balances.push_back(d);
    }
    auto np = r.u32();
    if (np > 100000) throw Error("malformed undo: too many pools");
    for (uint32_t i = 0; i < np; ++i) {
        DexPoolDelta d;
        d.pool_id = r.arr20();
        d.existed = r.u8() != 0;
        d.prior = read_pool(r);
        u.dex_pools.push_back(d);
    }
    auto nl = r.u32();
    if (nl > 200000) throw Error("malformed undo: too many lp balances");
    for (uint32_t i = 0; i < nl; ++i) {
        LpBalanceDelta d;
        d.pool_id = r.arr20();
        d.owner = r.arr32();
        d.existed = r.u8() != 0;
        d.prior = r.u64();
        u.lp_balances.push_back(d);
    }
    auto nr = r.u32();
    if (nr > 100000) throw Error("malformed undo: too many rollups");
    for (uint32_t i = 0; i < nr; ++i) {
        RollupDelta d;
        d.id = r.arr20();
        d.existed = r.u8() != 0;
        d.prior = read_rollup(r);
        u.rollups.push_back(d);
    }
    u.shielded_roots.added = read_u64s(r, 100000);
    u.shielded_roots.removed = read_u64s(r, 100000);
    u.shielded_nullifiers.added = read_u64s(r, 100000);
    u.shielded_nullifiers.removed = read_u64s(r, 100000);
    if (!r.done()) {
        auto na_rn = r.u32();
        if (na_rn > 100000) throw Error("malformed undo: too many rollup nullifiers");
        for (uint32_t i = 0; i < na_rn; ++i) {
            Id20 rid = r.arr20();
            u.rollup_nullifiers.added.emplace_back(rid, r.u64());
        }
        auto nr_rn = r.u32();
        if (nr_rn > 100000) throw Error("malformed undo: too many rollup nullifiers");
        for (uint32_t i = 0; i < nr_rn; ++i) {
            Id20 rid = r.arr20();
            u.rollup_nullifiers.removed.emplace_back(rid, r.u64());
        }
    }
    if (!r.done()) throw Error("malformed undo: trailing bytes");
    return u;
}

}  // namespace tachyoncoin
