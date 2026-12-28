#include "tachyoncoin/state.hpp"
#include "tachyoncoin/fees.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <future>
#include <mutex>
#include <optional>
#include <pthread.h>
#include <queue>
#include <set>
#include <signal.h>
#include <thread>

namespace {

class ThreadPool {
public:
    ThreadPool() {
        unsigned n = std::max(2u, std::thread::hardware_concurrency());
        for (unsigned i = 0; i < n; ++i) {
            workers_.emplace_back([this] {
                // libFuzzer's timeout is a process-wide SIGALRM. Its handler
                // returns without re-arming when it runs on a worker, so the
                // fuzzing thread would wait with no timeout. Keep the alarm
                // on the caller.
                sigset_t blocked;
                sigemptyset(&blocked);
                sigaddset(&blocked, SIGALRM);
                pthread_sigmask(SIG_BLOCK, &blocked, nullptr);
                for (;;) {
                    std::function<void()> job;
                    {
                        std::unique_lock lock(mu_);
                        cv_.wait(lock, [&] { return stop_ || !jobs_.empty(); });
                        if (stop_ && jobs_.empty()) return;
                        job = std::move(jobs_.front());
                        jobs_.pop();
                    }
                    job();
                }
            });
        }
    }
    ~ThreadPool() {
        {
            std::lock_guard lock(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) w.join();
    }
    template <class F>
    auto submit(F&& fn) -> std::future<decltype(fn())> {
        using R = decltype(fn());
        auto task = std::make_shared<std::packaged_task<R()>>(std::forward<F>(fn));
        auto fut = task->get_future();
        {
            std::lock_guard lock(mu_);
            jobs_.emplace([task] { (*task)(); });
        }
        cv_.notify_one();
        return fut;
    }

private:
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> jobs_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool stop_ = false;
};

ThreadPool& pool() {
    static ThreadPool p;
    return p;
}

}  // namespace

namespace tachyoncoin {
namespace {

constexpr size_t kDepth = 256;
using Defaults = std::array<Hash, kDepth + 1>;

Hash hash_node(const Hash& left, const Hash& right) { return sha256_node(left, right); }

const Defaults& defaults() {
    static Defaults d = [] {
        Defaults out{};
        out[kDepth] = sha256(std::string_view("TACH.empty.v1"));
        for (int i = static_cast<int>(kDepth) - 1; i >= 0; --i) out[i] = hash_node(out[i + 1], out[i + 1]);
        return out;
    }();
    return d;
}

bool bit_at(const Pubkey& key, size_t bit) {
    uint8_t byte = key[bit / 8];
    uint8_t mask = static_cast<uint8_t>(1u << (7 - (bit % 8)));
    return (byte & mask) != 0;
}

void fill_empty_siblings(std::array<Hash, kDepth>& siblings, size_t depth) {
    for (size_t d = depth; d < kDepth; ++d) siblings[d] = defaults()[d + 1];
}

// `keys`/`vals` stay in one buffer. Each call covers [lo, hi). Copying the
// range at every level made a root over n accounts allocate O(n * 256) times.
Hash walk_range(const Pubkey* keys, const Hash* vals, size_t lo, size_t hi, size_t depth, const Pubkey& target,
                bool record, std::array<Hash, kDepth>& siblings) {
    if (lo == hi) {
        if (record) fill_empty_siblings(siblings, depth);
        return defaults()[depth];
    }
    // One occupied leaf: the sibling at every level is the cached empty
    // subtree. Hash that path in a loop instead of recursing 256 frames.
    if (hi == lo + 1 && !record) {
        Hash h = vals[lo];
        const Pubkey& key = keys[lo];
        for (size_t d = kDepth; d-- > depth;) {
            Hash sib = defaults()[d + 1];
            if (record) siblings[d] = sib;
            h = bit_at(key, d) ? hash_node(sib, h) : hash_node(h, sib);
        }
        return h;
    }
    if (depth == kDepth) return vals[lo];
    size_t split = hi;
    for (size_t i = lo; i < hi; ++i) {
        if (bit_at(keys[i], depth)) {
            split = i;
            break;
        }
    }
    bool on_left = !bit_at(target, depth);
    Hash left;
    Hash right;
    if (split == lo) {
        if (record && on_left) fill_empty_siblings(siblings, depth + 1);
        left = defaults()[depth + 1];
    } else {
        left = walk_range(keys, vals, lo, split, depth + 1, target, record && on_left, siblings);
    }
    if (split == hi) {
        if (record && !on_left) fill_empty_siblings(siblings, depth + 1);
        right = defaults()[depth + 1];
    } else {
        right = walk_range(keys, vals, split, hi, depth + 1, target, record && !on_left, siblings);
    }
    if (record) siblings[depth] = on_left ? right : left;
    return hash_node(left, right);
}

Hash walk(const std::vector<Pubkey>& keys, const std::vector<Hash>& vals, const Pubkey& target, bool record,
          std::array<Hash, kDepth>& siblings) {
    return walk_range(keys.data(), vals.data(), 0, keys.size(), 0, target, record, siblings);
}

struct Update {
    std::vector<std::pair<Pubkey, Account>> accounts;
    uint64_t fee = 0;
    std::optional<Hash> deposit;
};

Update apply_one(const State& state, const Transaction& tx) {
    auto fail = [&](const std::string& reason) {
        throw Error("transaction " + hex_encode(tx.hash()) + " rejected: " + reason);
    };
    Account sender = state.account(tx.sender);
    if (sender.nonce != tx.nonce) {
        fail("bad nonce: have " + std::to_string(sender.nonce) + ", tx " + std::to_string(tx.nonce));
    }
    if (tx.kind == TxKind::Transfer) {
        if (tx.asset == kAssetXsat) {
            if (sender.xsat < tx.amount) fail("insufficient xSAT");
            if (sender.balance < tx.fee) fail("insufficient TCH for the fee");
            if (tx.sender == tx.receiver) {
                sender.balance -= tx.fee;
                sender.nonce += 1;
                return Update{{{tx.sender, sender}}, tx.fee, std::nullopt};
            }
            Account recv = state.account(tx.receiver);
            if (recv.xsat > UINT64_MAX - tx.amount) throw Error("balance overflow");
            sender.xsat -= tx.amount;
            sender.balance -= tx.fee;
            sender.nonce += 1;
            recv.xsat += tx.amount;
            return Update{{{tx.sender, sender}, {tx.receiver, recv}}, tx.fee, std::nullopt};
        }
        if (tx.amount > UINT64_MAX - tx.fee) throw Error("balance overflow");
        uint64_t cost = tx.amount + tx.fee;
        if (sender.balance < cost) fail("insufficient balance");
        if (tx.sender == tx.receiver) {
            sender.balance -= tx.fee;
            sender.nonce += 1;
            return Update{{{tx.sender, sender}}, tx.fee, std::nullopt};
        }
        Account recv = state.account(tx.receiver);
        if (recv.balance > UINT64_MAX - tx.amount) throw Error("balance overflow");
        sender.balance -= cost;
        sender.nonce += 1;
        recv.balance += tx.amount;
        return Update{{{tx.sender, sender}, {tx.receiver, recv}}, tx.fee, std::nullopt};
    }
    if (tx.kind == TxKind::Withdraw) {
        if (sender.xsat < tx.amount) fail("insufficient xSAT");
        if (sender.balance < tx.fee) fail("insufficient TCH for the fee");
        sender.xsat -= tx.amount;
        sender.balance -= tx.fee;
        sender.nonce += 1;
        return Update{{{tx.sender, sender}}, tx.fee, std::nullopt};
    }
    if (!tx.btc_txid) fail("missing txid");
    if (state.deposits.count(*tx.btc_txid)) fail("deposit already credited");
    if (tx.sender == tx.receiver) fail("federation cannot credit itself");
    Account recv = state.account(tx.receiver);
    if (recv.xsat > UINT64_MAX - tx.amount) throw Error("balance overflow");
    sender.nonce += 1;
    recv.xsat += tx.amount;
    return Update{{{tx.sender, sender}, {tx.receiver, recv}}, 0, tx.btc_txid};
}

}  // namespace


const char* covenant_kind_str(CovenantKind k) {
    switch (k) {
        case CovenantKind::Inherit: return "inherit";
        case CovenantKind::Clawback: return "clawback";
        case CovenantKind::Multisig: return "multisig";
        case CovenantKind::Htlc: return "htlc";
    }
    return "unknown";
}

namespace {

bool is_system_key(const Pubkey& k) {
    return k == kSystemDepositsKey || k == kSystemDefiKey || k == kSystemStarkKey;
}

bool valid_token_name(std::string_view s) {
    if (s.empty() || s.size() > 32) return false;
    if (s.front() == ' ' || s.back() == ' ') return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

bool valid_token_symbol(std::string_view s) {
    if (s.empty() || s.size() > 12) return false;
    for (unsigned char c : s) {
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

void static_check_defi_payload(const Transaction& tx) {
    if (!is_valid_defi_op(static_cast<uint8_t>(tx.defi_op))) throw Error("unknown defi op");
    if (tx.defi_data.size() > kMaxDefiDataBytes) throw Error("defi payload too large");
    Reader r(tx.defi_data);
    switch (tx.defi_op) {
        case DefiOp::CovInheritCreate: {
            Pubkey ben = r.arr32();
            uint64_t amount = r.u64();
            uint64_t inact = r.u64();
            if (is_system_key(ben)) throw Error("system key is not an account");
            if (ben == tx.sender) throw Error("beneficiary cannot be the owner");
            if (amount == 0) throw Error("vault amount must be positive");
            if (inact == 0) throw Error("inactivity_blocks must be positive");
            break;
        }
        case DefiOp::CovInheritPing: {
            r.arr20();
            r.u64();
            break;
        }
        case DefiOp::CovInheritWithdraw: {
            r.arr20();
            uint64_t amount = r.u64();
            if (amount == 0) throw Error("withdraw amount must be positive");
            break;
        }
        case DefiOp::CovInheritClaim:
        case DefiOp::CovClawbackFinalize:
        case DefiOp::CovClawbackSweep:
        case DefiOp::CovHtlcRefund: {
            r.arr20();
            break;
        }
        case DefiOp::CovClawbackCreate: {
            Pubkey rec = r.arr32();
            uint64_t amount = r.u64();
            uint64_t delay = r.u64();
            if (is_system_key(rec)) throw Error("system key is not an account");
            if (rec == tx.sender) throw Error("recovery address cannot be the owner");
            if (amount == 0) throw Error("vault amount must be positive");
            if (delay == 0) throw Error("delay_blocks must be positive");
            break;
        }
        case DefiOp::CovClawbackInitiate: {
            r.arr20();
            Pubkey dest = r.arr32();
            uint64_t amount = r.u64();
            if (is_system_key(dest)) throw Error("system key is not an account");
            if (amount == 0) throw Error("withdraw amount must be positive");
            break;
        }
        case DefiOp::CovMultisigCreate: {
            r.u64();  // initial amount may be 0 or positive
            uint8_t threshold = r.u8();
            uint8_t n = r.u8();
            if (n == 0 || n > kMaxMultisigSigners) throw Error("invalid multisig signer count");
            if (threshold == 0 || threshold > n) throw Error("invalid multisig threshold");
            std::set<Pubkey> uniq;
            for (uint8_t i = 0; i < n; ++i) {
                Pubkey s = r.arr32();
                if (is_system_key(s)) throw Error("system key is not an account");
                if (!uniq.insert(s).second) throw Error("duplicate multisig signer");
            }
            break;
        }
        case DefiOp::CovMultisigDeposit: {
            r.arr20();
            uint64_t amount = r.u64();
            if (amount == 0) throw Error("deposit amount must be positive");
            break;
        }
        case DefiOp::CovMultisigPropose: {
            r.arr20();
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            if (is_system_key(recip)) throw Error("system key is not an account");
            if (amount == 0) throw Error("proposal amount must be positive");
            break;
        }
        case DefiOp::CovMultisigApprove: {
            r.arr20();
            uint64_t pid = r.u64();
            if (pid == 0) throw Error("invalid proposal id");
            break;
        }
        case DefiOp::CovHtlcCreate: {
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            r.arr32();  // hashlock
            uint64_t timelock = r.u64();
            if (is_system_key(recip)) throw Error("system key is not an account");
            if (amount == 0) throw Error("htlc amount must be positive");
            if (timelock == 0) throw Error("timelock_height must be positive");
            break;
        }
        case DefiOp::CovHtlcClaim: {
            r.arr20();
            uint16_t plen = r.u16();
            if (plen == 0 || plen > 128) throw Error("invalid preimage length");
            r.bytes(plen);
            break;
        }
        case DefiOp::TokenCreate: {
            std::string name = r.str();
            std::string symbol = r.str();
            uint8_t decimals = r.u8();
            uint64_t init_sup = r.u64();
            uint64_t max_sup = r.u64();
            uint8_t mintable = r.u8();
            if (!valid_token_name(name)) throw Error("invalid token name");
            if (!valid_token_symbol(symbol)) throw Error("invalid token symbol");
            if (decimals > 8) throw Error("token decimals must be 0..8");
            if (max_sup == 0) throw Error("token max_supply must be positive");
            if (init_sup > max_sup) throw Error("initial_supply exceeds max_supply");
            if (mintable != 0 && mintable != 1) throw Error("invalid mintable flag");
            break;
        }
        case DefiOp::TokenTransfer:
        case DefiOp::TokenMint: {
            r.arr20();
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            if (is_system_key(recip)) throw Error("system key is not an account");
            if (amount == 0) throw Error("token amount must be positive");
            break;
        }
        case DefiOp::TokenBurn: {
            r.arr20();
            uint64_t amount = r.u64();
            if (amount == 0) throw Error("burn amount must be positive");
            break;
        }
        case DefiOp::DexCreatePool: {
            r.arr20();
            uint64_t tch_amt = r.u64();
            uint64_t tok_amt = r.u64();
            if (tch_amt == 0 || tok_amt == 0) throw Error("pool initial amounts must be positive");
            break;
        }
        case DefiOp::DexAddLiquidity: {
            r.arr20();
            uint64_t tch_amt = r.u64();
            uint64_t tok_amt = r.u64();
            r.u64();  // min_lp_shares
            if (tch_amt == 0 || tok_amt == 0) throw Error("liquidity amounts must be positive");
            break;
        }
        case DefiOp::DexRemoveLiquidity: {
            r.arr20();
            uint64_t lp = r.u64();
            r.u64();
            r.u64();
            if (lp == 0) throw Error("lp_shares must be positive");
            break;
        }
        case DefiOp::DexSwap: {
            r.arr20();
            uint8_t dir = r.u8();
            uint64_t amt_in = r.u64();
            r.u64();  // min_out
            if (dir > 1) throw Error("invalid swap direction");
            if (amt_in == 0) throw Error("swap amount_in must be positive");
            break;
        }
        default:
            throw Error("unknown defi op");
    }
    if (!r.done()) throw Error("trailing bytes in defi payload");
}

DexSwapQuote compute_swap_quote(uint64_t reserve_in, uint64_t reserve_out, uint64_t amount_in) {
    if (reserve_in == 0 || reserve_out == 0) throw Error("pool has zero reserves");
    if (amount_in == 0) throw Error("swap amount_in must be positive");
    if (reserve_in > UINT64_MAX - amount_in) throw Error("reserve overflow");
    constexpr u128 kMaxU128 = ~u128{0};
    u128 in_with_fee = static_cast<u128>(amount_in) * (1000 - kDexFeeBps / 10);  // 997
    if (in_with_fee > kMaxU128 / static_cast<u128>(reserve_out)) throw Error("swap quote u128 overflow");
    u128 num = in_with_fee * static_cast<u128>(reserve_out);
    u128 res_in_scaled = static_cast<u128>(reserve_in) * 1000;
    if (res_in_scaled > kMaxU128 - in_with_fee) throw Error("swap quote denominator overflow");
    u128 den = res_in_scaled + in_with_fee;
    u128 out_128 = num / den;
    if (out_128 == 0 || out_128 >= reserve_out) throw Error("insufficient pool liquidity for swap");
    uint64_t out = static_cast<uint64_t>(out_128);
    u128 ideal_after_fee = num / res_in_scaled;
    uint64_t impact_bps = 0;
    if (ideal_after_fee > out_128) {
        u128 diff = ideal_after_fee - out_128;
        if (diff > kMaxU128 / 10000) {
            impact_bps = 10000;
        } else {
            impact_bps = static_cast<uint64_t>((diff * 10000) / ideal_after_fee);
        }
    }
    DexSwapQuote q;
    q.amount_in = amount_in;
    q.amount_out = out;
    q.reserve_in = reserve_in;
    q.reserve_out = reserve_out;
    q.new_reserve_in = reserve_in + amount_in;
    q.new_reserve_out = reserve_out - out;
    q.fee_bps = kDexFeeBps;
    q.price_impact_bps = impact_bps;
    return q;
}

void set_token_bal(State& state, const Id20& ca, const Pubkey& owner, uint64_t val) {
    auto key = std::make_pair(ca, owner);
    if (val == 0) state.token_balances.erase(key);
    else state.token_balances[key] = val;
}

void set_lp_bal(State& state, const Id20& pool_id, const Pubkey& owner, uint64_t val) {
    auto key = std::make_pair(pool_id, owner);
    if (val == 0) state.lp_balances.erase(key);
    else state.lp_balances[key] = val;
}

void credit_tch(State& state, const Pubkey& addr, uint64_t amount) {
    if (amount == 0) return;
    Account a = state.account(addr);
    if (a.balance > UINT64_MAX - amount) throw Error("balance overflow");
    a.balance += amount;
    state.accounts[addr] = a;
}

void save_acct(State& state, const Pubkey& addr, const Account& a) {
    if (a.empty()) state.accounts.erase(addr);
    else state.accounts[addr] = a;
}

void apply_defi_inplace(State& state, const Transaction& tx, uint64_t block_height) {
    Hash tx_hash = tx.hash();
    auto fail = [&](const std::string& reason) {
        throw Error("transaction " + hex_encode(tx_hash) + " rejected: " + reason);
    };
    Account sender = state.account(tx.sender);
    if (sender.nonce != tx.nonce) {
        fail("bad nonce: have " + std::to_string(sender.nonce) + ", tx " + std::to_string(tx.nonce));
    }
    if (sender.balance < tx.fee) fail("insufficient TCH for the fee");

    auto debit_sender = [&](uint64_t extra_tch) {
        if (extra_tch > UINT64_MAX - tx.fee) fail("balance overflow");
        uint64_t total = extra_tch + tx.fee;
        if (sender.balance < total) fail("insufficient TCH balance");
        sender.balance -= total;
        sender.nonce += 1;
        save_acct(state, tx.sender, sender);
    };

    Reader r(tx.defi_data);
    switch (tx.defi_op) {
        case DefiOp::CovInheritCreate: {
            Pubkey ben = r.arr32();
            uint64_t amount = r.u64();
            uint64_t inact = r.u64();
            Id20 vid = derive_id20("TACH.vault.v1", tx_hash.data(), tx_hash.size());
            if (state.covenants.count(vid)) fail("vault id already exists");
            debit_sender(amount);
            Covenant c;
            c.id = vid;
            c.kind = CovenantKind::Inherit;
            c.owner = tx.sender;
            c.balance = amount;
            c.created_height = block_height;
            c.beneficiary = ben;
            c.inactivity_blocks = inact;
            c.last_active_height = block_height;
            state.covenants.emplace(vid, std::move(c));
            return;
        }
        case DefiOp::CovInheritPing: {
            Id20 vid = r.arr20();
            uint64_t dep = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Inherit) fail("inheritance vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.owner != tx.sender) fail("only vault owner can ping");
            if (c.balance > UINT64_MAX - dep) fail("vault balance overflow");
            debit_sender(dep);
            c.balance += dep;
            c.last_active_height = block_height;
            return;
        }
        case DefiOp::CovInheritWithdraw: {
            Id20 vid = r.arr20();
            uint64_t amount = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Inherit) fail("inheritance vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.owner != tx.sender) fail("only vault owner can withdraw");
            if (amount > c.balance) fail("insufficient vault balance");
            debit_sender(0);
            c.balance -= amount;
            c.last_active_height = block_height;
            if (c.balance == 0) c.closed = true;
            credit_tch(state, tx.sender, amount);
            return;
        }
        case DefiOp::CovInheritClaim: {
            Id20 vid = r.arr20();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Inherit) fail("inheritance vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.beneficiary != tx.sender) fail("only beneficiary can claim");
            if (c.last_active_height > UINT64_MAX - c.inactivity_blocks ||
                block_height < c.last_active_height + c.inactivity_blocks) {
                fail("inactivity window has not elapsed yet");
            }
            debit_sender(0);
            uint64_t payout = c.balance;
            c.balance = 0;
            c.closed = true;
            credit_tch(state, tx.sender, payout);
            return;
        }
        case DefiOp::CovClawbackCreate: {
            Pubkey rec = r.arr32();
            uint64_t amount = r.u64();
            uint64_t delay = r.u64();
            Id20 vid = derive_id20("TACH.vault.v1", tx_hash.data(), tx_hash.size());
            if (state.covenants.count(vid)) fail("vault id already exists");
            debit_sender(amount);
            Covenant c;
            c.id = vid;
            c.kind = CovenantKind::Clawback;
            c.owner = tx.sender;
            c.balance = amount;
            c.created_height = block_height;
            c.recovery_address = rec;
            c.delay_blocks = delay;
            state.covenants.emplace(vid, std::move(c));
            return;
        }
        case DefiOp::CovClawbackInitiate: {
            Id20 vid = r.arr20();
            Pubkey dest = r.arr32();
            uint64_t amount = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Clawback) fail("clawback vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.owner != tx.sender) fail("only vault owner can initiate withdrawal");
            if (c.pending_spend) fail("withdrawal already pending");
            if (amount > c.balance) fail("insufficient vault balance");
            if (block_height > UINT64_MAX - c.delay_blocks) fail("unlock height overflow");
            debit_sender(0);
            c.pending_spend = true;
            c.pending_destination = dest;
            c.pending_amount = amount;
            c.pending_unlock_height = block_height + c.delay_blocks;
            return;
        }
        case DefiOp::CovClawbackFinalize: {
            Id20 vid = r.arr20();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Clawback) fail("clawback vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (!c.pending_spend) fail("no pending withdrawal");
            if (block_height < c.pending_unlock_height) fail("clawback delay has not elapsed yet");
            debit_sender(0);
            Pubkey dest = c.pending_destination;
            uint64_t payout = c.pending_amount;
            c.balance -= payout;
            c.pending_spend = false;
            c.pending_destination = {};
            c.pending_amount = 0;
            c.pending_unlock_height = 0;
            if (c.balance == 0) c.closed = true;
            credit_tch(state, dest, payout);
            return;
        }
        case DefiOp::CovClawbackSweep: {
            Id20 vid = r.arr20();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Clawback) fail("clawback vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.recovery_address != tx.sender) fail("only recovery address can clawback");
            debit_sender(0);
            uint64_t payout = c.balance;
            c.balance = 0;
            c.pending_spend = false;
            c.pending_destination = {};
            c.pending_amount = 0;
            c.pending_unlock_height = 0;
            c.closed = true;
            credit_tch(state, c.recovery_address, payout);
            return;
        }
        case DefiOp::CovMultisigCreate: {
            uint64_t amount = r.u64();
            uint8_t threshold = r.u8();
            uint8_t n = r.u8();
            std::vector<Pubkey> signers;
            signers.reserve(n);
            for (uint8_t i = 0; i < n; ++i) signers.push_back(r.arr32());
            Id20 vid = derive_id20("TACH.vault.v1", tx_hash.data(), tx_hash.size());
            if (state.covenants.count(vid)) fail("vault id already exists");
            debit_sender(amount);
            Covenant c;
            c.id = vid;
            c.kind = CovenantKind::Multisig;
            c.owner = tx.sender;
            c.balance = amount;
            c.created_height = block_height;
            c.threshold = threshold;
            c.signers = std::move(signers);
            c.next_proposal_id = 1;
            state.covenants.emplace(vid, std::move(c));
            return;
        }
        case DefiOp::CovMultisigDeposit: {
            Id20 vid = r.arr20();
            uint64_t amount = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Multisig) fail("multisig vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (c.balance > UINT64_MAX - amount) fail("vault balance overflow");
            debit_sender(amount);
            c.balance += amount;
            return;
        }
        case DefiOp::CovMultisigPropose: {
            Id20 vid = r.arr20();
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Multisig) fail("multisig vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (std::find(c.signers.begin(), c.signers.end(), tx.sender) == c.signers.end()) {
                fail("sender is not a multisig signer");
            }
            if (amount > c.balance) fail("insufficient multisig balance");
            // Bound multisig proposal maps so BlockUndo and State::root() stay bounded.
            auto prune_executed = [](Covenant& cov) {
                for (auto pit = cov.proposals.begin(); pit != cov.proposals.end();) {
                    if (pit->second.executed) pit = cov.proposals.erase(pit);
                    else ++pit;
                }
            };
            if (c.proposals.size() >= kMaxMultisigProposalsPerVault) prune_executed(c);
            if (c.proposals.size() >= kMaxMultisigProposalsPerVault)
                fail("too many active multisig proposals for vault");
            size_t total_proposals = 0;
            for (const auto& [cid_k, cov] : state.covenants) {
                (void)cid_k;
                total_proposals += cov.proposals.size();
            }
            if (total_proposals >= kMaxMultisigProposalsGlobal) {
                for (auto& [cid_k, cov] : state.covenants) {
                    (void)cid_k;
                    if (cov.kind == CovenantKind::Multisig) prune_executed(cov);
                }
                total_proposals = 0;
                for (const auto& [cid_k, cov] : state.covenants) {
                    (void)cid_k;
                    total_proposals += cov.proposals.size();
                }
                if (total_proposals >= kMaxMultisigProposalsGlobal)
                    fail("too many active multisig proposals globally");
            }
            debit_sender(0);
            uint64_t pid = c.next_proposal_id++;
            MultisigProposal p;
            p.id = pid;
            p.recipient = recip;
            p.amount = amount;
            p.approvals.insert(tx.sender);
            if (p.approvals.size() >= c.threshold) {
                p.executed = true;
                c.balance -= amount;
                credit_tch(state, recip, amount);
            }
            c.proposals.emplace(pid, std::move(p));
            return;
        }
        case DefiOp::CovMultisigApprove: {
            Id20 vid = r.arr20();
            uint64_t pid = r.u64();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Multisig) fail("multisig vault not found");
            auto& c = it->second;
            if (c.closed) fail("vault is closed");
            if (std::find(c.signers.begin(), c.signers.end(), tx.sender) == c.signers.end()) {
                fail("sender is not a multisig signer");
            }
            auto pit = c.proposals.find(pid);
            if (pit == c.proposals.end()) fail("multisig proposal not found");
            auto& p = pit->second;
            if (p.executed) fail("proposal already executed");
            if (p.approvals.count(tx.sender)) fail("signer already approved this proposal");
            bool will_exec = (p.approvals.size() + 1) >= c.threshold;
            if (will_exec && p.amount > c.balance) fail("insufficient multisig balance");
            debit_sender(0);
            p.approvals.insert(tx.sender);
            if (will_exec) {
                p.executed = true;
                c.balance -= p.amount;
                credit_tch(state, p.recipient, p.amount);
            }
            return;
        }
        case DefiOp::CovHtlcCreate: {
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            Hash hashlock = r.arr32();
            uint64_t timelock = r.u64();
            if (timelock <= block_height) fail("timelock_height must be in the future");
            Id20 vid = derive_id20("TACH.vault.v1", tx_hash.data(), tx_hash.size());
            if (state.covenants.count(vid)) fail("vault id already exists");
            debit_sender(amount);
            Covenant c;
            c.id = vid;
            c.kind = CovenantKind::Htlc;
            c.owner = tx.sender;
            c.balance = amount;
            c.created_height = block_height;
            c.htlc_recipient = recip;
            c.hashlock = hashlock;
            c.timelock_height = timelock;
            state.covenants.emplace(vid, std::move(c));
            return;
        }
        case DefiOp::CovHtlcClaim: {
            Id20 vid = r.arr20();
            uint16_t plen = r.u16();
            auto preimage = r.bytes(plen);
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Htlc) fail("htlc not found");
            auto& c = it->second;
            if (c.closed) fail("htlc already settled");
            if (c.htlc_recipient != tx.sender) fail("only htlc recipient can claim");
            if (sha256(preimage) != c.hashlock) fail("invalid htlc preimage");
            debit_sender(0);
            uint64_t payout = c.balance;
            c.balance = 0;
            c.closed = true;
            credit_tch(state, tx.sender, payout);
            return;
        }
        case DefiOp::CovHtlcRefund: {
            Id20 vid = r.arr20();
            auto it = state.covenants.find(vid);
            if (it == state.covenants.end() || it->second.kind != CovenantKind::Htlc) fail("htlc not found");
            auto& c = it->second;
            if (c.closed) fail("htlc already settled");
            if (c.owner != tx.sender) fail("only htlc sender can refund");
            if (block_height < c.timelock_height) fail("htlc timelock has not expired yet");
            debit_sender(0);
            uint64_t payout = c.balance;
            c.balance = 0;
            c.closed = true;
            credit_tch(state, tx.sender, payout);
            return;
        }
        case DefiOp::TokenCreate: {
            std::string name = r.str();
            std::string symbol = r.str();
            uint8_t decimals = r.u8();
            uint64_t init_sup = r.u64();
            uint64_t max_sup = r.u64();
            bool mintable = r.u8() == 1;
            Id20 ca = derive_id20("TACH.token.v1", tx_hash.data(), tx_hash.size());
            if (state.tokens.count(ca)) fail("token CA already exists");
            if (state.tch_burned > UINT64_MAX - kTokenCreateBurnBase) fail("burned supply overflow");
            debit_sender(kTokenCreateBurnBase);
            state.tch_burned += kTokenCreateBurnBase;
            Token tok;
            tok.ca = ca;
            tok.name = std::move(name);
            tok.symbol = std::move(symbol);
            tok.decimals = decimals;
            tok.creator = tx.sender;
            tok.total_supply = init_sup;
            tok.max_supply = max_sup;
            tok.mintable = mintable;
            tok.created_height = block_height;
            state.tokens.emplace(ca, std::move(tok));
            if (init_sup > 0) set_token_bal(state, ca, tx.sender, init_sup);
            return;
        }
        case DefiOp::TokenTransfer: {
            Id20 ca = r.arr20();
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            if (!state.tokens.count(ca)) fail("token not found");
            uint64_t sbal = state.token_balance(ca, tx.sender);
            if (sbal < amount) fail("insufficient token balance");
            debit_sender(0);
            if (tx.sender != recip) {
                uint64_t rbal = state.token_balance(ca, recip);
                if (rbal > UINT64_MAX - amount) fail("token balance overflow");
                set_token_bal(state, ca, tx.sender, sbal - amount);
                set_token_bal(state, ca, recip, rbal + amount);
            }
            return;
        }
        case DefiOp::TokenMint: {
            Id20 ca = r.arr20();
            Pubkey recip = r.arr32();
            uint64_t amount = r.u64();
            auto it = state.tokens.find(ca);
            if (it == state.tokens.end()) fail("token not found");
            auto& tok = it->second;
            if (!tok.mintable) fail("token is not mintable");
            if (tok.creator != tx.sender) fail("only token creator can mint");
            if (tok.total_supply > UINT64_MAX - amount || tok.total_supply + amount > tok.max_supply) {
                fail("mint exceeds token max_supply");
            }
            uint64_t rbal = state.token_balance(ca, recip);
            if (rbal > UINT64_MAX - amount) fail("token balance overflow");
            debit_sender(0);
            tok.total_supply += amount;
            set_token_bal(state, ca, recip, rbal + amount);
            return;
        }
        case DefiOp::TokenBurn: {
            Id20 ca = r.arr20();
            uint64_t amount = r.u64();
            auto it = state.tokens.find(ca);
            if (it == state.tokens.end()) fail("token not found");
            uint64_t sbal = state.token_balance(ca, tx.sender);
            if (sbal < amount) fail("insufficient token balance");
            debit_sender(0);
            it->second.total_supply -= amount;
            set_token_bal(state, ca, tx.sender, sbal - amount);
            return;
        }
        case DefiOp::DexCreatePool: {
            Id20 ca = r.arr20();
            uint64_t tch_amt = r.u64();
            uint64_t tok_amt = r.u64();
            if (!state.tokens.count(ca)) fail("token not found");
            if (state.dex_pools.count(ca)) fail("dex pool already exists for token");
            uint64_t sbal = state.token_balance(ca, tx.sender);
            if (sbal < tok_amt) fail("insufficient token balance");
            uint64_t init_lp = isqrt_u128(static_cast<u128>(tch_amt) * static_cast<u128>(tok_amt));
            if (init_lp <= kDexMinLiquidity) fail("initial liquidity below minimum");
            debit_sender(tch_amt);
            set_token_bal(state, ca, tx.sender, sbal - tok_amt);
            Id20 pid = derive_id20("TACH.pool.v1", ca.data(), ca.size());
            DexPool pool;
            pool.pool_id = pid;
            pool.token_ca = ca;
            pool.tch_reserve = tch_amt;
            pool.token_reserve = tok_amt;
            pool.total_lp_shares = init_lp;
            pool.created_height = block_height;
            state.dex_pools.emplace(ca, pool);
            set_lp_bal(state, pid, tx.sender, init_lp - kDexMinLiquidity);
            return;
        }
        case DefiOp::DexAddLiquidity: {
            Id20 ca = r.arr20();
            uint64_t tch_amt = r.u64();
            uint64_t tok_amt = r.u64();
            uint64_t min_lp = r.u64();
            auto it = state.dex_pools.find(ca);
            if (it == state.dex_pools.end()) fail("dex pool not found");
            auto& pool = it->second;
            if (pool.tch_reserve == 0 || pool.token_reserve == 0 || pool.total_lp_shares == 0)
                fail("pool has zero reserves");
            u128 lp_tch = (static_cast<u128>(tch_amt) * pool.total_lp_shares) / pool.tch_reserve;
            u128 lp_tok = (static_cast<u128>(tok_amt) * pool.total_lp_shares) / pool.token_reserve;
            u128 lp_128 = std::min(lp_tch, lp_tok);
            if (lp_128 == 0 || lp_128 > UINT64_MAX) fail("insufficient liquidity minted");
            uint64_t lp_minted = static_cast<uint64_t>(lp_128);
            if (lp_minted < min_lp) fail("slippage: lp shares below min_lp_shares");
            if (pool.total_lp_shares > UINT64_MAX - lp_minted) fail("lp supply overflow");
            // Ceil-round exact required deposits so existing LPs are never diluted.
            uint64_t tch_used = static_cast<uint64_t>(
                (static_cast<u128>(lp_minted) * pool.tch_reserve + pool.total_lp_shares - 1) / pool.total_lp_shares);
            uint64_t tok_used = static_cast<uint64_t>(
                (static_cast<u128>(lp_minted) * pool.token_reserve + pool.total_lp_shares - 1) / pool.total_lp_shares);
            if (tch_used > tch_amt || tok_used > tok_amt) fail("liquidity ratio overflow");
            if (pool.tch_reserve > UINT64_MAX - tch_used || pool.token_reserve > UINT64_MAX - tok_used) {
                fail("pool reserve overflow");
            }
            uint64_t sbal = state.token_balance(ca, tx.sender);
            if (sbal < tok_used) fail("insufficient token balance");
            uint64_t cur_lp = state.lp_balance(pool.pool_id, tx.sender);
            if (cur_lp > UINT64_MAX - lp_minted) fail("lp balance overflow");
            debit_sender(tch_used);
            set_token_bal(state, ca, tx.sender, sbal - tok_used);
            pool.tch_reserve += tch_used;
            pool.token_reserve += tok_used;
            pool.total_lp_shares += lp_minted;
            set_lp_bal(state, pool.pool_id, tx.sender, cur_lp + lp_minted);
            return;
        }
        case DefiOp::DexRemoveLiquidity: {
            Id20 ca = r.arr20();
            uint64_t lp_shares = r.u64();
            uint64_t min_tch = r.u64();
            uint64_t min_tok = r.u64();
            auto it = state.dex_pools.find(ca);
            if (it == state.dex_pools.end()) fail("dex pool not found");
            auto& pool = it->second;
            uint64_t cur_lp = state.lp_balance(pool.pool_id, tx.sender);
            if (cur_lp < lp_shares) fail("insufficient lp shares");
            uint64_t tch_out = static_cast<uint64_t>((static_cast<u128>(lp_shares) * pool.tch_reserve) / pool.total_lp_shares);
            uint64_t tok_out = static_cast<uint64_t>((static_cast<u128>(lp_shares) * pool.token_reserve) / pool.total_lp_shares);
            if (tch_out < min_tch) fail("slippage: tch_out below min_tch_out");
            if (tok_out < min_tok) fail("slippage: token_out below min_token_out");
            if (tch_out == 0 && tok_out == 0) fail("zero liquidity output");
            uint64_t sbal = state.token_balance(ca, tx.sender);
            if (sbal > UINT64_MAX - tok_out) fail("token balance overflow");
            debit_sender(0);
            pool.tch_reserve -= tch_out;
            pool.token_reserve -= tok_out;
            pool.total_lp_shares -= lp_shares;
            set_lp_bal(state, pool.pool_id, tx.sender, cur_lp - lp_shares);
            credit_tch(state, tx.sender, tch_out);
            set_token_bal(state, ca, tx.sender, sbal + tok_out);
            return;
        }
        case DefiOp::DexSwap: {
            Id20 ca = r.arr20();
            uint8_t dir = r.u8();
            uint64_t amt_in = r.u64();
            uint64_t min_out = r.u64();
            auto it = state.dex_pools.find(ca);
            if (it == state.dex_pools.end()) fail("dex pool not found");
            auto& pool = it->second;
            if (dir == 0) {
                // TCH -> Token
                DexSwapQuote q;
                try {
                    q = compute_swap_quote(pool.tch_reserve, pool.token_reserve, amt_in);
                } catch (const Error& e) {
                    fail(e.what());
                }
                if (q.amount_out < min_out) fail("slippage: amount_out below min_amount_out");
                uint64_t sbal = state.token_balance(ca, tx.sender);
                if (sbal > UINT64_MAX - q.amount_out) fail("token balance overflow");
                debit_sender(amt_in);
                pool.tch_reserve = q.new_reserve_in;
                pool.token_reserve = q.new_reserve_out;
                set_token_bal(state, ca, tx.sender, sbal + q.amount_out);
            } else {
                // Token -> TCH
                uint64_t sbal = state.token_balance(ca, tx.sender);
                if (sbal < amt_in) fail("insufficient token balance");
                DexSwapQuote q;
                try {
                    q = compute_swap_quote(pool.token_reserve, pool.tch_reserve, amt_in);
                } catch (const Error& e) {
                    fail(e.what());
                }
                if (q.amount_out < min_out) fail("slippage: amount_out below min_amount_out");
                debit_sender(0);
                set_token_bal(state, ca, tx.sender, sbal - amt_in);
                pool.token_reserve = q.new_reserve_in;
                pool.tch_reserve = q.new_reserve_out;
                credit_tch(state, tx.sender, q.amount_out);
            }
            return;
        }
        default:
            fail("unknown defi op");
    }
}

}  // namespace

Hash account_leaf(const Pubkey& addr, uint64_t balance, uint64_t xsat, uint64_t nonce) {
    uint8_t buf[12 + 32 + 24];
    std::memcpy(buf, "TACH.leaf.v2", 12);
    std::memcpy(buf + 12, addr.data(), 32);
    auto put64 = [&](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) buf[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    put64(44, balance);
    put64(52, xsat);
    put64(60, nonce);
    return sha256(buf, sizeof(buf));
}

Hash deposits_leaf(const std::set<Hash>& deposits, uint64_t tch_minted) {
    std::vector<uint8_t> buf;
    buf.reserve(16 + 16 + deposits.size() * 32);
    const char prefix[] = "TACH.deposits.v2";
    buf.insert(buf.end(), prefix, prefix + 16);
    append_u64(buf, tch_minted);
    append_u64(buf, deposits.size());
    for (const auto& d : deposits) buf.insert(buf.end(), d.begin(), d.end());
    Hash inner = sha256(buf);
    uint8_t leaf[15 + 32 + 32];
    std::memcpy(leaf, "TACH.sysleaf.v1", 15);
    std::memcpy(leaf + 15, kSystemDepositsKey.data(), 32);
    std::memcpy(leaf + 47, inner.data(), 32);
    return sha256(leaf, sizeof(leaf));
}


Hash defi_leaf(const State& state) {
    std::vector<uint8_t> buf;
    const char prefix[] = "TACH.defi.v1";
    buf.insert(buf.end(), prefix, prefix + 12);
    append_u64(buf, state.tch_burned);
    append_u64(buf, state.covenants.size());
    for (const auto& [id, c] : state.covenants) {
        buf.insert(buf.end(), id.begin(), id.end());
        buf.push_back(static_cast<uint8_t>(c.kind));
        buf.insert(buf.end(), c.owner.begin(), c.owner.end());
        append_u64(buf, c.balance);
        append_u64(buf, c.created_height);
        buf.push_back(c.closed ? 1 : 0);
        buf.insert(buf.end(), c.beneficiary.begin(), c.beneficiary.end());
        append_u64(buf, c.inactivity_blocks);
        append_u64(buf, c.last_active_height);
        buf.insert(buf.end(), c.recovery_address.begin(), c.recovery_address.end());
        append_u64(buf, c.delay_blocks);
        buf.push_back(c.pending_spend ? 1 : 0);
        buf.insert(buf.end(), c.pending_destination.begin(), c.pending_destination.end());
        append_u64(buf, c.pending_amount);
        append_u64(buf, c.pending_unlock_height);
        buf.push_back(c.threshold);
        append_u16(buf, static_cast<uint16_t>(c.signers.size()));
        for (const auto& s : c.signers) buf.insert(buf.end(), s.begin(), s.end());
        append_u64(buf, c.next_proposal_id);
        append_u64(buf, c.proposals.size());
        for (const auto& [pid, p] : c.proposals) {
            append_u64(buf, pid);
            buf.insert(buf.end(), p.recipient.begin(), p.recipient.end());
            append_u64(buf, p.amount);
            buf.push_back(p.executed ? 1 : 0);
            append_u16(buf, static_cast<uint16_t>(p.approvals.size()));
            for (const auto& a : p.approvals) buf.insert(buf.end(), a.begin(), a.end());
        }
        buf.insert(buf.end(), c.htlc_recipient.begin(), c.htlc_recipient.end());
        buf.insert(buf.end(), c.hashlock.begin(), c.hashlock.end());
        append_u64(buf, c.timelock_height);
    }
    append_u64(buf, state.tokens.size());
    for (const auto& [ca, t] : state.tokens) {
        buf.insert(buf.end(), ca.begin(), ca.end());
        append_str(buf, t.name);
        append_str(buf, t.symbol);
        buf.push_back(t.decimals);
        buf.insert(buf.end(), t.creator.begin(), t.creator.end());
        append_u64(buf, t.total_supply);
        append_u64(buf, t.max_supply);
        buf.push_back(t.mintable ? 1 : 0);
        append_u64(buf, t.created_height);
    }
    append_u64(buf, state.token_balances.size());
    for (const auto& [k, bal] : state.token_balances) {
        buf.insert(buf.end(), k.first.begin(), k.first.end());
        buf.insert(buf.end(), k.second.begin(), k.second.end());
        append_u64(buf, bal);
    }
    append_u64(buf, state.dex_pools.size());
    for (const auto& [ca, p] : state.dex_pools) {
        buf.insert(buf.end(), p.pool_id.begin(), p.pool_id.end());
        buf.insert(buf.end(), ca.begin(), ca.end());
        append_u64(buf, p.tch_reserve);
        append_u64(buf, p.token_reserve);
        append_u64(buf, p.total_lp_shares);
        append_u64(buf, p.created_height);
    }
    append_u64(buf, state.lp_balances.size());
    for (const auto& [k, bal] : state.lp_balances) {
        buf.insert(buf.end(), k.first.begin(), k.first.end());
        buf.insert(buf.end(), k.second.begin(), k.second.end());
        append_u64(buf, bal);
    }
    Hash inner = sha256(buf);
    uint8_t leaf[15 + 32 + 32];
    std::memcpy(leaf, "TACH.sysleaf.v1", 15);
    std::memcpy(leaf + 15, kSystemDefiKey.data(), 32);
    std::memcpy(leaf + 47, inner.data(), 32);
    return sha256(leaf, sizeof(leaf));
}

Hash stark_leaf(const State& state) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', 's', 't', '.', 'v', '1'};
    append_u64(buf, state.shielded_escrow);
    append_u64(buf, state.shielded_tree.root());
    append_u64(buf, state.shielded_tree.next_index());
    append_u64(buf, state.rollups.size());
    for (const auto& [id, r] : state.rollups) {
        buf.insert(buf.end(), id.begin(), id.end());
        buf.insert(buf.end(), r.operator_pk.begin(), r.operator_pk.end());
        buf.insert(buf.end(), r.state_root.begin(), r.state_root.end());
        buf.insert(buf.end(), r.vk.begin(), r.vk.end());
        buf.insert(buf.end(), r.da_commitment.begin(), r.da_commitment.end());
        append_u64(buf, r.authority);
        append_u64(buf, r.escrow);
        append_u64(buf, r.batches);
        append_u64(buf, r.last_tx_count);
        append_u64(buf, r.created_height);
    }
    append_u64(buf, state.shielded_nullifiers.size());
    for (uint64_t n : state.shielded_nullifiers) append_u64(buf, n);
    append_u64(buf, state.shielded_roots.size());
    for (uint64_t r : state.shielded_roots) append_u64(buf, r);
    for (uint64_t leaf : state.shielded_tree.leaves()) append_u64(buf, leaf);
    if (!state.rollup_nullifiers.empty()) {
        append_u64(buf, state.rollup_nullifiers.size());
        for (const auto& [rid, nul] : state.rollup_nullifiers) {
            buf.insert(buf.end(), rid.begin(), rid.end());
            append_u64(buf, nul);
        }
    }
    Hash inner = sha256(buf);
    uint8_t leaf[15 + 32 + 32];
    std::memcpy(leaf, "TACH.sysleaf.v1", 15);
    std::memcpy(leaf + 15, kSystemStarkKey.data(), 32);
    std::memcpy(leaf + 47, inner.data(), 32);
    return sha256(leaf, sizeof(leaf));
}

bool MerkleProof::verify() const {
    // The synthetic deposits key is not an account. Its leaf is the deposit
    // commitment already stored in `leaf`; the sibling path binds that leaf
    // to the root. An empty user account is the default empty leaf.
    Hash expected = (address == kSystemDepositsKey || address == kSystemDefiKey || address == kSystemStarkKey) ? leaf
                    : (balance == 0 && xsat == 0 && nonce == 0) ? defaults()[kDepth]
                                                               : account_leaf(address, balance, xsat, nonce);
    if (leaf != expected) return false;
    Hash node = leaf;
    for (int depth = static_cast<int>(kDepth) - 1; depth >= 0; --depth) {
        node = bit_at(address, static_cast<size_t>(depth)) ? hash_node(siblings[depth], node)
                                                           : hash_node(node, siblings[depth]);
    }
    return node == root;
}

State State::apply_genesis(const std::vector<std::pair<Pubkey, uint64_t>>& allocations) {
    State state;
    for (const auto& [addr, amount] : allocations) {
        auto& acct = state.accounts[addr];
        acct.balance += amount;
        state.tch_minted += amount;
    }
    return state;
}
Account State::account(const Pubkey& addr) const {
    auto it = accounts.find(addr);
    return it == accounts.end() ? Account{} : it->second;
}
bool State::has_defi_state() const {
    return tch_burned != 0 || !covenants.empty() || !tokens.empty() || !token_balances.empty() ||
           !dex_pools.empty() || !lp_balances.empty();
}
bool State::has_stark_state() const {
    return !rollups.empty() || !rollup_nullifiers.empty() || shielded_escrow != 0 ||
           shielded_tree.next_index() != 0 || !shielded_nullifiers.empty();
}
uint64_t State::rollup_escrow_total() const {
    uint64_t sum = 0;
    for (const auto& [id, r] : rollups) {
        (void)id;
        if (sum > UINT64_MAX - r.escrow) throw Error("rollup escrow overflow");
        sum += r.escrow;
    }
    return sum;
}
uint64_t State::token_balance(const Id20& token_ca, const Pubkey& owner) const {
    auto it = token_balances.find({token_ca, owner});
    return it == token_balances.end() ? 0 : it->second;
}
uint64_t State::lp_balance(const Id20& pool_id, const Pubkey& owner) const {
    auto it = lp_balances.find({pool_id, owner});
    return it == lp_balances.end() ? 0 : it->second;
}
DexSwapQuote State::quote_dex_swap(const Id20& token_ca, uint8_t direction, uint64_t amount_in) const {
    auto it = dex_pools.find(token_ca);
    if (it == dex_pools.end()) throw Error("dex pool not found");
    if (direction == 0) return compute_swap_quote(it->second.tch_reserve, it->second.token_reserve, amount_in);
    if (direction == 1) return compute_swap_quote(it->second.token_reserve, it->second.tch_reserve, amount_in);
    throw Error("invalid swap direction");
}
std::map<Pubkey, Hash> State::leaves() const {
    std::map<Pubkey, Hash> leaves;
    for (const auto& [addr, acct] : accounts) {
        if (acct.empty()) continue;
        leaves.emplace(addr, account_leaf(addr, acct.balance, acct.xsat, acct.nonce));
    }
    leaves.emplace(kSystemDepositsKey, deposits_leaf(deposits, tch_minted));
    if (has_defi_state()) {
        leaves.emplace(kSystemDefiKey, defi_leaf(*this));
    }
    if (has_stark_state()) {
        leaves.emplace(kSystemStarkKey, stark_leaf(*this));
    }
    return leaves;
}
Hash State::root() const {
    auto ls = leaves();
    if (root_memo_ok_ && ls == root_leaves_) return root_memo_;
    std::vector<Pubkey> keys;
    std::vector<Hash> vals;
    keys.reserve(ls.size());
    vals.reserve(ls.size());
    for (const auto& [k, v] : ls) {
        keys.push_back(k);
        vals.push_back(v);
    }
    std::array<Hash, kDepth> siblings{};
    Hash out = walk(keys, vals, kSystemDepositsKey, false, siblings);
    root_leaves_ = std::move(ls);
    root_memo_ = out;
    root_memo_ok_ = true;
    return out;
}
MerkleProof State::prove(const Pubkey& addr) const {
    auto ls = leaves();
    std::vector<Pubkey> keys;
    std::vector<Hash> vals;
    for (const auto& [k, v] : ls) {
        keys.push_back(k);
        vals.push_back(v);
    }
    MerkleProof proof;
    proof.address = addr;
    Account acct = account(addr);
    proof.balance = acct.balance;
    proof.xsat = acct.xsat;
    proof.nonce = acct.nonce;
    proof.root = walk(keys, vals, addr, true, proof.siblings);
    auto it = ls.find(addr);
    proof.leaf = it == ls.end() ? defaults()[kDepth] : it->second;
    return proof;
}

bool should_seal(uint64_t blocks, uint64_t txs, uint64_t elapsed_ms, const BatchPolicy& policy) {
    if (blocks == 0 || txs == 0) return false;
    return blocks >= policy.max_blocks || txs >= policy.max_txs || elapsed_ms >= policy.max_interval_ms;
}

void apply_stark_inplace(State& state, const Transaction& tx, uint64_t block_height, bool rules_v3) {
    Hash tx_hash = tx.hash();
    auto fail = [&](const std::string& reason) {
        throw Error("transaction " + hex_encode(tx_hash) + " rejected: " + reason);
    };
    Account sender = state.account(tx.sender);
    if (sender.nonce != tx.nonce) fail("bad nonce: have " + std::to_string(sender.nonce) + ", tx " + std::to_string(tx.nonce));
    if (sender.balance < tx.fee) fail("insufficient TCH for the fee");
    Reader r(tx.stark_data);
    auto debit_fee = [&]() {
        sender.balance -= tx.fee;
        sender.nonce += 1;
    };
    auto save_sender = [&]() {
        if (sender.empty()) state.accounts.erase(tx.sender);
        else state.accounts[tx.sender] = sender;
    };
    auto read_proof = [&]() {
        uint32_t n = r.u32();
        if (n > kMaxStarkProofBytes) fail("stark proof too large");
        return r.bytes(n);
    };
    auto verify_or_fail = [&](AirKind air, const std::vector<uint64_t>& pub, const std::vector<uint8_t>& proof) {
        std::string err;
        if (!stark_verify(air, pub, proof, &err)) fail(err.empty() ? "stark proof rejected" : err);
    };

    switch (tx.stark_op) {
        case StarkOp::RollupRegister: {
            Hash root = r.arr32();
            uint64_t authority = r.u64();
            if (!r.done()) fail("trailing register bytes");
            Id20 id = derive_id20("TACH.rollup.v1", tx_hash.data(), tx_hash.size());
            if (state.rollups.count(id)) fail("rollup id already exists");
            debit_fee();
            save_sender();
            RollupInstance inst;
            inst.id = id;
            inst.operator_pk = tx.sender;
            inst.state_root = root;
            inst.vk = stark_vk_commitment(AirKind::RollupBatch);
            inst.authority = goldilocks_reduce(authority);
            inst.created_height = block_height;
            state.rollups.emplace(id, inst);
            break;
        }
        case StarkOp::RollupBatch: {
            Id20 id = r.arr20();
            Hash old_root = r.arr32();
            Hash new_root = r.arr32();
            Hash da = r.arr32();
            uint64_t tx_count = r.u64();
            auto proof = read_proof();
            if (!r.done()) fail("trailing batch bytes");
            auto it = state.rollups.find(id);
            if (it == state.rollups.end()) fail("rollup not found");
            if (it->second.operator_pk != tx.sender) fail("only the rollup operator can submit a batch");
            if (it->second.state_root != old_root) fail("rollup old root mismatch");
            auto pub = rules_v3 ? rollup_batch_public_inputs_v2(old_root, new_root, da, tx_count, id)
                                : rollup_batch_public_inputs(hash_to_field(old_root), hash_to_field(new_root), hash_to_field(da),
                                                             tx_count);
            verify_or_fail(AirKind::RollupBatch, pub, proof);
            debit_fee();
            save_sender();
            it->second.state_root = new_root;
            it->second.da_commitment = da;
            it->second.last_tx_count = tx_count;
            it->second.batches += 1;
            break;
        }
        case StarkOp::RollupDeposit: {
            Id20 id = r.arr20();
            uint64_t amount = r.u64();
            if (!r.done()) fail("trailing deposit bytes");
            if (amount == 0) fail("deposit amount is zero");
            auto it = state.rollups.find(id);
            if (it == state.rollups.end()) fail("rollup not found");
            if (amount > UINT64_MAX - tx.fee) fail("balance overflow");
            if (sender.balance < amount + tx.fee) fail("insufficient TCH balance");
            if (it->second.escrow > UINT64_MAX - amount) fail("rollup escrow overflow");
            sender.balance -= amount;
            debit_fee();
            save_sender();
            it->second.escrow += amount;
            break;
        }
        case StarkOp::RollupWithdraw: {
            Id20 id = r.arr20();
            uint64_t amount = r.u64();
            uint64_t nullifier = r.u64();
            auto proof = read_proof();
            if (!r.done()) fail("trailing withdraw bytes");
            if (amount == 0) fail("withdraw amount is zero");
            if (nullifier >= kGoldilocksModulus) fail("non-canonical rollup withdrawal nullifier");
            auto it = state.rollups.find(id);
            if (it == state.rollups.end()) fail("rollup not found");
            if (state.rollup_nullifiers.count({id, nullifier})) fail("rollup withdrawal nullifier already spent");
            if (it->second.escrow < amount) fail("withdraw exceeds rollup escrow");
            auto pub = rules_v3 ? rollup_withdraw_public_inputs_v2(it->second.state_root, tx.receiver, amount,
                                                                   it->second.authority, nullifier, id)
                                : rollup_withdraw_public_inputs(hash_to_field(it->second.state_root), hash_to_field(tx.receiver),
                                                                amount, it->second.authority, nullifier);
            verify_or_fail(AirKind::RollupWithdraw, pub, proof);
            debit_fee();
            state.rollup_nullifiers.emplace(id, nullifier);
            it->second.escrow -= amount;
            if (tx.receiver == tx.sender) {
                if (sender.balance > UINT64_MAX - amount) fail("balance overflow");
                sender.balance += amount;
                save_sender();
            } else {
                save_sender();
                Account recv = state.account(tx.receiver);
                if (recv.balance > UINT64_MAX - amount) fail("balance overflow");
                recv.balance += amount;
                state.accounts[tx.receiver] = recv;
            }
            break;
        }
        case StarkOp::Shield: {
            uint64_t amount = r.u64();
            uint64_t owner_hash = r.u64();
            uint64_t blinding = r.u64();
            std::optional<uint64_t> expected_commitment;
            if (!r.done()) expected_commitment = r.u64();
            if (!r.done()) fail("trailing shield bytes");
            if (amount == 0) fail("shield amount is zero");
            if (amount > ((1ULL << 60) - 1)) fail("shield amount exceeds 60-bit range");
            if (owner_hash >= kGoldilocksModulus || blinding >= kGoldilocksModulus)
                fail("non-canonical shield note preimage");
            uint64_t commitment = note_commitment(owner_hash, amount, blinding);
            if (expected_commitment && *expected_commitment != commitment)
                fail("shield commitment does not match deposited amount");
            if (state.shielded_tree.next_index() >= (1u << kShieldedTreeDepth))
                fail("shielded tree is full");
            if (amount > UINT64_MAX - tx.fee) fail("balance overflow");
            if (sender.balance < amount + tx.fee) fail("insufficient TCH balance");
            if (state.shielded_escrow > UINT64_MAX - amount) fail("shielded escrow overflow");
            sender.balance -= amount;
            debit_fee();
            save_sender();
            if (state.shielded_roots.empty()) state.shielded_roots.insert(state.shielded_tree.root());
            state.shielded_tree.append(commitment);
            state.shielded_roots.insert(state.shielded_tree.root());
            state.shielded_escrow += amount;
            break;
        }
        case StarkOp::ShieldedTransfer: {
            uint64_t root = r.u64();
            uint64_t nul = r.u64();
            uint64_t c0 = r.u64();
            uint64_t c1 = r.u64();
            auto proof = read_proof();
            if (!r.done()) fail("trailing transfer bytes");
            if (!state.shielded_roots.count(root)) fail("unknown shielded commitment root");
            if (state.shielded_nullifiers.count(nul)) fail("shielded nullifier already spent");
            if (state.shielded_tree.next_index() + 2 > (1u << kShieldedTreeDepth))
                fail("shielded tree is full");
            uint64_t domain = shielded_domain_tag(tx.chain_id, false);
            auto pub = rules_v3 ? shielded_spend_public_inputs_v2(root, nul, c0, c1, 0, 0, Hash{}, domain)
                                : shielded_spend_public_inputs(root, nul, c0, c1, 0, 0, 0, domain);
            verify_or_fail(AirKind::ShieldedSpend, pub, proof);
            debit_fee();
            save_sender();
            state.shielded_nullifiers.insert(nul);
            state.shielded_tree.append(c0);
            state.shielded_roots.insert(state.shielded_tree.root());
            state.shielded_tree.append(c1);
            state.shielded_roots.insert(state.shielded_tree.root());
            break;
        }
        case StarkOp::Unshield: {
            uint64_t root = r.u64();
            uint64_t nul = r.u64();
            uint64_t amount = r.u64();
            auto proof = read_proof();
            if (!r.done()) fail("trailing unshield bytes");
            if (amount == 0) fail("unshield amount is zero");
            if (!state.shielded_roots.count(root)) fail("unknown shielded commitment root");
            if (state.shielded_nullifiers.count(nul)) fail("shielded nullifier already spent");
            if (state.shielded_escrow < amount) fail("unshield exceeds shielded escrow");
            uint64_t c0 = 0, c1 = 0;
            StarkProof parsed = stark_proof_from_bytes(proof);
            uint64_t expected_domain = shielded_domain_tag(tx.chain_id, true);
            if (rules_v3) {
                if (parsed.public_inputs.size() != kShieldedSpendPublicInputsV2) fail("unshield proof public inputs");
                if (parsed.public_inputs[0] != kStarkPublicInputRuleV2) fail("unshield public input rule version");
                if (parsed.public_inputs[1] != root || parsed.public_inputs[2] != nul) fail("unshield public input mismatch");
                if (parsed.public_inputs[5] != 0 || parsed.public_inputs[6] != goldilocks_reduce(amount))
                    fail("unshield amount mismatch");
                uint64_t recv_limbs[4];
                hash_to_limbs(tx.receiver, recv_limbs);
                for (int i = 0; i < 4; ++i) {
                    if (parsed.public_inputs[7 + i] != recv_limbs[i]) fail("unshield receiver binding mismatch");
                }
                if (parsed.public_inputs[11] != expected_domain) fail("unshield domain tag mismatch");
                c0 = parsed.public_inputs[3];
                c1 = parsed.public_inputs[4];
            } else {
                if (parsed.public_inputs.size() != 8) fail("unshield proof public inputs");
                if (parsed.public_inputs[0] != root || parsed.public_inputs[1] != nul) fail("unshield public input mismatch");
                if (parsed.public_inputs[4] != 0 || parsed.public_inputs[5] != goldilocks_reduce(amount))
                    fail("unshield amount mismatch");
                uint64_t expected_recv = hash_to_field(tx.receiver);
                if (parsed.public_inputs[6] != expected_recv) fail("unshield receiver binding mismatch");
                if (parsed.public_inputs[7] != expected_domain) fail("unshield domain tag mismatch");
                c0 = parsed.public_inputs[2];
                c1 = parsed.public_inputs[3];
            }
            uint64_t needed_leaves = (c0 != 0 ? 1u : 0u) + (c1 != 0 ? 1u : 0u);
            if (state.shielded_tree.next_index() + needed_leaves > (1u << kShieldedTreeDepth))
                fail("shielded tree is full");
            verify_or_fail(AirKind::ShieldedSpend, parsed.public_inputs, proof);
            debit_fee();
            state.shielded_nullifiers.insert(nul);
            state.shielded_escrow -= amount;
            if (c0 != 0) {
                state.shielded_tree.append(c0);
                state.shielded_roots.insert(state.shielded_tree.root());
            }
            if (c1 != 0) {
                state.shielded_tree.append(c1);
                state.shielded_roots.insert(state.shielded_tree.root());
            }
            if (tx.receiver == tx.sender) {
                if (sender.balance > UINT64_MAX - amount) fail("balance overflow");
                sender.balance += amount;
                save_sender();
            } else {
                save_sender();
                Account recv = state.account(tx.receiver);
                if (recv.balance > UINT64_MAX - amount) fail("balance overflow");
                recv.balance += amount;
                state.accounts[tx.receiver] = recv;
            }
            break;
        }
        default:
            fail("unknown stark op");
    }
}

namespace {

void static_check_header(const Transaction& tx, const std::string& chain_id, bool pq_active, bool defi_active,
                         bool stark_active) {
    if (tx.chain_id != chain_id) throw Error("wrong chain");
    if (!pq_active && tx.is_pq()) throw Error("post-quantum transactions are not active yet");
    if (!defi_active && tx.is_defi()) throw Error("native covenants, tokens, and DEX are not active yet");
    if (!stark_active && tx.is_stark()) throw Error("phase 3 stark transactions are not active yet");
    if (is_system_key(tx.sender) || is_system_key(tx.receiver)) throw Error("system key is not an account");
}

void static_check_signature(const Transaction& tx, bool rules_v3) {
    try {
        tx.verify_signature(rules_v3);
    } catch (const Error& e) {
        if (std::string(e.what()) == "bad signature") throw Error("bad signature");
        throw;
    }
}

void static_check_locks_and_kind(const Transaction& tx, uint64_t min_fee, const Pubkey& federation) {
    if (tx.locks.empty() || tx.locks.size() > 8) throw Error("lock set size");
    for (size_t i = 1; i < tx.locks.size(); ++i) {
        if (tx.locks[i - 1] >= tx.locks[i]) throw Error("locks must be strictly sorted");
    }
    for (const auto& required : tx.required_locks()) {
        if (std::find(tx.locks.begin(), tx.locks.end(), required) == tx.locks.end()) {
            throw Error("declared locks are missing an account the transaction writes");
        }
    }
    if (tx.kind == TxKind::Transfer) {
        if (tx.fee < min_fee) throw Error("fee below minimum");
        if (tx.btc_txid || !tx.btc_address.empty()) throw Error("transfer carries settlement-chain fields");
    } else if (tx.kind == TxKind::Withdraw) {
        if (tx.fee < min_fee) throw Error("fee below minimum");
        if (tx.amount == 0) throw Error("withdraw amount is zero");
        if (tx.btc_address.size() < 10 || tx.btc_address.size() > 128) throw Error("bad settlement address");
        if (tx.receiver != tx.sender) throw Error("withdraw receiver must be the sender");
    } else if (tx.kind == TxKind::Deposit) {
        if (tx.sender != federation) throw Error("deposit is not signed by the federation key");
        if (tx.fee != 0) throw Error("deposit fee must be zero");
        if (!tx.btc_txid) throw Error("deposit missing settlement txid");
        if (tx.amount == 0) throw Error("deposit amount is zero");
    } else if (tx.kind == TxKind::Defi) {
        if (tx.fee < min_fee) throw Error("fee below minimum");
        static_check_defi_payload(tx);
    } else if (tx.kind == TxKind::Stark) {
        if (tx.fee < min_fee) throw Error("fee below minimum");
        if (!is_valid_stark_op(static_cast<uint8_t>(tx.stark_op))) throw Error("unknown stark op");
        if (tx.stark_data.size() > kMaxStarkDataBytes) throw Error("stark payload too large");
    } else {
        throw Error("unknown tx kind");
    }
}

uint64_t add_debit(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) throw Error("balance overflow");
    return a + b;
}

std::vector<uint8_t> read_stark_proof_bytes(Reader& r) {
    uint32_t n = r.u32();
    if (n > kMaxStarkProofBytes) throw Error("stark proof too large");
    return r.bytes(n);
}

std::vector<uint8_t> read_stark_proof_bytes_admit(Reader& r, size_t max_proof_bytes) {
    uint32_t n = r.u32();
    const size_t cap = max_proof_bytes == 0 ? kMaxStarkProofBytes : std::min(max_proof_bytes, kMaxStarkProofBytes);
    if (n > kMaxStarkProofBytes) throw Error("stark proof too large");
    if (n > cap) throw Error("stark proof exceeds mempool size limit");
    return r.bytes(n);
}

[[noreturn]] void stark_bind_fail(const std::string& detail) {
    throw Error("stark proof does not bind the transition: " + detail);
}

void require_bound_public_inputs(const StarkProof& parsed, AirKind air, const std::vector<uint64_t>& expected,
                                 bool rules_v3) {
    if (parsed.air != air) throw Error("stark proof rejected");
    if (parsed.public_inputs == expected) return;
    if (rules_v3 && !stark_public_inputs_are_v2(air, parsed.public_inputs)) {
        stark_bind_fail("stark hash limb truncated");
    }
    if (parsed.public_inputs.size() != expected.size()) {
        stark_bind_fail("stark public inputs missing or altered");
    }
    if (rules_v3 && air == AirKind::RollupBatch && parsed.public_inputs.size() == kRollupBatchPublicInputsV2 &&
        expected.size() == kRollupBatchPublicInputsV2) {
        for (size_t i = 14; i < 17; ++i) {
            if (parsed.public_inputs[i] != expected[i]) stark_bind_fail("stark rollup_id mismatch");
        }
    }
    if (rules_v3 && air == AirKind::RollupWithdraw && parsed.public_inputs.size() == kRollupWithdrawPublicInputsV2 &&
        expected.size() == kRollupWithdrawPublicInputsV2) {
        for (size_t i = 12; i < 15; ++i) {
            if (parsed.public_inputs[i] != expected[i]) stark_bind_fail("stark rollup_id mismatch");
        }
    }
    stark_bind_fail("stark public inputs missing or altered");
}

void verify_stark_or_throw(AirKind air, const std::vector<uint64_t>& pub, const std::vector<uint8_t>& proof) {
    std::string err;
    if (!stark_verify(air, pub, proof, &err)) throw Error(err.empty() ? "stark proof rejected" : err);
}

}  // namespace

void static_check(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation,
                  bool pq_active, bool defi_active, bool stark_active, bool rules_v3) {
    // Consensus order is unchanged: signature still runs before lock-set and fee checks.
    static_check_header(tx, chain_id, pq_active, defi_active, stark_active);
    static_check_signature(tx, rules_v3);
    static_check_locks_and_kind(tx, min_fee, federation);
}

void static_check_cheap(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation,
                        bool pq_active, bool defi_active, bool stark_active) {
    static_check_header(tx, chain_id, pq_active, defi_active, stark_active);
    static_check_locks_and_kind(tx, min_fee, federation);
}

uint64_t tx_xsat_debit(const Transaction& tx) {
    if (tx.kind == TxKind::Transfer && tx.asset == kAssetXsat) return tx.amount;
    if (tx.kind == TxKind::Withdraw) return tx.amount;
    return 0;
}

uint64_t tx_tch_debit(const Transaction& tx) {
    if (tx.kind == TxKind::Deposit) return 0;
    if (tx.kind == TxKind::Transfer) {
        if (tx.asset == kAssetXsat || tx.sender == tx.receiver) return tx.fee;
        return add_debit(tx.amount, tx.fee);
    }
    if (tx.kind == TxKind::Withdraw) return tx.fee;
    if (tx.kind == TxKind::Defi) {
        Reader r(tx.defi_data);
        uint64_t extra = 0;
        switch (tx.defi_op) {
            case DefiOp::CovInheritCreate: {
                r.arr32();
                extra = r.u64();
                r.u64();
                break;
            }
            case DefiOp::CovInheritPing: {
                r.arr20();
                extra = r.u64();
                break;
            }
            case DefiOp::CovClawbackCreate: {
                r.arr32();
                extra = r.u64();
                r.u64();
                break;
            }
            case DefiOp::CovMultisigCreate: {
                extra = r.u64();
                break;
            }
            case DefiOp::CovMultisigDeposit: {
                r.arr20();
                extra = r.u64();
                break;
            }
            case DefiOp::CovHtlcCreate: {
                r.arr32();
                extra = r.u64();
                break;
            }
            case DefiOp::TokenCreate:
                extra = kTokenCreateBurnBase;
                break;
            case DefiOp::DexCreatePool: {
                r.arr20();
                extra = r.u64();
                break;
            }
            case DefiOp::DexAddLiquidity: {
                r.arr20();
                extra = r.u64();
                break;
            }
            case DefiOp::DexSwap: {
                r.arr20();
                uint8_t dir = r.u8();
                uint64_t amt_in = r.u64();
                if (dir == 0) extra = amt_in;
                break;
            }
            default:
                extra = 0;
                break;
        }
        return add_debit(extra, tx.fee);
    }
    if (tx.kind == TxKind::Stark) {
        Reader r(tx.stark_data);
        uint64_t extra = 0;
        if (tx.stark_op == StarkOp::RollupDeposit) {
            r.arr20();
            extra = r.u64();
        } else if (tx.stark_op == StarkOp::Shield) {
            extra = r.u64();
        }
        return add_debit(extra, tx.fee);
    }
    return tx.fee;
}

bool stark_op_carries_proof(StarkOp op) {
    return op == StarkOp::RollupBatch || op == StarkOp::RollupWithdraw || op == StarkOp::ShieldedTransfer ||
           op == StarkOp::Unshield;
}

void admission_check_stark_structure(const Transaction& tx, bool rules_v3, size_t max_proof_bytes) {
    if (!tx.is_stark()) return;
    Reader r(tx.stark_data);
    switch (tx.stark_op) {
        case StarkOp::RollupRegister: {
            r.arr32();
            r.u64();
            if (!r.done()) throw Error("trailing register bytes");
            break;
        }
        case StarkOp::RollupBatch: {
            Id20 id = r.arr20();
            Hash old_root = r.arr32();
            Hash new_root = r.arr32();
            Hash da = r.arr32();
            uint64_t tx_count = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            if (!r.done()) throw Error("trailing batch bytes");
            auto pub = rules_v3 ? rollup_batch_public_inputs_v2(old_root, new_root, da, tx_count, id)
                                : rollup_batch_public_inputs(hash_to_field(old_root), hash_to_field(new_root),
                                                             hash_to_field(da), tx_count);
            StarkProof parsed = stark_proof_from_bytes(proof);
            require_bound_public_inputs(parsed, AirKind::RollupBatch, pub, rules_v3);
            break;
        }
        case StarkOp::RollupDeposit: {
            r.arr20();
            uint64_t amount = r.u64();
            if (!r.done()) throw Error("trailing deposit bytes");
            if (amount == 0) throw Error("deposit amount is zero");
            break;
        }
        case StarkOp::RollupWithdraw: {
            Id20 id = r.arr20();
            uint64_t amount = r.u64();
            uint64_t nullifier = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            if (!r.done()) throw Error("trailing withdraw bytes");
            if (amount == 0) throw Error("withdraw amount is zero");
            if (nullifier >= kGoldilocksModulus) throw Error("non-canonical rollup withdrawal nullifier");
            StarkProof parsed = stark_proof_from_bytes(proof);
            std::vector<uint64_t> expected;
            if (rules_v3) {
                expected.assign(kRollupWithdrawPublicInputsV2, 0);
                expected[0] = kStarkPublicInputRuleV2;
                uint64_t recv_limbs[4];
                hash_to_limbs(tx.receiver, recv_limbs);
                for (int i = 0; i < 4; ++i) expected[5 + i] = recv_limbs[i];
                expected[9] = goldilocks_reduce(amount);
                expected[11] = nullifier;
                uint64_t id_limbs[3];
                id20_to_limbs(id, id_limbs);
                for (int i = 0; i < 3; ++i) expected[12 + i] = id_limbs[i];
                if (parsed.public_inputs.size() == kRollupWithdrawPublicInputsV2) {
                    expected[1] = parsed.public_inputs[1];
                    expected[2] = parsed.public_inputs[2];
                    expected[3] = parsed.public_inputs[3];
                    expected[4] = parsed.public_inputs[4];
                    expected[10] = parsed.public_inputs[10];
                }
            } else {
                expected.assign(5, 0);
                expected[1] = hash_to_field(tx.receiver);
                expected[2] = goldilocks_reduce(amount);
                expected[4] = nullifier;
                if (parsed.public_inputs.size() == 5) {
                    expected[0] = parsed.public_inputs[0];
                    expected[3] = parsed.public_inputs[3];
                }
            }
            require_bound_public_inputs(parsed, AirKind::RollupWithdraw, expected, rules_v3);
            break;
        }
        case StarkOp::Shield: {
            uint64_t amount = r.u64();
            uint64_t owner_hash = r.u64();
            uint64_t blinding = r.u64();
            std::optional<uint64_t> expected_commitment;
            if (!r.done()) expected_commitment = r.u64();
            if (!r.done()) throw Error("trailing shield bytes");
            if (amount == 0) throw Error("shield amount is zero");
            if (amount > ((1ULL << 60) - 1)) throw Error("shield amount exceeds 60-bit range");
            if (owner_hash >= kGoldilocksModulus || blinding >= kGoldilocksModulus)
                throw Error("non-canonical shield note preimage");
            if (expected_commitment && *expected_commitment != note_commitment(owner_hash, amount, blinding))
                throw Error("shield commitment does not match deposited amount");
            break;
        }
        case StarkOp::ShieldedTransfer: {
            uint64_t root = r.u64();
            uint64_t nul = r.u64();
            uint64_t c0 = r.u64();
            uint64_t c1 = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            if (!r.done()) throw Error("trailing transfer bytes");
            uint64_t domain = shielded_domain_tag(tx.chain_id, false);
            auto pub = rules_v3 ? shielded_spend_public_inputs_v2(root, nul, c0, c1, 0, 0, Hash{}, domain)
                                : shielded_spend_public_inputs(root, nul, c0, c1, 0, 0, 0, domain);
            StarkProof parsed = stark_proof_from_bytes(proof);
            require_bound_public_inputs(parsed, AirKind::ShieldedSpend, pub, rules_v3);
            break;
        }
        case StarkOp::Unshield: {
            uint64_t root = r.u64();
            uint64_t nul = r.u64();
            uint64_t amount = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            if (!r.done()) throw Error("trailing unshield bytes");
            if (amount == 0) throw Error("unshield amount is zero");
            StarkProof parsed = stark_proof_from_bytes(proof);
            if (rules_v3) {
                if (parsed.public_inputs.size() != kShieldedSpendPublicInputsV2)
                    stark_bind_fail(parsed.public_inputs.size() == kShieldedSpendPublicInputsV1
                                        ? "stark hash limb truncated"
                                        : "stark public inputs missing or altered");
                if (parsed.public_inputs[0] != kStarkPublicInputRuleV2)
                    stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[1] != root || parsed.public_inputs[2] != nul)
                    stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[5] != 0 || parsed.public_inputs[6] != goldilocks_reduce(amount))
                    stark_bind_fail("stark public inputs missing or altered");
                uint64_t recv_limbs[4];
                hash_to_limbs(tx.receiver, recv_limbs);
                for (int i = 0; i < 4; ++i) {
                    if (parsed.public_inputs[7 + i] != recv_limbs[i])
                        stark_bind_fail("stark public inputs missing or altered");
                }
                if (parsed.public_inputs[11] != shielded_domain_tag(tx.chain_id, true))
                    stark_bind_fail("stark public inputs missing or altered");
            } else {
                if (parsed.public_inputs.size() != 8) stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[0] != root || parsed.public_inputs[1] != nul)
                    stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[4] != 0 || parsed.public_inputs[5] != goldilocks_reduce(amount))
                    stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[6] != hash_to_field(tx.receiver))
                    stark_bind_fail("stark public inputs missing or altered");
                if (parsed.public_inputs[7] != shielded_domain_tag(tx.chain_id, true))
                    stark_bind_fail("stark public inputs missing or altered");
            }
            if (parsed.air != AirKind::ShieldedSpend) throw Error("stark proof rejected");
            break;
        }
        default:
            throw Error("unknown stark op");
    }
}

void admission_verify_stark_proof(const Transaction& tx, bool rules_v3, size_t max_proof_bytes) {
    admission_check_stark_structure(tx, rules_v3, max_proof_bytes);
    if (!tx.is_stark() || !stark_op_carries_proof(tx.stark_op)) return;
    Reader r(tx.stark_data);
    switch (tx.stark_op) {
        case StarkOp::RollupBatch: {
            Id20 id = r.arr20();
            Hash old_root = r.arr32();
            Hash new_root = r.arr32();
            Hash da = r.arr32();
            uint64_t tx_count = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            auto pub = rules_v3 ? rollup_batch_public_inputs_v2(old_root, new_root, da, tx_count, id)
                                : rollup_batch_public_inputs(hash_to_field(old_root), hash_to_field(new_root),
                                                             hash_to_field(da), tx_count);
            verify_stark_or_throw(AirKind::RollupBatch, pub, proof);
            break;
        }
        case StarkOp::RollupWithdraw: {
            r.arr20();
            r.u64();
            r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            StarkProof parsed = stark_proof_from_bytes(proof);
            verify_stark_or_throw(AirKind::RollupWithdraw, parsed.public_inputs, proof);
            break;
        }
        case StarkOp::ShieldedTransfer: {
            uint64_t root = r.u64();
            uint64_t nul = r.u64();
            uint64_t c0 = r.u64();
            uint64_t c1 = r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            uint64_t domain = shielded_domain_tag(tx.chain_id, false);
            auto pub = rules_v3 ? shielded_spend_public_inputs_v2(root, nul, c0, c1, 0, 0, Hash{}, domain)
                                : shielded_spend_public_inputs(root, nul, c0, c1, 0, 0, 0, domain);
            verify_stark_or_throw(AirKind::ShieldedSpend, pub, proof);
            break;
        }
        case StarkOp::Unshield: {
            r.u64();
            r.u64();
            r.u64();
            auto proof = read_stark_proof_bytes_admit(r, max_proof_bytes);
            StarkProof parsed = stark_proof_from_bytes(proof);
            verify_stark_or_throw(AirKind::ShieldedSpend, parsed.public_inputs, proof);
            break;
        }
        default:
            break;
    }
}

Schedule schedule(const State& state, std::vector<Transaction> txs, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active, bool defi_active, bool stark_active, bool rules_v3) {
    Schedule out;
    std::vector<Transaction> pending;
    for (auto& tx : txs) {
        try {
            static_check(tx, chain_id, min_fee, federation, pq_active, defi_active, stark_active, rules_v3);
            pending.push_back(std::move(tx));
        } catch (const Error& e) {
            out.rejected.emplace_back(std::move(tx), e.what());
        }
    }
    std::map<Pubkey, uint64_t> projected;
    for (const auto& tx : pending) projected.emplace(tx.sender, state.account(tx.sender).nonce);
    std::vector<Transaction> remaining = std::move(pending);
    // Hash once. The old comparator hashed both transactions on every
    // comparison, and a fully conflicting batch sorts once per wave.
    std::vector<Hash> hashes;
    hashes.reserve(remaining.size());
    for (const auto& tx : remaining) hashes.push_back(tx.hash());
    while (!remaining.empty()) {
        std::vector<size_t> order(remaining.size());
        for (size_t i = 0; i < order.size(); ++i) order[i] = i;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return hashes[a] < hashes[b]; });
        std::vector<Transaction> ordered;
        std::vector<Hash> ordered_hashes;
        ordered.reserve(order.size());
        ordered_hashes.reserve(order.size());
        for (size_t i : order) {
            ordered.push_back(std::move(remaining[i]));
            ordered_hashes.push_back(hashes[i]);
        }
        remaining = std::move(ordered);
        hashes = std::move(ordered_hashes);

        std::set<Pubkey> locked;
        std::vector<Transaction> wave;
        std::vector<Transaction> later;
        std::vector<Hash> later_hashes;
        bool wave_has_defi = false;
        for (size_t i = 0; i < remaining.size(); ++i) {
            auto& tx = remaining[i];
            uint64_t expect = projected.count(tx.sender) ? projected[tx.sender] : state.account(tx.sender).nonce;
            bool free = !wave_has_defi;
            if ((tx.is_defi() || tx.is_stark()) && !wave.empty()) free = false;
            if (wave_has_defi) free = false;
            if (free) {
                for (const auto& a : tx.locks) {
                    if (locked.count(a)) free = false;
                }
            }
            if (tx.nonce == expect && free) {
                locked.insert(tx.locks.begin(), tx.locks.end());
                projected[tx.sender] = tx.nonce + 1;
                if (tx.is_defi() || tx.is_stark()) wave_has_defi = true;
                wave.push_back(std::move(tx));
            } else {
                later.push_back(std::move(tx));
                later_hashes.push_back(hashes[i]);
            }
        }
        if (wave.empty()) {
            out.deferred = std::move(later);
            break;
        }
        out.waves.push_back(std::move(wave));
        remaining = std::move(later);
        hashes = std::move(later_hashes);
    }
    return out;
}

ExecResult execute(const State& input, const std::vector<Transaction>& txs, const std::string& chain_id,
                   uint64_t min_fee, const Pubkey& federation, bool pq_active, bool defi_active,
                   uint64_t block_height, bool stark_active, bool rules_v3) {
    auto sched = schedule(input, txs, chain_id, min_fee, federation, pq_active, defi_active, stark_active, rules_v3);
    if (!sched.rejected.empty() || !sched.deferred.empty()) throw Error("block is not in canonical schedule order");
    std::vector<Transaction> flat;
    for (const auto& wave : sched.waves) flat.insert(flat.end(), wave.begin(), wave.end());
    if (flat.size() != txs.size()) throw Error("block is not in canonical schedule order");
    for (size_t i = 0; i < flat.size(); ++i) {
        if (flat[i].hash() != txs[i].hash()) throw Error("block is not in canonical schedule order");
    }
    State state = input;
    for (const auto& wave : sched.waves) {
        if (wave.size() == 1 && wave[0].is_defi()) {
            apply_defi_inplace(state, wave[0], block_height);
            continue;
        }
        if (wave.size() == 1 && wave[0].is_stark()) {
            apply_stark_inplace(state, wave[0], block_height, rules_v3);
            continue;
        }
        std::vector<Update> updates;
        updates.reserve(wave.size());
        if (wave.size() < 2) {
            // One transaction has nothing to run beside it. Queueing it still
            // blocks the caller on the pool, which is the whole cost of a
            // one-transaction block.
            for (const auto& tx : wave) updates.push_back(apply_one(state, tx));
        } else {
            std::vector<std::future<Update>> futs;
            futs.reserve(wave.size());
            for (const auto& tx : wave) {
                // Copy the transaction. The loop variable does not live until the
                // worker runs, and every job must see its own transaction.
                futs.push_back(::pool().submit([&state, tx] { return apply_one(state, tx); }));
            }
            for (auto& f : futs) updates.push_back(f.get());
        }
        std::vector<Pubkey> touched;
        for (auto& up : updates) {
            for (auto& [addr, acct] : up.accounts) {
                if (std::find(touched.begin(), touched.end(), addr) != touched.end()) {
                    throw Error("overlapping write inside a parallel wave");
                }
                touched.push_back(addr);
                if (acct.empty()) state.accounts.erase(addr);
                else state.accounts[addr] = acct;
            }
            if (up.deposit) {
                if (!state.deposits.insert(*up.deposit).second) throw Error("double deposit");
            }
        }
    }
    return {std::move(state), static_cast<uint32_t>(sched.waves.size())};
}

ExecResult execute_sequential(const State& input, const std::vector<Transaction>& txs, const std::string& chain_id,
                              uint64_t min_fee, const Pubkey& federation, bool pq_active, bool defi_active,
                              uint64_t block_height, bool stark_active, bool rules_v3) {
    State state = input;
    uint32_t applied = 0;
    for (const auto& tx : txs) {
        static_check(tx, chain_id, min_fee, federation, pq_active, defi_active, stark_active, rules_v3);
        if (tx.is_defi()) {
            apply_defi_inplace(state, tx, block_height);
            ++applied;
            continue;
        }
        if (tx.is_stark()) {
            apply_stark_inplace(state, tx, block_height, rules_v3);
            ++applied;
            continue;
        }
        auto up = apply_one(state, tx);
        for (auto& [addr, acct] : up.accounts) {
            if (acct.empty()) state.accounts.erase(addr);
            else state.accounts[addr] = acct;
        }
        if (up.deposit && !state.deposits.insert(*up.deposit).second) throw Error("double deposit");
        ++applied;
    }
    return {std::move(state), applied};
}

State apply_coinbase_subsidy(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t subsidy,
                             uint64_t max_supply) {
    if (fees > UINT64_MAX - subsidy) throw Error("balance overflow");
    uint64_t max_coinbase = subsidy + fees;
    if (coinbase > max_coinbase) {
        throw Error("coinbase " + std::to_string(coinbase) + " exceeds subsidy " + std::to_string(subsidy) +
                    " plus fees " + std::to_string(fees));
    }
    uint64_t minted = minted_amount(coinbase, fees);
    if (state.tch_minted > UINT64_MAX - minted || state.tch_minted + minted > max_supply) {
        throw Error("coinbase would push TCH supply past the cap");
    }
    if (coinbase > 0) {
        Account acct = state.account(miner);
        if (acct.balance > UINT64_MAX - coinbase) throw Error("balance overflow");
        acct.balance += coinbase;
        state.accounts[miner] = acct;
    }
    state.tch_minted += minted;
    return state;
}

State apply_coinbase(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t height,
                     const EmissionParams& emission) {
    return apply_coinbase_subsidy(std::move(state), miner, coinbase, fees, emission.allowed_subsidy(height, state.tch_minted),
                                  emission.max_supply);
}

bool try_apply_tx(State& state, const Transaction& tx, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active, bool defi_active, uint64_t block_height, bool stark_active,
                  bool rules_v3) {
    try {
        static_check(tx, chain_id, min_fee, federation, pq_active, defi_active, stark_active, rules_v3);
        if (tx.is_defi()) {
            State staged = state;
            apply_defi_inplace(staged, tx, block_height);
            state = std::move(staged);
            return true;
        }
        if (tx.is_stark()) {
            State staged = state;
            apply_stark_inplace(staged, tx, block_height, rules_v3);
            state = std::move(staged);
            return true;
        }
        auto up = apply_one(state, tx);
        for (auto& [addr, acct] : up.accounts) {
            if (acct.empty()) state.accounts.erase(addr);
            else state.accounts[addr] = acct;
        }
        if (up.deposit && !state.deposits.insert(*up.deposit).second) return false;
        return true;
    } catch (...) {
        return false;
    }
}

uint64_t subsidy_coinbase(const State& state, uint64_t fees, uint64_t height, const EmissionParams& emission) {
    return emission.allowed_subsidy(height, state.tch_minted) + fees;
}

PreparedBlock prepare_block(const State& state, std::vector<Transaction> pool, const std::string& chain_id,
                            uint64_t min_fee, const Pubkey& federation, size_t max_txs, bool pq_active,
                            bool defi_active, uint64_t block_height, uint64_t max_weight, bool fee_rate_order,
                            bool stark_active, bool rules_v3) {
    PreparedBlock prepared;
    if (fee_rate_order) {
        const uint64_t weight_cap = max_weight == 0 ? kMaxBlockWeight : max_weight;
        pool = select_fee_rate_txs(state, std::move(pool), max_txs, weight_cap);
    }
    while (true) {
        auto sched = schedule(state, pool, chain_id, min_fee, federation, pq_active, defi_active, stark_active, rules_v3);
        for (auto& [tx, reason] : sched.rejected) prepared.rejected.emplace_back(tx.hash(), reason);
        std::vector<Transaction> flat;
        uint64_t used_weight = 0;
        for (const auto& wave : sched.waves) {
            for (const auto& tx : wave) {
                if (flat.size() == max_txs) break;
                if (max_weight > 0) {
                    const uint64_t w = tx_weight(tx);
                    if (w > max_weight || used_weight + w > max_weight) break;
                    used_weight += w;
                }
                flat.push_back(tx);
            }
            if (flat.size() == max_txs) break;
        }
        try {
            auto exec = execute(state, flat, chain_id, min_fee, federation, pq_active, defi_active, block_height,
                                stark_active, rules_v3);
            std::set<Hash> included;
            for (const auto& tx : flat) included.insert(tx.hash());
            for (auto& tx : sched.deferred)
                if (!included.count(tx.hash())) prepared.deferred.push_back(std::move(tx));
            for (auto& wave : sched.waves)
                for (auto& tx : wave)
                    if (!included.count(tx.hash())) prepared.deferred.push_back(std::move(tx));
            prepared.txs = std::move(flat);
            prepared.state = std::move(exec.state);
            prepared.waves = exec.waves;
            return prepared;
        } catch (const Error& e) {
            std::string msg = e.what();
            auto pos = msg.find("transaction ");
            if (msg.find("rejected:") == std::string::npos || pos == std::string::npos) {
                prepared.txs.clear();
                prepared.state = state;
                prepared.waves = 0;
                return prepared;
            }
            auto hash_hex = msg.substr(pos + 12, 64);
            Hash bad{};
            try {
                bad = parse_hash(hash_hex);
            } catch (...) {
                prepared.rejected.push_back({Hash{}, msg});
                pool.clear();
                prepared.state = state;
                return prepared;
            }
            prepared.rejected.emplace_back(bad, msg);
            pool.erase(std::remove_if(pool.begin(), pool.end(), [&](const Transaction& t) { return t.hash() == bad; }),
                       pool.end());
        }
    }
}

}  // namespace tachyoncoin
