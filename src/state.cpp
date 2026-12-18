#include "tachyoncoin/state.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <future>
#include <mutex>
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

bool MerkleProof::verify() const {
    // The synthetic deposits key is not an account. Its leaf is the deposit
    // commitment already stored in `leaf`; the sibling path binds that leaf
    // to the root. An empty user account is the default empty leaf.
    Hash expected = address == kSystemDepositsKey ? leaf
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
std::map<Pubkey, Hash> State::leaves() const {
    std::map<Pubkey, Hash> leaves;
    for (const auto& [addr, acct] : accounts) {
        if (acct.empty()) continue;
        leaves.emplace(addr, account_leaf(addr, acct.balance, acct.xsat, acct.nonce));
    }
    leaves.emplace(kSystemDepositsKey, deposits_leaf(deposits, tch_minted));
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

void static_check(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation,
                  bool pq_active) {
    if (tx.chain_id != chain_id) throw Error("wrong chain");
    if (!pq_active && tx.is_pq()) throw Error("post-quantum transactions are not active yet");
    if (tx.sender == kSystemDepositsKey || tx.receiver == kSystemDepositsKey) throw Error("system key is not an account");
    try {
        tx.verify_signature();
    } catch (const Error& e) {
        if (std::string(e.what()) == "bad signature") throw Error("bad signature");
        throw;
    }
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
    } else {
        if (tx.sender != federation) throw Error("deposit is not signed by the federation key");
        if (tx.fee != 0) throw Error("deposit fee must be zero");
        if (!tx.btc_txid) throw Error("deposit missing settlement txid");
        if (tx.amount == 0) throw Error("deposit amount is zero");
    }
}

Schedule schedule(const State& state, std::vector<Transaction> txs, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active) {
    Schedule out;
    std::vector<Transaction> pending;
    for (auto& tx : txs) {
        try {
            static_check(tx, chain_id, min_fee, federation, pq_active);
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
        for (size_t i = 0; i < remaining.size(); ++i) {
            auto& tx = remaining[i];
            uint64_t expect = projected.count(tx.sender) ? projected[tx.sender] : state.account(tx.sender).nonce;
            bool free = true;
            for (const auto& a : tx.locks) {
                if (locked.count(a)) free = false;
            }
            if (tx.nonce == expect && free) {
                locked.insert(tx.locks.begin(), tx.locks.end());
                projected[tx.sender] = tx.nonce + 1;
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
                   uint64_t min_fee, const Pubkey& federation, bool pq_active) {
    auto sched = schedule(input, txs, chain_id, min_fee, federation, pq_active);
    if (!sched.rejected.empty() || !sched.deferred.empty()) throw Error("block is not in canonical schedule order");
    std::vector<Transaction> flat;
    for (const auto& wave : sched.waves) flat.insert(flat.end(), wave.begin(), wave.end());
    if (flat.size() != txs.size()) throw Error("block is not in canonical schedule order");
    for (size_t i = 0; i < flat.size(); ++i) {
        if (flat[i].hash() != txs[i].hash()) throw Error("block is not in canonical schedule order");
    }
    State state = input;
    for (const auto& wave : sched.waves) {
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
                              uint64_t min_fee, const Pubkey& federation, bool pq_active) {
    State state = input;
    uint32_t applied = 0;
    for (const auto& tx : txs) {
        static_check(tx, chain_id, min_fee, federation, pq_active);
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

State apply_coinbase(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t height,
                     const EmissionParams& emission) {
    uint64_t subsidy = emission.allowed_subsidy(height, state.tch_minted);
    if (fees > UINT64_MAX - subsidy) throw Error("balance overflow");
    uint64_t max_coinbase = subsidy + fees;
    if (coinbase > max_coinbase) {
        throw Error("coinbase " + std::to_string(coinbase) + " exceeds subsidy " + std::to_string(subsidy) +
                    " plus fees " + std::to_string(fees));
    }
    uint64_t minted = minted_amount(coinbase, fees);
    if (state.tch_minted > UINT64_MAX - minted || state.tch_minted + minted > emission.max_supply) {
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

uint64_t subsidy_coinbase(const State& state, uint64_t fees, uint64_t height, const EmissionParams& emission) {
    return emission.allowed_subsidy(height, state.tch_minted) + fees;
}

PreparedBlock prepare_block(const State& state, std::vector<Transaction> pool, const std::string& chain_id,
                            uint64_t min_fee, const Pubkey& federation, size_t max_txs, bool pq_active) {
    PreparedBlock prepared;
    while (true) {
        auto sched = schedule(state, pool, chain_id, min_fee, federation, pq_active);
        for (auto& [tx, reason] : sched.rejected) prepared.rejected.emplace_back(tx.hash(), reason);
        std::vector<Transaction> flat;
        for (const auto& wave : sched.waves) {
            for (const auto& tx : wave) {
                if (flat.size() == max_txs) break;
                flat.push_back(tx);
            }
            if (flat.size() == max_txs) break;
        }
        try {
            auto exec = execute(state, flat, chain_id, min_fee, federation, pq_active);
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
