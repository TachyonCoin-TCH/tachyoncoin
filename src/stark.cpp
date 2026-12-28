#include "tachyoncoin/stark.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace tachyoncoin {
namespace {

constexpr uint64_t kP = kGoldilocksModulus;
constexpr uint64_t kEps = 0xFFFFFFFFULL;
constexpr uint64_t kGen = 7;
constexpr uint32_t kRescueRounds = 8;
constexpr uint32_t kZkRand = 32;

uint64_t reduce128(__uint128_t x) {
    uint64_t lo = static_cast<uint64_t>(x);
    uint64_t hi = static_cast<uint64_t>(x >> 64);
    __uint128_t t = static_cast<__uint128_t>(lo) + static_cast<__uint128_t>(hi) * kEps;
    uint64_t t_lo = static_cast<uint64_t>(t);
    uint64_t t_hi = static_cast<uint64_t>(t >> 64);
    __uint128_t t2 = static_cast<__uint128_t>(t_lo) + static_cast<__uint128_t>(t_hi) * kEps;
    uint64_t r = static_cast<uint64_t>(t2);
    uint64_t c = static_cast<uint64_t>(t2 >> 64);
    r += c * kEps;
    if (r < c * kEps || r >= kP) r -= kP;
    if (r >= kP) r -= kP;
    return r;
}

void put_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void put_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
uint64_t get_u64(const uint8_t*& p, const uint8_t* end) {
    if (end - p < 8) throw Error("stark proof truncated");
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    p += 8;
    return v;
}
uint32_t get_u32(const uint8_t*& p, const uint8_t* end) {
    if (end - p < 4) throw Error("stark proof truncated");
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    p += 4;
    return v;
}
Hash read_hash(const uint8_t*& p, const uint8_t* end) {
    if (end - p < 32) throw Error("stark proof truncated");
    Hash h{};
    std::memcpy(h.data(), p, 32);
    p += 32;
    return h;
}

uint64_t random_field() {
    uint8_t b[8];
    FILE* f = std::fopen("/dev/urandom", "rb");
    if (!f || std::fread(b, 1, 8, f) != 8) {
        if (f) std::fclose(f);
        throw Error("stark randomness unavailable");
    }
    std::fclose(f);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[i]) << (8 * i);
    uint64_t c = goldilocks_reduce(v);
    return c;
}

Hash hash_pair(const Hash& a, const Hash& b) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', '.', 'n', 'o', 'd', 'e'};
    buf.insert(buf.end(), a.begin(), a.end());
    buf.insert(buf.end(), b.begin(), b.end());
    return sha256(buf);
}
Hash leaf_hash(const uint64_t* vals, size_t n) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', '.', 'l', 'e', 'a', 'f'};
    for (size_t i = 0; i < n; ++i) put_u64(buf, vals[i]);
    return sha256(buf);
}

struct MerkleTree {
    std::vector<std::vector<Hash>> levels;
    Hash root() const { return levels.back()[0]; }
    static MerkleTree build(const std::vector<Hash>& leaves) {
        if (leaves.empty() || (leaves.size() & (leaves.size() - 1))) throw Error("merkle size");
        MerkleTree t;
        t.levels.push_back(leaves);
        while (t.levels.back().size() > 1) {
            const auto& prev = t.levels.back();
            std::vector<Hash> next(prev.size() / 2);
            for (size_t i = 0; i < next.size(); ++i) next[i] = hash_pair(prev[2 * i], prev[2 * i + 1]);
            t.levels.push_back(std::move(next));
        }
        return t;
    }
    std::vector<Hash> path(size_t index) const {
        std::vector<Hash> out;
        for (size_t lv = 0; lv + 1 < levels.size(); ++lv) {
            out.push_back(levels[lv][index ^ 1]);
            index >>= 1;
        }
        return out;
    }
};

bool merkle_verify(Hash leaf, size_t index, size_t n_leaves, const std::vector<Hash>& path, Hash root) {
    if (n_leaves == 0 || (n_leaves & (n_leaves - 1))) return false;
    size_t expect = 0;
    for (size_t n = n_leaves; n > 1; n >>= 1) ++expect;
    if (path.size() != expect || index >= n_leaves) return false;
    Hash cur = leaf;
    for (Hash sib : path) {
        cur = (index & 1) ? hash_pair(sib, cur) : hash_pair(cur, sib);
        index >>= 1;
    }
    return cur == root && index == 0;
}

struct Transcript {
    Hash state{};
    Transcript() {
        const char* d = "TACH.stark.fs.v1";
        state = sha256(std::string_view(d));
    }
    void absorb(const uint8_t* p, size_t n) {
        std::vector<uint8_t> b(state.begin(), state.end());
        b.insert(b.end(), p, p + n);
        state = sha256(b);
    }
    void absorb_hash(const Hash& h) { absorb(h.data(), h.size()); }
    void absorb_u64(uint64_t v) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>(v >> (8 * i));
        absorb(b, 8);
    }
    void absorb_air(AirKind air, const std::vector<uint64_t>& pub) {
        uint8_t k = static_cast<uint8_t>(air);
        absorb(&k, 1);
        // V2 binds the rule version next to the AIR type, then the full public inputs.
        if (stark_public_inputs_are_v2(air, pub)) absorb_u64(kStarkPublicInputRuleV2);
        for (uint64_t v : pub) absorb_u64(v);
    }
    uint64_t challenge() {
        absorb_u64(0x9e3779b97f4a7c15ULL);
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(state[i]) << (8 * i);
        uint64_t c = goldilocks_reduce(v);
        return c == 0 ? 1 : c;
    }
    uint32_t index(uint32_t n) { return static_cast<uint32_t>(challenge() % n); }
};

uint64_t root_of_unity(uint32_t n) {
    if (n == 0 || (n & (n - 1))) throw Error("ntt size");
    return goldilocks_pow(kGen, (kP - 1) / n);
}

void ntt(std::vector<uint64_t>& a, bool inverse) {
    const size_t n = a.size();
    size_t j = 0;
    for (size_t i = 1; i < n; ++i) {
        size_t bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) std::swap(a[i], a[j]);
    }
    for (size_t len = 2; len <= n; len <<= 1) {
        uint64_t wlen = root_of_unity(static_cast<uint32_t>(len));
        if (inverse) wlen = goldilocks_inv(wlen);
        for (size_t i = 0; i < n; i += len) {
            uint64_t w = 1;
            for (size_t k = 0; k < len / 2; ++k) {
                uint64_t u = a[i + k];
                uint64_t v = goldilocks_mul(a[i + k + len / 2], w);
                a[i + k] = goldilocks_add(u, v);
                a[i + k + len / 2] = goldilocks_sub(u, v);
                w = goldilocks_mul(w, wlen);
            }
        }
    }
    if (inverse) {
        uint64_t inv_n = goldilocks_inv(n);
        for (auto& x : a) x = goldilocks_mul(x, inv_n);
    }
}

std::vector<uint64_t> interpolate(std::vector<uint64_t> evals) {
    ntt(evals, true);
    return evals;
}

std::vector<uint64_t> lde_coset(std::vector<uint64_t> coeffs, uint32_t lde_len, uint64_t shift) {
    coeffs.resize(lde_len, 0);
    uint64_t pwr = 1;
    for (uint32_t i = 0; i < lde_len; ++i) {
        coeffs[i] = goldilocks_mul(coeffs[i], pwr);
        pwr = goldilocks_mul(pwr, shift);
    }
    ntt(coeffs, false);
    return coeffs;
}

uint64_t eval_poly(const std::vector<uint64_t>& coeffs, uint64_t x) {
    uint64_t acc = 0;
    for (size_t i = coeffs.size(); i-- > 0;) acc = goldilocks_add(goldilocks_mul(acc, x), coeffs[i]);
    return acc;
}

std::vector<uint64_t> mask_coeffs(std::vector<uint64_t> coeffs, uint32_t trace_len) {
    std::vector<uint64_t> r(kZkRand);
    for (auto& x : r) x = random_field();
    std::vector<uint64_t> out(trace_len + kZkRand, 0);
    for (uint32_t i = 0; i < trace_len; ++i) out[i] = i < coeffs.size() ? coeffs[i] : 0;
    for (uint32_t i = 0; i < kZkRand; ++i) {
        out[i] = goldilocks_sub(out[i], r[i]);
        out[i + trace_len] = goldilocks_add(out[i + trace_len], r[i]);
    }
    return out;
}

uint64_t rescue_rc(uint32_t round, uint32_t idx) {
    std::vector<uint8_t> b{'T', 'A', 'C', 'H', '.', 'r', 'e', 's', 'c', 'u', 'e', '.', 'v', '1',
                           static_cast<uint8_t>(round), static_cast<uint8_t>(idx)};
    Hash h = sha256(b);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(h[i]) << (8 * i);
    return goldilocks_reduce(v);
}

void rescue_round(uint64_t& s0, uint64_t& s1, uint32_t r) {
    s0 = goldilocks_pow(goldilocks_add(s0, rescue_rc(r, 0)), 7);
    s1 = goldilocks_pow(goldilocks_add(s1, rescue_rc(r, 1)), 7);
    uint64_t n0 = goldilocks_add(goldilocks_mul(2, s0), s1);
    uint64_t n1 = goldilocks_add(s0, goldilocks_mul(2, s1));
    s0 = n0;
    s1 = n1;
}

struct AirSpec {
    AirKind air;
    uint32_t trace_len;
    uint32_t n_cols;
    uint32_t lde_len;
    uint32_t degree_bound;
};

AirSpec spec_for(AirKind air) {
    switch (air) {
        case AirKind::Fibonacci:
            return {air, 32, 2, 512, 64};
        case AirKind::RollupBatch:
            return {air, 32, 4, 1024, 128};
        case AirKind::RollupWithdraw:
            return {air, 64, 23, 8192, 1024};
        case AirKind::ShieldedSpend:
            return {air, 256, 28, 16384, 2048};
    }
    throw Error("unknown air");
}

enum : uint32_t {
    C_S0 = 0, C_S1, C_S0SQ, C_S04, C_S06, C_S1SQ, C_S14, C_S16, C_BIT, C_OP, C_AMT, C_AUX, C_OUT0, C_OUT1,
    C_SR, C_SO, C_SN, C_SM, C_RC0, C_RC1, C_B0, C_B1, C_B2, C_H,
    C_BIT0, C_BIT1, C_ACC0, C_ACC1
};
inline constexpr uint64_t kMaxShieldedAmount = (1ULL << 60) - 1;

// Preprocessed deterministic selector polynomials pinned to exact row indices.
// Both prover and verifier interpolate these fixed schedules over the trace domain
// and commit to their digest in stark_vk_commitment(), making unconstrained witness
// selector forgery (e.g. zeroing C_SR/C_SO/C_SN/C_SM) impossible.
struct PreprocessedSchedule {
    std::vector<uint64_t> sr, so, sn, sm, b0, b1, b2, range;
    Hash digest{};
};

PreprocessedSchedule build_preprocessed_schedule(AirKind air) {
    PreprocessedSchedule ps;
    const uint32_t n = spec_for(air).trace_len;
    std::vector<uint64_t> v_sr(n, 0), v_so(n, 0), v_sn(n, 0), v_sm(n, 0);
    std::vector<uint64_t> v_b0(n, 0), v_b1(n, 0), v_b2(n, 0), v_range(n, 0);
    auto mark_hash = [&](uint32_t& row) {
        for (uint32_t r = 0; r < kRescueRounds; ++r) {
            v_sr[row] = 1;
            v_b0[row] = r & 1;
            v_b1[row] = (r >> 1) & 1;
            v_b2[row] = (r >> 2) & 1;
            ++row;
        }
        v_so[row] = 1;
        ++row;
    };
    if (air == AirKind::RollupWithdraw) {
        uint32_t row = 0;
        mark_hash(row);  // 0..8: authority
        mark_hash(row);  // 9..17: mid
        mark_hash(row);  // 18..26: mid2
        mark_hash(row);  // 27..35: nullifier
        while (row < n) {
            v_sn[row] = 1;
            ++row;
        }
    } else if (air == AirKind::ShieldedSpend) {
        uint32_t row = 0;
        mark_hash(row);  // 0..8: owner
        mark_hash(row);  // 9..17: mid
        mark_hash(row);  // 18..26: cin
        for (uint32_t d = 0; d < kShieldedTreeDepth; ++d) {
            v_sm[row] = 1;
            ++row;
            mark_hash(row);
        }
        mark_hash(row);  // 187..195: nmid
        mark_hash(row);  // 196..204: nullifier
        mark_hash(row);  // 205..213: out0 mid
        mark_hash(row);  // 214..222: out0 commit
        ++row;           // 223: OP_BIND0 (all selectors 0)
        mark_hash(row);  // 224..232: out1 mid
        mark_hash(row);  // 233..241: out1 commit
        ++row;           // 242: OP_BIND1 (all selectors 0)
        while (row < n) {
            v_sn[row] = 1;
            ++row;
        }
        for (uint32_t i = 0; i < 60 && i < n; ++i) v_range[i] = 1;
    }
    ps.sr = interpolate(v_sr);
    ps.so = interpolate(v_so);
    ps.sn = interpolate(v_sn);
    ps.sm = interpolate(v_sm);
    ps.b0 = interpolate(v_b0);
    ps.b1 = interpolate(v_b1);
    ps.b2 = interpolate(v_b2);
    ps.range = interpolate(v_range);
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', '.', 'p', 'r', 'e', '.', 'v', '2'};
    buf.push_back(static_cast<uint8_t>(air));
    auto feed = [&](const std::vector<uint64_t>& v) {
        for (uint64_t x : v) {
            for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>(x >> (8 * i)));
        }
    };
    feed(v_sr); feed(v_so); feed(v_sn); feed(v_sm); feed(v_b0); feed(v_b1); feed(v_b2); feed(v_range);
    ps.digest = sha256(buf);
    return ps;
}

const PreprocessedSchedule& preprocessed_for(AirKind air) {
    if (air == AirKind::RollupWithdraw) {
        static const PreprocessedSchedule s = build_preprocessed_schedule(AirKind::RollupWithdraw);
        return s;
    }
    if (air == AirKind::ShieldedSpend) {
        static const PreprocessedSchedule s = build_preprocessed_schedule(AirKind::ShieldedSpend);
        return s;
    }
    static const PreprocessedSchedule empty{};
    return empty;
}
enum : uint64_t { OP_NOP = 0, OP_ROUND = 1, OP_HASH_OUT = 2, OP_MUX = 3, OP_BIND0 = 4, OP_BIND1 = 5 };

using Trace = std::vector<std::vector<uint64_t>>;

void fill_sbox(std::vector<uint64_t>& row, uint64_t x0, uint64_t x1) {
    row[C_S0] = x0;
    row[C_S1] = x1;
    row[C_S0SQ] = goldilocks_mul(x0, x0);
    row[C_S04] = goldilocks_mul(row[C_S0SQ], row[C_S0SQ]);
    row[C_S06] = goldilocks_mul(row[C_S04], row[C_S0SQ]);
    row[C_S1SQ] = goldilocks_mul(x1, x1);
    row[C_S14] = goldilocks_mul(row[C_S1SQ], row[C_S1SQ]);
    row[C_S16] = goldilocks_mul(row[C_S14], row[C_S1SQ]);
}

Trace build_fib_trace(uint64_t a0, uint64_t a1) {
    Trace t(32, std::vector<uint64_t>(2));
    uint64_t a = goldilocks_reduce(a0), b = goldilocks_reduce(a1);
    for (uint32_t i = 0; i < 32; ++i) {
        t[i][0] = a;
        t[i][1] = b;
        uint64_t n = goldilocks_add(a, b);
        a = b;
        b = n;
    }
    return t;
}

// Operator-attested deterministic batch fold: binds old_acc, da_mix, tx_count, and all 31 step
// elements into both the primary state accumulator (col 0) and quadratic step accumulator (col 3).
Trace build_rollup_trace(const RollupBatchWitness& w, uint64_t tx_count) {
    if (w.steps.size() != 31) throw Error("rollup witness needs 31 steps");
    Trace t(32, std::vector<uint64_t>(4, 0));
    uint64_t txc = goldilocks_reduce(tx_count);
    uint64_t alpha = goldilocks_add(goldilocks_add(goldilocks_reduce(w.da_mix), 7), goldilocks_mul(txc, 17));
    uint64_t beta = goldilocks_add(goldilocks_reduce(w.da_mix), 13);
    uint64_t acc = goldilocks_reduce(w.old_acc);
    uint64_t sacc = acc;
    for (uint32_t i = 0; i < 32; ++i) {
        uint64_t step = i < 31 ? goldilocks_reduce(w.steps[i]) : 0;
        t[i][0] = acc;
        t[i][1] = step;
        t[i][2] = txc;
        t[i][3] = sacc;
        acc = goldilocks_add(goldilocks_mul(acc, alpha), step);
        sacc = goldilocks_add(goldilocks_add(goldilocks_mul(sacc, beta), goldilocks_mul(step, step)), txc);
    }
    return t;
}

void append_rescue_hash(Trace& t, uint32_t& row, uint64_t a, uint64_t b, uint64_t amt, uint64_t out0, uint64_t out1) {
    uint64_t s0 = a, s1 = b;
    for (uint32_t r = 0; r < kRescueRounds; ++r) {
        if (row >= t.size()) throw Error("trace overflow");
        t[row][C_S0] = s0;
        t[row][C_S1] = s1;
        t[row][C_RC0] = rescue_rc(r, 0);
        t[row][C_RC1] = rescue_rc(r, 1);
        fill_sbox(t[row], goldilocks_add(s0, t[row][C_RC0]), goldilocks_add(s1, t[row][C_RC1]));
        t[row][C_S0] = s0;
        t[row][C_S1] = s1;
        t[row][C_BIT] = 0;
        t[row][C_OP] = OP_ROUND;
        t[row][C_AMT] = amt;
        t[row][C_AUX] = r;
        t[row][C_B0] = r & 1;
        t[row][C_B1] = (r >> 1) & 1;
        t[row][C_B2] = (r >> 2) & 1;
        t[row][C_SR] = 1;
        if (t[row].size() > C_OUT0) {
            t[row][C_OUT0] = out0;
            t[row][C_OUT1] = out1;
        }
        rescue_round(s0, s1, r);
        ++row;
    }
    if (row >= t.size()) throw Error("trace overflow");
    fill_sbox(t[row], s0, s1);
    t[row][C_OP] = OP_HASH_OUT;
    t[row][C_AMT] = amt;
    t[row][C_AUX] = s0;
    t[row][C_SO] = 1;
    if (t[row].size() > C_OUT0) {
        t[row][C_OUT0] = out0;
        t[row][C_OUT1] = out1;
    }
    ++row;
}

Trace build_withdraw_trace(const RollupWithdrawWitness& w, uint64_t& nullifier_out) {
    Trace t(64, std::vector<uint64_t>(23, 0));
    uint32_t row = 0;
    uint64_t amt = goldilocks_reduce(w.amount);
    uint64_t secret = goldilocks_reduce(w.secret);
    uint64_t nonce = goldilocks_reduce(w.nonce);
    append_rescue_hash(t, row, secret, 0x57495448ULL, amt, 0, 0);
    append_rescue_hash(t, row, goldilocks_reduce(w.state_acc), goldilocks_reduce(w.recipient_acc), amt, 0, 0);
    uint64_t mid = t[row - 1][C_AUX];
    append_rescue_hash(t, row, mid, amt, amt, 0, 0);
    uint64_t mid2 = t[row - 1][C_AUX];
    append_rescue_hash(t, row, goldilocks_add(secret, nonce), mid2, amt, 0, 0);
    nullifier_out = t[row - 1][C_AUX];
    uint64_t authority = rescue_hash2(secret, 0x57495448ULL);
    while (row < 64) {
        fill_sbox(t[row], authority, goldilocks_reduce(w.state_acc));
        t[row][C_OP] = OP_NOP;
        t[row][C_SN] = 1;
        t[row][C_AMT] = amt;
        t[row][C_AUX] = goldilocks_reduce(w.recipient_acc);
        t[row][C_OUT0] = nullifier_out;
        ++row;
    }
    t[0][C_AMT] = amt;
    return t;
}

Trace build_shielded_trace(const ShieldedSpendWitness& w, uint64_t merkle_root, uint64_t& nullifier_out,
                           uint64_t& c0_out, uint64_t& c1_out) {
    if (w.siblings.size() != kShieldedTreeDepth) throw Error("shielded path depth");
    if (w.amount_in > kMaxShieldedAmount || w.amount_out0 > kMaxShieldedAmount ||
        w.amount_out1 > kMaxShieldedAmount || w.fee > kMaxShieldedAmount ||
        w.withdraw_amount > kMaxShieldedAmount) {
        throw Error("shielded amount overflow");
    }
    uint64_t ain = w.amount_in;
    uint64_t sum = w.amount_out0 + w.amount_out1 + w.fee + w.withdraw_amount;
    if (sum != ain) throw Error("shielded witness value conservation failed");

    // First pass without output commitments, then rebuild with constants. Compute hashes natively.
    uint64_t sk = goldilocks_reduce(w.sk);
    uint64_t owner = rescue_hash2(sk, 0x4f574e52ULL);
    uint64_t cin = note_commitment(owner, ain, goldilocks_reduce(w.blinding_in));
    c0_out = note_commitment(goldilocks_reduce(w.owner_out0), w.amount_out0, goldilocks_reduce(w.blinding_out0));
    c1_out = note_commitment(goldilocks_reduce(w.owner_out1), w.amount_out1, goldilocks_reduce(w.blinding_out1));
    nullifier_out = note_nullifier(sk, cin, w.leaf_index);

    Trace t(256, std::vector<uint64_t>(28, 0));
    uint32_t row = 0;
    append_rescue_hash(t, row, sk, 0x4f574e52ULL, ain, c0_out, c1_out);
    append_rescue_hash(t, row, owner, ain, ain, c0_out, c1_out);
    uint64_t mid = t[row - 1][C_AUX];
    append_rescue_hash(t, row, mid, goldilocks_reduce(w.blinding_in), ain, c0_out, c1_out);
    if (t[row - 1][C_AUX] != cin) throw Error("note commitment mismatch");

    uint64_t h = cin;
    uint64_t idx = w.leaf_index;
    for (uint32_t d = 0; d < kShieldedTreeDepth; ++d) {
        uint64_t bit = idx & 1;
        uint64_t sib = goldilocks_reduce(w.siblings[d]);
        uint64_t left = bit ? sib : h;
        uint64_t right = bit ? h : sib;
        fill_sbox(t[row], left, right);
        t[row][C_BIT] = bit;
        t[row][C_OP] = OP_MUX;
        t[row][C_AMT] = ain;
        t[row][C_AUX] = sib;
        t[row][C_SM] = 1;
        t[row][C_H] = h;
        t[row][C_OUT0] = c0_out;
        t[row][C_OUT1] = c1_out;
        ++row;
        append_rescue_hash(t, row, left, right, ain, c0_out, c1_out);
        h = t[row - 1][C_AUX];
        idx >>= 1;
    }
    if (h != goldilocks_reduce(merkle_root)) throw Error("shielded witness merkle root mismatch");

    append_rescue_hash(t, row, cin, w.leaf_index, ain, c0_out, c1_out);
    uint64_t nmid = t[row - 1][C_AUX];
    append_rescue_hash(t, row, sk, nmid, ain, c0_out, c1_out);
    if (t[row - 1][C_AUX] != nullifier_out) throw Error("nullifier mismatch");

    auto commit_note = [&](uint64_t owner_o, uint64_t amount, uint64_t blinding) {
        append_rescue_hash(t, row, owner_o, amount, ain, c0_out, c1_out);
        uint64_t m = t[row - 1][C_AUX];
        append_rescue_hash(t, row, m, blinding, ain, c0_out, c1_out);
        return t[row - 1][C_AUX];
    };
    if (commit_note(goldilocks_reduce(w.owner_out0), w.amount_out0, goldilocks_reduce(w.blinding_out0)) != c0_out)
        throw Error("output commitment 0 mismatch");
    fill_sbox(t[row], c0_out, c1_out);
    t[row][C_OP] = OP_BIND0;
    t[row][C_AMT] = ain;
    t[row][C_AUX] = c0_out;
    t[row][C_OUT0] = c0_out;
    t[row][C_OUT1] = c1_out;
    t[row][C_BIT] = 0;
    ++row;
    if (commit_note(goldilocks_reduce(w.owner_out1), w.amount_out1, goldilocks_reduce(w.blinding_out1)) != c1_out)
        throw Error("output commitment 1 mismatch");
    fill_sbox(t[row], c0_out, c1_out);
    t[row][C_OP] = OP_BIND1;
    t[row][C_BIT] = 1;
    t[row][C_AMT] = ain;
    t[row][C_AUX] = c1_out;
    t[row][C_OUT0] = c0_out;
    t[row][C_OUT1] = c1_out;
    ++row;

    while (row < 256) {
        fill_sbox(t[row], h, nullifier_out);
        t[row][C_OP] = OP_NOP;
        t[row][C_SN] = 1;
        t[row][C_AMT] = ain;
        t[row][C_AUX] = ain;
        t[row][C_OUT0] = c0_out;
        t[row][C_OUT1] = c1_out;
        ++row;
    }
    uint64_t running = 0;
    for (uint32_t i = 0; i < t.size(); ++i) {
        if (t[i][C_SM] == 1) running = t[i][C_H];
        else t[i][C_H] = running;
        if (t[i][C_SO] == 1) running = t[i][C_S0];
    }
    // 60-bit MSB-first bit-decomposition range checks for amount_out0 and amount_out1.
    uint64_t acc0 = 0, acc1 = 0;
    for (uint32_t i = 0; i < 60; ++i) {
        uint64_t b0 = (w.amount_out0 >> (59 - i)) & 1ULL;
        uint64_t b1 = (w.amount_out1 >> (59 - i)) & 1ULL;
        t[i][C_BIT0] = b0;
        t[i][C_BIT1] = b1;
        t[i][C_ACC0] = acc0;
        t[i][C_ACC1] = acc1;
        acc0 = (acc0 << 1) | b0;
        acc1 = (acc1 << 1) | b1;
    }
    for (uint32_t i = 60; i < 256; ++i) {
        t[i][C_ACC0] = w.amount_out0;
        t[i][C_ACC1] = w.amount_out1;
    }
    // Bind receiver_field and domain_tag on the final row.
    t[255][C_BIT0] = goldilocks_reduce(w.receiver_field);
    t[255][C_BIT1] = goldilocks_reduce(w.domain_tag);
    return t;
}

std::vector<uint64_t> transition_constraints(AirKind air, const std::vector<uint64_t>& cur,
                                             const std::vector<uint64_t>& nxt, const std::vector<uint64_t>& pub,
                                             uint64_t range_sel);

void debug_shielded_constraints(const Trace& t, const std::vector<uint64_t>& pub) {
    for (uint32_t i = 0; i + 1 < t.size(); ++i) {
        uint64_t rsel = i < 60 ? 1 : 0;
        auto c = transition_constraints(AirKind::ShieldedSpend, t[i], t[i + 1], pub, rsel);
        for (size_t k = 0; k < c.size(); ++k) {
            if (c[k] != 0) {
                throw Error("shielded constraint " + std::to_string(k) + " row " + std::to_string(i) + " = " +
                            std::to_string(c[k]));
            }
        }
    }
}

uint64_t opcode_selector(uint64_t op, uint64_t k) {
    uint64_t num = 1, den = 1;
    for (uint64_t i = 0; i <= 5; ++i) {
        if (i == k) continue;
        num = goldilocks_mul(num, goldilocks_sub(op, i));
        den = goldilocks_mul(den, goldilocks_sub(k, i));
    }
    return goldilocks_mul(num, goldilocks_inv(den));
}

// Transition constraints, evaluated from current and next openings.
std::vector<uint64_t> transition_constraints(AirKind air, const std::vector<uint64_t>& cur,
                                             const std::vector<uint64_t>& nxt, const std::vector<uint64_t>& pub_in,
                                             uint64_t range_sel) {
    const std::vector<uint64_t> pub = stark_air_constraint_inputs(air, pub_in);
    std::vector<uint64_t> c;
    if (air == AirKind::Fibonacci) {
        c.push_back(goldilocks_sub(nxt[0], cur[1]));
        c.push_back(goldilocks_sub(nxt[1], goldilocks_add(cur[0], cur[1])));
        return c;
    }
    if (air == AirKind::RollupBatch) {
        uint64_t alpha = goldilocks_add(goldilocks_add(pub[2], 7), goldilocks_mul(pub[3], 17));
        uint64_t beta = goldilocks_add(pub[2], 13);
        c.push_back(goldilocks_sub(nxt[0], goldilocks_add(goldilocks_mul(cur[0], alpha), cur[1])));
        c.push_back(goldilocks_sub(nxt[2], cur[2]));
        uint64_t step_sq = goldilocks_mul(cur[1], cur[1]);
        uint64_t next_sacc = goldilocks_add(goldilocks_add(goldilocks_mul(cur[3], beta), step_sq), cur[2]);
        c.push_back(goldilocks_sub(nxt[3], next_sacc));
        return c;
    }
    c.push_back(goldilocks_sub(cur[C_S04], goldilocks_mul(cur[C_S0SQ], cur[C_S0SQ])));
    c.push_back(goldilocks_sub(cur[C_S06], goldilocks_mul(cur[C_S04], cur[C_S0SQ])));
    c.push_back(goldilocks_sub(cur[C_S14], goldilocks_mul(cur[C_S1SQ], cur[C_S1SQ])));
    c.push_back(goldilocks_sub(cur[C_S16], goldilocks_mul(cur[C_S14], cur[C_S1SQ])));
    c.push_back(goldilocks_mul(cur[C_B0], goldilocks_sub(cur[C_B0], 1)));
    c.push_back(goldilocks_mul(cur[C_B1], goldilocks_sub(cur[C_B1], 1)));
    c.push_back(goldilocks_mul(cur[C_B2], goldilocks_sub(cur[C_B2], 1)));
    uint64_t round_from_bits = goldilocks_add(cur[C_B0], goldilocks_add(goldilocks_mul(2, cur[C_B1]), goldilocks_mul(4, cur[C_B2])));
    c.push_back(goldilocks_mul(cur[C_SR], goldilocks_sub(cur[C_AUX], round_from_bits)));
    auto rc_expect = [&](uint32_t which) {
        uint64_t acc = 0;
        for (uint32_t r = 0; r < 8; ++r) {
            uint64_t term = 1;
            term = goldilocks_mul(term, (r & 1) ? cur[C_B0] : goldilocks_sub(1, cur[C_B0]));
            term = goldilocks_mul(term, (r & 2) ? cur[C_B1] : goldilocks_sub(1, cur[C_B1]));
            term = goldilocks_mul(term, (r & 4) ? cur[C_B2] : goldilocks_sub(1, cur[C_B2]));
            acc = goldilocks_add(acc, goldilocks_mul(rescue_rc(r, which), term));
        }
        return acc;
    };
    c.push_back(goldilocks_mul(cur[C_SR], goldilocks_sub(cur[C_RC0], rc_expect(0))));
    c.push_back(goldilocks_mul(cur[C_SR], goldilocks_sub(cur[C_RC1], rc_expect(1))));
    uint64_t x0 = goldilocks_add(cur[C_S0], cur[C_RC0]);
    uint64_t x1 = goldilocks_add(cur[C_S1], cur[C_RC1]);
    c.push_back(goldilocks_sub(cur[C_S0SQ], goldilocks_mul(x0, x0)));
    c.push_back(goldilocks_sub(cur[C_S1SQ], goldilocks_mul(x1, x1)));
    uint64_t s0_7 = goldilocks_mul(cur[C_S06], x0);
    uint64_t s1_7 = goldilocks_mul(cur[C_S16], x1);
    uint64_t n0 = goldilocks_add(goldilocks_mul(2, s0_7), s1_7);
    uint64_t n1 = goldilocks_add(s0_7, goldilocks_mul(2, s1_7));
    auto bit = [&](uint32_t col) { return goldilocks_mul(cur[col], goldilocks_sub(cur[col], 1)); };
    c.push_back(bit(C_BIT));
    c.push_back(bit(C_SR));
    c.push_back(bit(C_SO));
    c.push_back(bit(C_SN));
    c.push_back(bit(C_SM));
    uint64_t sels = goldilocks_add(goldilocks_add(cur[C_SR], cur[C_SO]), goldilocks_add(cur[C_SN], cur[C_SM]));
    uint64_t left = goldilocks_sub(1, sels);
    c.push_back(goldilocks_mul(left, goldilocks_sub(left, 1)));
    c.push_back(goldilocks_mul(cur[C_SR], goldilocks_sub(nxt[C_S0], n0)));
    c.push_back(goldilocks_mul(cur[C_SR], goldilocks_sub(nxt[C_S1], n1)));
    c.push_back(goldilocks_mul(cur[C_SO], goldilocks_sub(cur[C_AUX], cur[C_S0])));
    c.push_back(goldilocks_mul(cur[C_SN], goldilocks_sub(nxt[C_S0], cur[C_S0])));
    c.push_back(goldilocks_mul(cur[C_SN], goldilocks_sub(nxt[C_S1], cur[C_S1])));
    c.push_back(goldilocks_mul(cur[C_SM], goldilocks_sub(nxt[C_SR], 1)));
    c.push_back(goldilocks_mul(cur[C_SM], goldilocks_sub(nxt[C_S0], cur[C_S0])));
    c.push_back(goldilocks_mul(cur[C_SM], goldilocks_sub(nxt[C_S1], cur[C_S1])));
    if (air == AirKind::ShieldedSpend) {
        uint64_t left_in = goldilocks_add(goldilocks_mul(goldilocks_sub(1, cur[C_BIT]), cur[C_H]),
                                          goldilocks_mul(cur[C_BIT], cur[C_AUX]));
        uint64_t right_in = goldilocks_add(goldilocks_mul(goldilocks_sub(1, cur[C_BIT]), cur[C_AUX]),
                                           goldilocks_mul(cur[C_BIT], cur[C_H]));
        c.push_back(goldilocks_mul(cur[C_SM], goldilocks_sub(cur[C_S0], left_in)));
        c.push_back(goldilocks_mul(cur[C_SM], goldilocks_sub(cur[C_S1], right_in)));
        c.push_back(goldilocks_mul(cur[C_SO], goldilocks_sub(nxt[C_H], cur[C_S0])));
        c.push_back(goldilocks_mul(goldilocks_sub(1, cur[C_SO]), goldilocks_sub(nxt[C_H], cur[C_H])));
    }
    c.push_back(goldilocks_sub(nxt[C_AMT], cur[C_AMT]));
    if (air == AirKind::ShieldedSpend) {
        c.push_back(goldilocks_sub(nxt[C_OUT0], cur[C_OUT0]));
        c.push_back(goldilocks_sub(nxt[C_OUT1], cur[C_OUT1]));
        c.push_back(goldilocks_mul(goldilocks_mul(left, goldilocks_sub(1, cur[C_BIT])),
                                   goldilocks_sub(cur[C_AUX], cur[C_OUT0])));
        c.push_back(goldilocks_mul(goldilocks_mul(left, cur[C_BIT]), goldilocks_sub(cur[C_AUX], cur[C_OUT1])));
        // 60-bit range decomposition constraints on amount_out0 and amount_out1.
        uint64_t not_range = goldilocks_sub(1, range_sel);
        c.push_back(goldilocks_mul(range_sel, goldilocks_mul(cur[C_BIT0], goldilocks_sub(cur[C_BIT0], 1))));
        c.push_back(goldilocks_mul(range_sel, goldilocks_mul(cur[C_BIT1], goldilocks_sub(cur[C_BIT1], 1))));
        uint64_t next_a0 = goldilocks_add(goldilocks_mul(2, cur[C_ACC0]), cur[C_BIT0]);
        uint64_t next_a1 = goldilocks_add(goldilocks_mul(2, cur[C_ACC1]), cur[C_BIT1]);
        c.push_back(goldilocks_mul(range_sel, goldilocks_sub(nxt[C_ACC0], next_a0)));
        c.push_back(goldilocks_mul(range_sel, goldilocks_sub(nxt[C_ACC1], next_a1)));
        c.push_back(goldilocks_mul(not_range, goldilocks_sub(nxt[C_ACC0], cur[C_ACC0])));
        c.push_back(goldilocks_mul(not_range, goldilocks_sub(nxt[C_ACC1], cur[C_ACC1])));
    }
    return c;
}

// Boundary constraints use the opened polynomial values at x, not constants.
std::vector<uint64_t> boundary_values(AirKind air, const std::vector<uint64_t>& row, const std::vector<uint64_t>& pub_in) {
    const std::vector<uint64_t> pub = stark_air_constraint_inputs(air, pub_in);
    std::vector<uint64_t> first, last;
    if (air == AirKind::Fibonacci) {
        first = {goldilocks_sub(row[0], pub[0]), goldilocks_sub(row[1], pub[1])};
        last = {goldilocks_sub(row[1], pub[2])};
    } else if (air == AirKind::RollupBatch) {
        first = {goldilocks_sub(row[0], pub[0]), goldilocks_sub(row[2], pub[3]), goldilocks_sub(row[3], pub[0])};
        last = {goldilocks_sub(row[0], pub[1]), row[1], goldilocks_sub(row[2], pub[3])};
    } else if (air == AirKind::RollupWithdraw) {
        first = {goldilocks_sub(row[C_AMT], pub[2]), goldilocks_sub(row[C_S1], 0x57495448ULL)};
        last = {goldilocks_sub(row[C_S0], pub[3]), goldilocks_sub(row[C_S1], pub[0]),
                goldilocks_sub(row[C_AUX], pub[1]), goldilocks_sub(row[C_OUT0], pub[4])};
    } else {
        first = {goldilocks_sub(row[C_OUT0], pub[2]), goldilocks_sub(row[C_OUT1], pub[3]),
                 goldilocks_sub(row[C_S1], 0x4f574e52ULL), row[C_ACC0], row[C_ACC1]};
        uint64_t rhs = goldilocks_add(goldilocks_add(row[C_ACC0], row[C_ACC1]), goldilocks_add(pub[4], pub[5]));
        last = {goldilocks_sub(row[C_S0], pub[0]), goldilocks_sub(row[C_S1], pub[1]),
                goldilocks_sub(row[C_AUX], row[C_AMT]),
                goldilocks_sub(row[C_AMT], rhs),
                goldilocks_sub(row[C_BIT0], pub[6]),
                goldilocks_sub(row[C_BIT1], pub[7])};
    }
    first.insert(first.end(), last.begin(), last.end());
    return first;
}

size_t first_boundary_count(AirKind air) {
    if (air == AirKind::Fibonacci) return 2;
    if (air == AirKind::RollupBatch) return 3;
    if (air == AirKind::RollupWithdraw) return 2;
    if (air == AirKind::ShieldedSpend) return 5;
    return 1;
}

uint64_t z_first(uint64_t x) { return goldilocks_sub(x, 1); }
uint64_t z_row(uint64_t x, uint32_t n, uint32_t row_idx) {
    return goldilocks_sub(x, goldilocks_pow(root_of_unity(n), row_idx));
}
uint64_t z_last(uint64_t x, uint32_t n) { return z_row(x, n, n - 1); }
uint64_t z_domain(uint64_t x, uint32_t n) { return goldilocks_sub(goldilocks_pow(x, n), 1); }
uint64_t z_trans(uint64_t x, uint32_t n) {
    uint64_t den = z_last(x, n);
    if (den == 0) throw Error("transition zerofier vanished");
    return goldilocks_mul(z_domain(x, n), goldilocks_inv(den));
}

uint64_t composition_at(AirKind air, const std::vector<uint64_t>& cur, const std::vector<uint64_t>& nxt,
                        const std::vector<uint64_t>& pub_in, uint64_t x, uint32_t n, uint64_t alpha) {
    const std::vector<uint64_t> pub = stark_air_constraint_inputs(air, pub_in);
    uint64_t range_sel = 0;
    if (air == AirKind::ShieldedSpend) {
        range_sel = eval_poly(preprocessed_for(air).range, x);
    }
    auto trans = transition_constraints(air, cur, nxt, pub, range_sel);
    auto bounds = boundary_values(air, cur, pub);
    uint64_t acc = 0, a = 1;
    uint64_t inv_t = goldilocks_inv(z_trans(x, n));
    uint64_t inv_f = goldilocks_inv(z_first(x));
    uint64_t inv_l = goldilocks_inv(z_last(x, n));
    for (uint64_t v : trans) {
        acc = goldilocks_add(acc, goldilocks_mul(a, goldilocks_mul(v, inv_t)));
        a = goldilocks_mul(a, alpha);
    }
    size_t nf = first_boundary_count(air);
    for (size_t i = 0; i < bounds.size(); ++i) {
        uint64_t inv = i < nf ? inv_f : inv_l;
        acc = goldilocks_add(acc, goldilocks_mul(a, goldilocks_mul(bounds[i], inv)));
        a = goldilocks_mul(a, alpha);
    }
    if (air == AirKind::RollupWithdraw || air == AirKind::ShieldedSpend) {
        const auto& ps = preprocessed_for(air);
        uint64_t inv_h = goldilocks_inv(z_domain(x, n));
        auto pin_col = [&](uint32_t col, const std::vector<uint64_t>& poly) {
            uint64_t diff = goldilocks_sub(cur[col], eval_poly(poly, x));
            acc = goldilocks_add(acc, goldilocks_mul(a, goldilocks_mul(diff, inv_h)));
            a = goldilocks_mul(a, alpha);
        };
        pin_col(C_SR, ps.sr);
        pin_col(C_SO, ps.so);
        pin_col(C_SN, ps.sn);
        pin_col(C_SM, ps.sm);
        pin_col(C_B0, ps.b0);
        pin_col(C_B1, ps.b1);
        pin_col(C_B2, ps.b2);

        auto add_point = [&](uint32_t row_idx, uint64_t val) {
            uint64_t inv_r = goldilocks_inv(z_row(x, n, row_idx));
            acc = goldilocks_add(acc, goldilocks_mul(a, goldilocks_mul(val, inv_r)));
            a = goldilocks_mul(a, alpha);
        };
        if (air == AirKind::RollupWithdraw) {
            add_point(8, goldilocks_sub(cur[C_S0], pub[3]));          // authority output
            add_point(9, goldilocks_sub(cur[C_S0], pub[0]));          // state_acc input
            add_point(9, goldilocks_sub(cur[C_S1], pub[1]));          // recipient_acc input
            add_point(17, goldilocks_sub(nxt[C_S0], cur[C_S0]));      // mid -> Hash 3
            add_point(17, goldilocks_sub(nxt[C_S1], cur[C_AMT]));     // amount -> Hash 3
            add_point(26, goldilocks_sub(nxt[C_S1], cur[C_S0]));      // mid2 -> Hash 4
            add_point(35, goldilocks_sub(cur[C_S0], pub[4]));         // nullifier output
        } else {
            add_point(9, goldilocks_sub(cur[C_S1], cur[C_AMT]));      // amount_in -> note commitment
            add_point(186, goldilocks_sub(cur[C_S0], pub[0]));        // Merkle root output
            add_point(204, goldilocks_sub(cur[C_S0], pub[1]));        // nullifier output
            add_point(205, goldilocks_sub(cur[C_S1], cur[C_ACC0]));   // amount_out0 -> out0 commit
            add_point(222, goldilocks_sub(cur[C_S0], cur[C_OUT0]));   // out0 commit output
            add_point(224, goldilocks_sub(cur[C_S1], cur[C_ACC1]));   // amount_out1 -> out1 commit
            add_point(241, goldilocks_sub(cur[C_S0], cur[C_OUT1]));   // out1 commit output
        }
    }
    return acc;
}

struct QueryOpen {
    uint32_t index = 0;
    std::vector<uint64_t> cur;
    std::vector<uint64_t> nxt;
    std::vector<Hash> cur_path;
    std::vector<Hash> nxt_path;
    uint64_t composition = 0;
    std::vector<Hash> comp_path;
    uint64_t deep = 0;
    std::vector<Hash> deep_path;
    uint64_t deep_next = 0;
    std::vector<Hash> deep_next_path;
    std::vector<uint64_t> fri_vals;
    std::vector<uint64_t> fri_sibs;
    std::vector<std::vector<Hash>> fri_paths;
    std::vector<std::vector<Hash>> fri_sib_paths;
};

struct ProofBody {
    AirKind air{};
    std::vector<uint64_t> public_inputs;
    Hash trace_root{};
    Hash comp_root{};
    Hash deep_root{};
    std::vector<uint64_t> ood_cur;
    std::vector<uint64_t> ood_nxt;
    uint64_t ood_comp = 0;
    std::vector<Hash> fri_roots;
    std::vector<uint64_t> fri_final;
    std::vector<QueryOpen> queries;
};

void write_path(std::vector<uint8_t>& out, const std::vector<Hash>& path) {
    put_u32(out, static_cast<uint32_t>(path.size()));
    for (const auto& h : path) out.insert(out.end(), h.begin(), h.end());
}
std::vector<Hash> read_path(const uint8_t*& p, const uint8_t* end) {
    uint32_t n = get_u32(p, end);
    if (n > 20) throw Error("merkle path too long");
    std::vector<Hash> path;
    for (uint32_t i = 0; i < n; ++i) path.push_back(read_hash(p, end));
    return path;
}
void write_fes(std::vector<uint8_t>& out, const std::vector<uint64_t>& v) {
    put_u32(out, static_cast<uint32_t>(v.size()));
    for (uint64_t x : v) put_u64(out, x);
}
std::vector<uint64_t> read_fes(const uint8_t*& p, const uint8_t* end, uint32_t maxn) {
    uint32_t n = get_u32(p, end);
    if (n > maxn) throw Error("too many field elements");
    std::vector<uint64_t> v;
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t x = get_u64(p, end);
        if (x >= kP) throw Error("non-canonical field element");
        v.push_back(x);
    }
    return v;
}

std::vector<uint8_t> serialize_body(const ProofBody& b) {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', '.', 'v', '1'};
    out.push_back(static_cast<uint8_t>(b.air));
    write_fes(out, b.public_inputs);
    out.insert(out.end(), b.trace_root.begin(), b.trace_root.end());
    out.insert(out.end(), b.comp_root.begin(), b.comp_root.end());
    out.insert(out.end(), b.deep_root.begin(), b.deep_root.end());
    write_fes(out, b.ood_cur);
    write_fes(out, b.ood_nxt);
    put_u64(out, b.ood_comp);
    put_u32(out, static_cast<uint32_t>(b.fri_roots.size()));
    for (const auto& r : b.fri_roots) out.insert(out.end(), r.begin(), r.end());
    write_fes(out, b.fri_final);
    put_u32(out, static_cast<uint32_t>(b.queries.size()));
    for (const auto& q : b.queries) {
        put_u32(out, q.index);
        write_fes(out, q.cur);
        write_fes(out, q.nxt);
        write_path(out, q.cur_path);
        write_path(out, q.nxt_path);
        put_u64(out, q.composition);
        write_path(out, q.comp_path);
        put_u64(out, q.deep);
        write_path(out, q.deep_path);
        put_u64(out, q.deep_next);
        write_path(out, q.deep_next_path);
        put_u32(out, static_cast<uint32_t>(q.fri_vals.size()));
        for (size_t i = 0; i < q.fri_vals.size(); ++i) {
            put_u64(out, q.fri_vals[i]);
            put_u64(out, q.fri_sibs[i]);
            write_path(out, q.fri_paths[i]);
            write_path(out, q.fri_sib_paths[i]);
        }
    }
    return out;
}

ProofBody deserialize_body(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < 13 || std::memcmp(bytes.data(), "TACH.stark.v1", 13) != 0) throw Error("bad stark proof magic");
    const uint8_t* p = bytes.data() + 13;
    const uint8_t* end = bytes.data() + bytes.size();
    if (p >= end) throw Error("stark proof truncated");
    ProofBody b;
    uint8_t air = *p++;
    if (!is_valid_air_kind(air)) throw Error("unknown stark air");
    b.air = static_cast<AirKind>(air);
    b.public_inputs = read_fes(p, end, static_cast<uint32_t>(kStarkMaxPublicInputs));
    b.trace_root = read_hash(p, end);
    b.comp_root = read_hash(p, end);
    b.deep_root = read_hash(p, end);
    b.ood_cur = read_fes(p, end, 32);
    b.ood_nxt = read_fes(p, end, 32);
    b.ood_comp = get_u64(p, end);
    if (b.ood_comp >= kP) throw Error("non-canonical field element");
    uint32_t nf = get_u32(p, end);
    if (nf == 0 || nf > 16) throw Error("bad fri layer count");
    for (uint32_t i = 0; i < nf; ++i) b.fri_roots.push_back(read_hash(p, end));
    b.fri_final = read_fes(p, end, 64);
    uint32_t nq = get_u32(p, end);
    if (nq != kStarkFriQueries) throw Error("wrong fri query count");
    for (uint32_t qi = 0; qi < nq; ++qi) {
        QueryOpen q;
        q.index = get_u32(p, end);
        q.cur = read_fes(p, end, 32);
        q.nxt = read_fes(p, end, 32);
        q.cur_path = read_path(p, end);
        q.nxt_path = read_path(p, end);
        q.composition = get_u64(p, end);
        if (q.composition >= kP) throw Error("non-canonical field element");
        q.comp_path = read_path(p, end);
        q.deep = get_u64(p, end);
        if (q.deep >= kP) throw Error("non-canonical field element");
        q.deep_path = read_path(p, end);
        q.deep_next = get_u64(p, end);
        if (q.deep_next >= kP) throw Error("non-canonical field element");
        q.deep_next_path = read_path(p, end);
        uint32_t nl = get_u32(p, end);
        if (nl != nf) throw Error("fri layer count mismatch");
        for (uint32_t i = 0; i < nl; ++i) {
            uint64_t v = get_u64(p, end), s = get_u64(p, end);
            if (v >= kP || s >= kP) throw Error("non-canonical field element");
            q.fri_vals.push_back(v);
            q.fri_sibs.push_back(s);
            q.fri_paths.push_back(read_path(p, end));
            q.fri_sib_paths.push_back(read_path(p, end));
        }
        b.queries.push_back(std::move(q));
    }
    if (p != end) throw Error("trailing stark proof bytes");
    return b;
}

MerkleTree tree_rows(const std::vector<std::vector<uint64_t>>& cols) {
    uint32_t n = static_cast<uint32_t>(cols[0].size());
    std::vector<Hash> leaves(n);
    std::vector<uint64_t> row(cols.size());
    for (uint32_t i = 0; i < n; ++i) {
        for (size_t c = 0; c < cols.size(); ++c) row[c] = cols[c][i];
        leaves[i] = leaf_hash(row.data(), row.size());
    }
    return MerkleTree::build(leaves);
}
MerkleTree tree_evals(const std::vector<uint64_t>& ev) {
    std::vector<Hash> leaves(ev.size());
    for (size_t i = 0; i < ev.size(); ++i) leaves[i] = leaf_hash(&ev[i], 1);
    return MerkleTree::build(leaves);
}

std::vector<uint64_t> coset_coeffs_from_evals(std::vector<uint64_t> evals, uint64_t shift) {
    ntt(evals, true);
    uint64_t inv = goldilocks_inv(shift);
    uint64_t pwr = 1;
    for (size_t i = 0; i < evals.size(); ++i) {
        evals[i] = goldilocks_mul(evals[i], pwr);
        pwr = goldilocks_mul(pwr, inv);
    }
    return evals;
}

StarkProof prove_air(AirKind air, const std::vector<uint64_t>& pub, const Trace& trace, bool self_verify = true) {
    AirSpec sp = spec_for(air);
    if (trace.size() != sp.trace_len || trace[0].size() != sp.n_cols) throw Error("trace shape");
    const uint64_t shift = kGen;
    std::vector<std::vector<uint64_t>> coeffs(sp.n_cols), lde(sp.n_cols);
    for (uint32_t c = 0; c < sp.n_cols; ++c) {
        std::vector<uint64_t> evals(sp.trace_len);
        for (uint32_t r = 0; r < sp.trace_len; ++r) evals[r] = trace[r][c];
        coeffs[c] = mask_coeffs(interpolate(evals), sp.trace_len);
        lde[c] = lde_coset(coeffs[c], sp.lde_len, shift);
    }
    auto trace_tree = tree_rows(lde);

    Transcript fs;
    fs.absorb_air(air, pub);
    fs.absorb_hash(trace_tree.root());
    uint64_t alpha = fs.challenge();

    uint32_t step = sp.lde_len / sp.trace_len;
    uint64_t omega = root_of_unity(sp.lde_len);
    std::vector<uint64_t> comp(sp.lde_len);
    for (uint32_t i = 0; i < sp.lde_len; ++i) {
        std::vector<uint64_t> cur(sp.n_cols), nxt(sp.n_cols);
        for (uint32_t c = 0; c < sp.n_cols; ++c) {
            cur[c] = lde[c][i];
            nxt[c] = lde[c][(i + step) % sp.lde_len];
        }
        uint64_t x = goldilocks_mul(shift, goldilocks_pow(omega, i));
        comp[i] = composition_at(air, cur, nxt, pub, x, sp.trace_len, alpha);
    }
    auto comp_tree = tree_evals(comp);
    fs.absorb_hash(comp_tree.root());

    uint64_t z = fs.challenge();
    while (goldilocks_pow(goldilocks_mul(z, goldilocks_inv(shift)), sp.lde_len) == 1 ||
           goldilocks_pow(z, sp.trace_len) == 1) {
        z = goldilocks_add(z, 1);
    }
    uint64_t z_next = goldilocks_mul(z, root_of_unity(sp.trace_len));
    std::vector<uint64_t> ood_cur(sp.n_cols), ood_nxt(sp.n_cols);
    for (uint32_t c = 0; c < sp.n_cols; ++c) {
        ood_cur[c] = eval_poly(coeffs[c], z);
        ood_nxt[c] = eval_poly(coeffs[c], z_next);
    }
    auto comp_coeffs = coset_coeffs_from_evals(comp, shift);
    uint64_t ood_comp = eval_poly(comp_coeffs, z);

    fs.absorb_u64(z);
    for (uint64_t v : ood_cur) fs.absorb_u64(v);
    for (uint64_t v : ood_nxt) fs.absorb_u64(v);
    fs.absorb_u64(ood_comp);
    uint64_t gamma = fs.challenge();

    std::vector<uint64_t> deep(sp.lde_len);
    for (uint32_t i = 0; i < sp.lde_len; ++i) {
        uint64_t x = goldilocks_mul(shift, goldilocks_pow(omega, i));
        uint32_t in = (i + step) % sp.lde_len;
        uint64_t xn = goldilocks_mul(shift, goldilocks_pow(omega, in));
        uint64_t acc = goldilocks_mul(goldilocks_sub(comp[i], ood_comp), goldilocks_inv(goldilocks_sub(x, z)));
        uint64_t g = gamma;
        for (uint32_t c = 0; c < sp.n_cols; ++c) {
            acc = goldilocks_add(acc, goldilocks_mul(g, goldilocks_mul(goldilocks_sub(lde[c][i], ood_cur[c]),
                                                                      goldilocks_inv(goldilocks_sub(x, z)))));
            g = goldilocks_mul(g, gamma);
            acc = goldilocks_add(acc, goldilocks_mul(g, goldilocks_mul(goldilocks_sub(lde[c][in], ood_nxt[c]),
                                                                      goldilocks_inv(goldilocks_sub(xn, z_next)))));
            g = goldilocks_mul(g, gamma);
        }
        deep[i] = acc;
    }
    auto deep_tree = tree_evals(deep);
    fs.absorb_hash(deep_tree.root());

    std::vector<std::vector<uint64_t>> fri_layers;
    std::vector<MerkleTree> fri_trees;
    std::vector<Hash> fri_roots;
    std::vector<uint64_t> fri_alphas;
    std::vector<uint64_t> layer = deep;
    uint64_t cur_shift = shift;
    uint32_t cur_n = sp.lde_len;
    const uint32_t final_n = sp.lde_len / sp.degree_bound;
    while (cur_n > final_n) {
        auto tree = tree_evals(layer);
        fri_trees.push_back(tree);
        fri_roots.push_back(tree.root());
        fs.absorb_hash(tree.root());
        uint64_t fa = fs.challenge();
        fri_alphas.push_back(fa);
        uint32_t half = cur_n / 2;
        std::vector<uint64_t> next(half);
        uint64_t om = root_of_unity(cur_n);
        for (uint32_t i = 0; i < half; ++i) {
            uint64_t x = goldilocks_mul(cur_shift, goldilocks_pow(om, i));
            uint64_t fx = layer[i], fn = layer[i + half];
            uint64_t even = goldilocks_mul(goldilocks_add(fx, fn), goldilocks_inv(2));
            uint64_t odd = goldilocks_mul(goldilocks_sub(fx, fn), goldilocks_inv(goldilocks_mul(2, x)));
            next[i] = goldilocks_add(even, goldilocks_mul(fa, odd));
        }
        fri_layers.push_back(layer);
        layer = std::move(next);
        cur_shift = goldilocks_mul(cur_shift, cur_shift);
        cur_n = half;
    }
    fs.absorb_u64(layer.size());
    for (uint64_t v : layer) fs.absorb_u64(v);

    ProofBody body;
    body.air = air;
    body.public_inputs = pub;
    body.trace_root = trace_tree.root();
    body.comp_root = comp_tree.root();
    body.deep_root = deep_tree.root();
    body.ood_cur = ood_cur;
    body.ood_nxt = ood_nxt;
    body.ood_comp = ood_comp;
    body.fri_roots = fri_roots;
    body.fri_final = layer;

    for (uint32_t q = 0; q < kStarkFriQueries; ++q) {
        uint32_t idx = fs.index(sp.lde_len);
        uint32_t in = (idx + step) % sp.lde_len;
        QueryOpen qo;
        qo.index = idx;
        qo.cur.resize(sp.n_cols);
        qo.nxt.resize(sp.n_cols);
        for (uint32_t c = 0; c < sp.n_cols; ++c) {
            qo.cur[c] = lde[c][idx];
            qo.nxt[c] = lde[c][in];
        }
        qo.cur_path = trace_tree.path(idx);
        qo.nxt_path = trace_tree.path(in);
        qo.composition = comp[idx];
        qo.comp_path = comp_tree.path(idx);
        qo.deep = deep[idx];
        qo.deep_path = deep_tree.path(idx);
        qo.deep_next = deep[in];
        qo.deep_next_path = deep_tree.path(in);
        uint32_t n = sp.lde_len;
        uint32_t i = idx;
        for (size_t li = 0; li < fri_layers.size(); ++li) {
            uint32_t half = n / 2;
            uint32_t i0 = i % half;
            qo.fri_vals.push_back(fri_layers[li][i0]);
            qo.fri_sibs.push_back(fri_layers[li][i0 + half]);
            qo.fri_paths.push_back(fri_trees[li].path(i0));
            qo.fri_sib_paths.push_back(fri_trees[li].path(i0 + half));
            i = i0;
            n = half;
        }
        body.queries.push_back(std::move(qo));
        fs.absorb_u64(idx);
    }

    StarkProof proof;
    proof.air = air;
    proof.public_inputs = pub;
    proof.bytes = serialize_body(body);
    if (proof.bytes.size() > kMaxStarkProofBytes) throw Error("stark proof exceeds size limit");
    if (self_verify) {
        std::string err;
        if (!stark_verify(air, pub, proof.bytes, &err)) throw Error("internal stark verify failed: " + err);
    }
    return proof;
}

bool verify_air(AirKind air, const std::vector<uint64_t>& pub, const std::vector<uint8_t>& proof, std::string* error) {
    auto fail = [&](const std::string& m) {
        if (error) *error = m;
        return false;
    };
    try {
        if (proof.size() > kMaxStarkProofBytes) return fail("stark proof exceeds size limit");
        ProofBody b = deserialize_body(proof);
        if (b.air != air) return fail("stark air mismatch");
        if (b.public_inputs != pub) return fail("stark public inputs mismatch");
        for (uint64_t v : pub)
            if (v >= kP) return fail("non-canonical public input");
        const bool v2 = stark_public_inputs_are_v2(air, pub);
        const size_t expect_pub = air == AirKind::Fibonacci       ? 3
                                  : air == AirKind::RollupBatch   ? (v2 ? kRollupBatchPublicInputsV2 : kRollupBatchPublicInputsV1)
                                  : air == AirKind::RollupWithdraw ? (v2 ? kRollupWithdrawPublicInputsV2 : kRollupWithdrawPublicInputsV1)
                                                                   : (v2 ? kShieldedSpendPublicInputsV2 : kShieldedSpendPublicInputsV1);
        if (air != AirKind::Fibonacci && !v2) {
            const size_t v1 = air == AirKind::RollupBatch     ? kRollupBatchPublicInputsV1
                              : air == AirKind::RollupWithdraw ? kRollupWithdrawPublicInputsV1
                                                               : kShieldedSpendPublicInputsV1;
            if (pub.size() != v1) return fail("stark public input count mismatch");
        }
        if (pub.size() != expect_pub) return fail("stark public input count mismatch");
        if (v2 && pub[0] != kStarkPublicInputRuleV2) return fail("stark public input rule version mismatch");
        const std::vector<uint64_t> cpub = stark_air_constraint_inputs(air, pub);
        if (air == AirKind::ShieldedSpend) {
            if (cpub[4] > kMaxShieldedAmount || cpub[5] > kMaxShieldedAmount)
                return fail("shielded public fee/withdraw exceeds 60-bit range");
        }
        AirSpec sp = spec_for(air);
        if (b.ood_cur.size() != sp.n_cols || b.ood_nxt.size() != sp.n_cols) return fail("ood width");
        const uint32_t final_n = sp.lde_len / sp.degree_bound;
        if (b.fri_final.size() != final_n) return fail("fri final size");
        for (uint64_t v : b.fri_final)
            if (v != b.fri_final[0]) return fail("FRI low-degree check failed: final layer is not constant");

        Transcript fs;
        fs.absorb_air(air, pub);
        fs.absorb_hash(b.trace_root);
        uint64_t alpha = fs.challenge();
        fs.absorb_hash(b.comp_root);
        uint64_t z = fs.challenge();
        const uint64_t shift = kGen;
        while (goldilocks_pow(goldilocks_mul(z, goldilocks_inv(shift)), sp.lde_len) == 1 ||
               goldilocks_pow(z, sp.trace_len) == 1) {
            z = goldilocks_add(z, 1);
        }

        uint64_t expect = composition_at(air, b.ood_cur, b.ood_nxt, pub, z, sp.trace_len, alpha);
        if (expect != b.ood_comp) return fail("AIR constraint / DEEP out-of-domain check failed");

        fs.absorb_u64(z);
        for (uint64_t v : b.ood_cur) fs.absorb_u64(v);
        for (uint64_t v : b.ood_nxt) fs.absorb_u64(v);
        fs.absorb_u64(b.ood_comp);
        uint64_t gamma = fs.challenge();
        fs.absorb_hash(b.deep_root);

        std::vector<uint64_t> fri_alphas;
        uint32_t expect_layers = 0;
        for (uint32_t n = sp.lde_len; n > final_n; n >>= 1) ++expect_layers;
        if (b.fri_roots.size() != expect_layers) return fail("FRI layer count");
        for (Hash r : b.fri_roots) {
            fs.absorb_hash(r);
            fri_alphas.push_back(fs.challenge());
        }
        fs.absorb_u64(b.fri_final.size());
        for (uint64_t v : b.fri_final) fs.absorb_u64(v);

        uint64_t omega = root_of_unity(sp.lde_len);
        uint32_t step = sp.lde_len / sp.trace_len;
        uint64_t z_next = goldilocks_mul(z, root_of_unity(sp.trace_len));

        for (const auto& q : b.queries) {
            uint32_t idx = fs.index(sp.lde_len);
            if (q.index != idx) return fail("FRI query index mismatch");
            if (q.cur.size() != sp.n_cols || q.nxt.size() != sp.n_cols) return fail("query width");
            uint32_t in = (idx + step) % sp.lde_len;
            if (!merkle_verify(leaf_hash(q.cur.data(), q.cur.size()), idx, sp.lde_len, q.cur_path, b.trace_root))
                return fail("trace Merkle path rejected");
            if (!merkle_verify(leaf_hash(q.nxt.data(), q.nxt.size()), in, sp.lde_len, q.nxt_path, b.trace_root))
                return fail("next-row Merkle path rejected");
            if (!merkle_verify(leaf_hash(&q.composition, 1), idx, sp.lde_len, q.comp_path, b.comp_root))
                return fail("composition Merkle path rejected");
            if (!merkle_verify(leaf_hash(&q.deep, 1), idx, sp.lde_len, q.deep_path, b.deep_root))
                return fail("DEEP Merkle path rejected");
            if (!merkle_verify(leaf_hash(&q.deep_next, 1), in, sp.lde_len, q.deep_next_path, b.deep_root))
                return fail("DEEP next Merkle path rejected");

            uint64_t x = goldilocks_mul(shift, goldilocks_pow(omega, idx));
            uint64_t xn = goldilocks_mul(shift, goldilocks_pow(omega, in));
            uint64_t crecomp = composition_at(air, q.cur, q.nxt, pub, x, sp.trace_len, alpha);
            if (crecomp != q.composition) return fail("AIR constraint check failed at query");

            uint64_t acc = goldilocks_mul(goldilocks_sub(q.composition, b.ood_comp), goldilocks_inv(goldilocks_sub(x, z)));
            uint64_t g = gamma;
            for (uint32_t c = 0; c < sp.n_cols; ++c) {
                acc = goldilocks_add(acc, goldilocks_mul(g, goldilocks_mul(goldilocks_sub(q.cur[c], b.ood_cur[c]),
                                                                          goldilocks_inv(goldilocks_sub(x, z)))));
                g = goldilocks_mul(g, gamma);
                acc = goldilocks_add(acc, goldilocks_mul(g, goldilocks_mul(goldilocks_sub(q.nxt[c], b.ood_nxt[c]),
                                                                          goldilocks_inv(goldilocks_sub(xn, z_next)))));
                g = goldilocks_mul(g, gamma);
            }
            if (acc != q.deep) return fail("DEEP evaluation check failed");

            uint32_t n = sp.lde_len;
            uint32_t i = idx;
            uint64_t cur_shift = shift;
            uint64_t folded = q.deep;
            for (size_t layer = 0; layer < b.fri_roots.size(); ++layer) {
                uint32_t half = n / 2;
                uint32_t i0 = i % half;
                if (!merkle_verify(leaf_hash(&q.fri_vals[layer], 1), i0, n, q.fri_paths[layer], b.fri_roots[layer]))
                    return fail("FRI Merkle path rejected");
                if (!merkle_verify(leaf_hash(&q.fri_sibs[layer], 1), i0 + half, n, q.fri_sib_paths[layer], b.fri_roots[layer]))
                    return fail("FRI sibling Merkle path rejected");
                if (layer == 0) {
                    if (i < half) {
                        if (q.fri_vals[layer] != q.deep) return fail("FRI opening does not match DEEP");
                    } else if (q.fri_sibs[layer] != q.deep) {
                        return fail("FRI opening does not match DEEP");
                    }
                } else if ((i < half && q.fri_vals[layer] != folded) || (i >= half && q.fri_sibs[layer] != folded)) {
                    return fail("FRI folding consistency failed");
                }
                uint64_t om = root_of_unity(n);
                uint64_t xx = goldilocks_mul(cur_shift, goldilocks_pow(om, i0));
                uint64_t fx = q.fri_vals[layer], fn = q.fri_sibs[layer];
                uint64_t even = goldilocks_mul(goldilocks_add(fx, fn), goldilocks_inv(2));
                uint64_t odd = goldilocks_mul(goldilocks_sub(fx, fn), goldilocks_inv(goldilocks_mul(2, xx)));
                folded = goldilocks_add(even, goldilocks_mul(fri_alphas[layer], odd));
                i = i0;
                n = half;
                cur_shift = goldilocks_mul(cur_shift, cur_shift);
            }
            if (folded != b.fri_final[i]) return fail("FRI final folding check failed");
            fs.absorb_u64(q.index);
        }
        if (error) error->clear();
        return true;
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}

}  // namespace

const char* air_kind_str(AirKind k) {
    switch (k) {
        case AirKind::Fibonacci: return "fibonacci";
        case AirKind::RollupBatch: return "rollup_batch";
        case AirKind::RollupWithdraw: return "rollup_withdraw";
        case AirKind::ShieldedSpend: return "shielded_spend";
    }
    return "unknown";
}
bool is_valid_air_kind(uint8_t k) { return k >= 1 && k <= 4; }

Hash stark_vk_commitment(AirKind air) {
    AirSpec sp = spec_for(air);
    std::vector<uint8_t> b{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 'r', 'k', '.', 'v', 'k', '.', 'v', '2'};
    b.push_back(static_cast<uint8_t>(air));
    put_u32(b, sp.trace_len);
    put_u32(b, sp.n_cols);
    put_u32(b, sp.lde_len);
    put_u32(b, sp.degree_bound);
    put_u32(b, kStarkFriQueries);
    if (air == AirKind::RollupWithdraw || air == AirKind::ShieldedSpend) {
        const auto& ps = preprocessed_for(air);
        b.insert(b.end(), ps.digest.begin(), ps.digest.end());
    }
    return sha256(b);
}

uint64_t goldilocks_reduce(uint64_t x) {
    if (x >= kGoldilocksModulus) x -= kGoldilocksModulus;
    if (x >= kGoldilocksModulus) x -= kGoldilocksModulus;
    return x;
}
uint64_t goldilocks_add(uint64_t a, uint64_t b) {
    __uint128_t s = static_cast<__uint128_t>(a) + b;
    if (s >= kGoldilocksModulus) s -= kGoldilocksModulus;
    if (s >= kGoldilocksModulus) s -= kGoldilocksModulus;
    return static_cast<uint64_t>(s);
}
uint64_t goldilocks_sub(uint64_t a, uint64_t b) { return a >= b ? a - b : a + kGoldilocksModulus - b; }
uint64_t goldilocks_mul(uint64_t a, uint64_t b) { return reduce128(static_cast<__uint128_t>(a) * b); }
uint64_t goldilocks_pow(uint64_t a, uint64_t e) {
    uint64_t r = 1;
    a %= kGoldilocksModulus;
    while (e) {
        if (e & 1) r = goldilocks_mul(r, a);
        a = goldilocks_mul(a, a);
        e >>= 1;
    }
    return r;
}
uint64_t goldilocks_inv(uint64_t a) {
    if (a % kGoldilocksModulus == 0) throw Error("goldilocks inverse of zero");
    return goldilocks_pow(a, kGoldilocksModulus - 2);
}

uint64_t hash_to_field(const Hash& h) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(h[i]) << (8 * i);
    return goldilocks_reduce(v);
}
void hash_to_limbs(const Hash& h, uint64_t out[4]) {
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int j = 0; j < 8; ++j) v |= static_cast<uint64_t>(h[i * 8 + j]) << (8 * j);
        out[i] = goldilocks_reduce(v);
    }
}
void id20_to_limbs(const Id20& id, uint64_t out[3]) {
    uint64_t a = 0, b = 0, c = 0;
    for (int j = 0; j < 8; ++j) a |= static_cast<uint64_t>(id[j]) << (8 * j);
    for (int j = 0; j < 8; ++j) b |= static_cast<uint64_t>(id[8 + j]) << (8 * j);
    for (int j = 0; j < 4; ++j) c |= static_cast<uint64_t>(id[16 + j]) << (8 * j);
    out[0] = goldilocks_reduce(a);
    out[1] = goldilocks_reduce(b);
    out[2] = goldilocks_reduce(c);
}
bool stark_public_inputs_are_v2(AirKind air, const std::vector<uint64_t>& pub) {
    if (air == AirKind::RollupBatch) return pub.size() == kRollupBatchPublicInputsV2;
    if (air == AirKind::RollupWithdraw) return pub.size() == kRollupWithdrawPublicInputsV2;
    if (air == AirKind::ShieldedSpend) return pub.size() == kShieldedSpendPublicInputsV2;
    return false;
}
std::vector<uint64_t> stark_air_constraint_inputs(AirKind air, const std::vector<uint64_t>& pub) {
    if (!stark_public_inputs_are_v2(air, pub)) return pub;
    if (air == AirKind::RollupBatch) {
        // [rule, old0..3, new0..3, da0..3, tx_count, id0, id1, id2]
        return {pub[1], pub[5], pub[9], pub[13]};
    }
    if (air == AirKind::RollupWithdraw) {
        // [rule, state0..3, recv0..3, amount, authority, nullifier, id0, id1, id2]
        return {pub[1], pub[5], pub[9], pub[10], pub[11]};
    }
    if (air == AirKind::ShieldedSpend) {
        // [rule, root, nul, c0, c1, fee, withdraw, recv0..3, domain]
        return {pub[1], pub[2], pub[3], pub[4], pub[5], pub[6], pub[7], pub[11]};
    }
    return pub;
}
Hash field_to_hash(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    Hash h{};
    uint64_t xs[4] = {a, b, c, d};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 8; ++j) h[i * 8 + j] = static_cast<uint8_t>(xs[i] >> (8 * j));
    return h;
}

uint64_t rescue_hash2(uint64_t a, uint64_t b) {
    uint64_t s0 = goldilocks_reduce(a), s1 = goldilocks_reduce(b);
    for (uint32_t r = 0; r < kRescueRounds; ++r) rescue_round(s0, s1, r);
    return s0;
}
uint64_t rescue_hash_u64s(const uint64_t* vals, size_t n) {
    uint64_t acc = 0x54414348ULL;
    for (size_t i = 0; i < n; ++i) acc = rescue_hash2(acc, vals[i]);
    return acc;
}

uint64_t owner_from_sk(uint64_t sk) { return rescue_hash2(goldilocks_reduce(sk), 0x4f574e52ULL); }
uint64_t note_commitment(uint64_t owner, uint64_t amount, uint64_t blinding) {
    return rescue_hash2(rescue_hash2(goldilocks_reduce(owner), goldilocks_reduce(amount)), goldilocks_reduce(blinding));
}
uint64_t note_nullifier(uint64_t sk, uint64_t commitment, uint64_t leaf_index) {
    return rescue_hash2(goldilocks_reduce(sk), rescue_hash2(goldilocks_reduce(commitment), goldilocks_reduce(leaf_index)));
}

uint64_t shielded_domain_tag(std::string_view chain_id, bool is_unshield) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 'h', 'i', 'e', 'l', 'd', '.', 'v', '2', ':'};
    const char* mode = is_unshield ? "unshield:" : "transfer:";
    buf.insert(buf.end(), mode, mode + std::strlen(mode));
    buf.insert(buf.end(), chain_id.begin(), chain_id.end());
    return hash_to_field(sha256(buf));
}

uint64_t rollup_withdraw_nullifier(uint64_t state_acc, uint64_t recipient_acc, uint64_t amount, uint64_t secret,
                                   uint64_t nonce) {
    uint64_t mid = rescue_hash2(goldilocks_reduce(state_acc), goldilocks_reduce(recipient_acc));
    uint64_t mid2 = rescue_hash2(mid, goldilocks_reduce(amount));
    return rescue_hash2(goldilocks_add(goldilocks_reduce(secret), goldilocks_reduce(nonce)), mid2);
}

uint64_t rollup_fold_batch(uint64_t old_acc, uint64_t da_mix, const std::vector<uint64_t>& steps,
                           uint64_t tx_count) {
    uint64_t alpha = goldilocks_add(goldilocks_add(goldilocks_reduce(da_mix), 7),
                                    goldilocks_mul(goldilocks_reduce(tx_count), 17));
    uint64_t acc = goldilocks_reduce(old_acc);
    for (uint64_t s : steps) acc = goldilocks_add(goldilocks_mul(acc, alpha), goldilocks_reduce(s));
    return acc;
}

std::vector<uint64_t> fibonacci_public_inputs(uint64_t a0, uint64_t a1) {
    auto t = build_fib_trace(a0, a1);
    return {goldilocks_reduce(a0), goldilocks_reduce(a1), t.back()[1]};
}
std::vector<uint64_t> rollup_batch_public_inputs(uint64_t old_acc, uint64_t new_acc, uint64_t da_mix, uint64_t tx_count) {
    return {goldilocks_reduce(old_acc), goldilocks_reduce(new_acc), goldilocks_reduce(da_mix), goldilocks_reduce(tx_count)};
}
std::vector<uint64_t> rollup_withdraw_public_inputs(uint64_t state_acc, uint64_t recipient_acc, uint64_t amount,
                                                    uint64_t authority, uint64_t nullifier) {
    return {goldilocks_reduce(state_acc), goldilocks_reduce(recipient_acc), goldilocks_reduce(amount),
            goldilocks_reduce(authority), goldilocks_reduce(nullifier)};
}
std::vector<uint64_t> shielded_spend_public_inputs(uint64_t merkle_root, uint64_t nullifier, uint64_t commit_out0,
                                                   uint64_t commit_out1, uint64_t fee, uint64_t withdraw_amount,
                                                   uint64_t receiver_field, uint64_t domain_tag) {
    return {goldilocks_reduce(merkle_root), goldilocks_reduce(nullifier), goldilocks_reduce(commit_out0),
            goldilocks_reduce(commit_out1), goldilocks_reduce(fee), goldilocks_reduce(withdraw_amount),
            goldilocks_reduce(receiver_field), goldilocks_reduce(domain_tag)};
}

namespace {
void append_hash_limbs(std::vector<uint64_t>& out, const Hash& h) {
    uint64_t limbs[4];
    hash_to_limbs(h, limbs);
    out.insert(out.end(), limbs, limbs + 4);
}
void append_id20_limbs(std::vector<uint64_t>& out, const Id20& id) {
    uint64_t limbs[3];
    id20_to_limbs(id, limbs);
    out.insert(out.end(), limbs, limbs + 3);
}
}  // namespace

std::vector<uint64_t> rollup_batch_public_inputs_v2(const Hash& old_root, const Hash& new_root, const Hash& da,
                                                    uint64_t tx_count, const Id20& rollup_id) {
    std::vector<uint64_t> pub{ kStarkPublicInputRuleV2 };
    append_hash_limbs(pub, old_root);
    append_hash_limbs(pub, new_root);
    append_hash_limbs(pub, da);
    pub.push_back(goldilocks_reduce(tx_count));
    append_id20_limbs(pub, rollup_id);
    return pub;
}
std::vector<uint64_t> rollup_withdraw_public_inputs_v2(const Hash& state_root, const Hash& recipient, uint64_t amount,
                                                       uint64_t authority, uint64_t nullifier, const Id20& rollup_id) {
    std::vector<uint64_t> pub{ kStarkPublicInputRuleV2 };
    append_hash_limbs(pub, state_root);
    append_hash_limbs(pub, recipient);
    pub.push_back(goldilocks_reduce(amount));
    pub.push_back(goldilocks_reduce(authority));
    pub.push_back(goldilocks_reduce(nullifier));
    append_id20_limbs(pub, rollup_id);
    return pub;
}
std::vector<uint64_t> shielded_spend_public_inputs_v2(uint64_t merkle_root, uint64_t nullifier, uint64_t commit_out0,
                                                      uint64_t commit_out1, uint64_t fee, uint64_t withdraw_amount,
                                                      const Hash& receiver, uint64_t domain_tag) {
    std::vector<uint64_t> pub{kStarkPublicInputRuleV2,
                              goldilocks_reduce(merkle_root),
                              goldilocks_reduce(nullifier),
                              goldilocks_reduce(commit_out0),
                              goldilocks_reduce(commit_out1),
                              goldilocks_reduce(fee),
                              goldilocks_reduce(withdraw_amount)};
    append_hash_limbs(pub, receiver);
    pub.push_back(goldilocks_reduce(domain_tag));
    return pub;
}

StarkProof stark_prove_fibonacci(const FibonacciWitness& w) {
    auto pub = fibonacci_public_inputs(w.a0, w.a1);
    return prove_air(AirKind::Fibonacci, pub, build_fib_trace(w.a0, w.a1));
}
StarkProof stark_prove_rollup_batch(const RollupBatchWitness& w, uint64_t tx_count) {
    auto trace = build_rollup_trace(w, tx_count);
    auto pub = rollup_batch_public_inputs(w.old_acc, trace.back()[0], w.da_mix, tx_count);
    return prove_air(AirKind::RollupBatch, pub, trace);
}
StarkProof stark_prove_rollup_withdraw(const RollupWithdrawWitness& w) {
    uint64_t nullifier = 0;
    auto trace = build_withdraw_trace(w, nullifier);
    uint64_t authority = rescue_hash2(goldilocks_reduce(w.secret), 0x57495448ULL);
    auto pub = rollup_withdraw_public_inputs(w.state_acc, w.recipient_acc, w.amount, authority, nullifier);
    return prove_air(AirKind::RollupWithdraw, pub, trace);
}
StarkProof stark_prove_shielded_spend(const ShieldedSpendWitness& w, uint64_t merkle_root) {
    uint64_t nul = 0, c0 = 0, c1 = 0;
    auto trace = build_shielded_trace(w, merkle_root, nul, c0, c1);
    auto pub = shielded_spend_public_inputs(merkle_root, nul, c0, c1, w.fee, w.withdraw_amount,
                                            w.receiver_field, w.domain_tag);
    debug_shielded_constraints(trace, pub);
    return prove_air(AirKind::ShieldedSpend, pub, trace);
}
StarkProof stark_prove_rollup_batch_v2(const RollupBatchWitness& w, uint64_t tx_count, const Hash& old_root,
                                       const Hash& new_root, const Hash& da, const Id20& rollup_id) {
    if (hash_to_field(old_root) != goldilocks_reduce(w.old_acc)) throw Error("v2 batch old root limb mismatch");
    if (hash_to_field(da) != goldilocks_reduce(w.da_mix)) throw Error("v2 batch DA limb mismatch");
    auto trace = build_rollup_trace(w, tx_count);
    if (hash_to_field(new_root) != trace.back()[0]) throw Error("v2 batch new root limb mismatch");
    auto pub = rollup_batch_public_inputs_v2(old_root, new_root, da, tx_count, rollup_id);
    return prove_air(AirKind::RollupBatch, pub, trace);
}
StarkProof stark_prove_rollup_withdraw_v2(const RollupWithdrawWitness& w, const Hash& state_root, const Hash& recipient,
                                          const Id20& rollup_id) {
    if (hash_to_field(state_root) != goldilocks_reduce(w.state_acc)) throw Error("v2 withdraw state limb mismatch");
    if (hash_to_field(recipient) != goldilocks_reduce(w.recipient_acc)) throw Error("v2 withdraw recipient limb mismatch");
    uint64_t nullifier = 0;
    auto trace = build_withdraw_trace(w, nullifier);
    uint64_t authority = rescue_hash2(goldilocks_reduce(w.secret), 0x57495448ULL);
    auto pub = rollup_withdraw_public_inputs_v2(state_root, recipient, w.amount, authority, nullifier, rollup_id);
    return prove_air(AirKind::RollupWithdraw, pub, trace);
}
StarkProof stark_prove_shielded_spend_v2(const ShieldedSpendWitness& w, uint64_t merkle_root, const Hash& receiver) {
    if (hash_to_field(receiver) != goldilocks_reduce(w.receiver_field) &&
        !(w.receiver_field == 0 && receiver == Hash{})) {
        throw Error("v2 shielded receiver limb mismatch");
    }
    uint64_t nul = 0, c0 = 0, c1 = 0;
    auto trace = build_shielded_trace(w, merkle_root, nul, c0, c1);
    auto pub = shielded_spend_public_inputs_v2(merkle_root, nul, c0, c1, w.fee, w.withdraw_amount, receiver, w.domain_tag);
    debug_shielded_constraints(trace, pub);
    return prove_air(AirKind::ShieldedSpend, pub, trace);
}
StarkProof testing_stark_prove_raw(AirKind air, const std::vector<uint64_t>& pub,
                                   const std::vector<std::vector<uint64_t>>& trace) {
    return prove_air(air, pub, trace, false);
}

bool stark_verify(AirKind air, const std::vector<uint64_t>& public_inputs, const std::vector<uint8_t>& proof,
                  std::string* error) {
    return verify_air(air, public_inputs, proof, error);
}
std::vector<uint8_t> stark_proof_to_bytes(const StarkProof& proof) { return proof.bytes; }
StarkProof stark_proof_from_bytes(const std::vector<uint8_t>& bytes) {
    ProofBody b = deserialize_body(bytes);
    StarkProof p;
    p.air = b.air;
    p.public_inputs = b.public_inputs;
    p.bytes = bytes;
    return p;
}

ShieldedTree::ShieldedTree() { root_ = empty_root(); }
uint64_t ShieldedTree::empty_root() {
    uint64_t z = 0;
    for (uint32_t d = 0; d < kShieldedTreeDepth; ++d) z = rescue_hash2(z, z);
    return z;
}
void ShieldedTree::append(uint64_t commitment) {
    if (next_index_ >= (1u << kShieldedTreeDepth)) throw Error("shielded tree is full");
    leaves_.push_back(goldilocks_reduce(commitment));
    ++next_index_;
    rebuild();
}
void ShieldedTree::restore(std::vector<uint64_t> leaves) {
    if (leaves.size() > (1u << kShieldedTreeDepth)) throw Error("shielded tree is full");
    leaves_ = std::move(leaves);
    for (auto& leaf : leaves_) leaf = goldilocks_reduce(leaf);
    next_index_ = leaves_.size();
    // An empty tree does not need the full 2^16-wide node table. Snapshot and
    // undo restore used to rebuild that table for every copied WorldState.
    if (leaves_.empty()) {
        levels_.clear();
        root_ = empty_root();
        return;
    }
    rebuild();
}
void ShieldedTree::rebuild() {
    levels_.assign(kShieldedTreeDepth + 1, {});
    uint32_t width = 1u << kShieldedTreeDepth;
    levels_[0].assign(width, 0);
    for (size_t i = 0; i < leaves_.size(); ++i) levels_[0][i] = leaves_[i];
    for (uint32_t d = 0; d < kShieldedTreeDepth; ++d) {
        levels_[d + 1].resize(levels_[d].size() / 2);
        for (size_t i = 0; i < levels_[d + 1].size(); ++i)
            levels_[d + 1][i] = rescue_hash2(levels_[d][2 * i], levels_[d][2 * i + 1]);
    }
    root_ = levels_[kShieldedTreeDepth][0];
}
std::vector<uint64_t> ShieldedTree::path(uint64_t index) const {
    if (index >= next_index_) throw Error("shielded leaf index");
    std::vector<uint64_t> out;
    uint64_t i = index;
    for (uint32_t d = 0; d < kShieldedTreeDepth; ++d) {
        out.push_back(levels_[d][i ^ 1]);
        i >>= 1;
    }
    return out;
}

}  // namespace tachyoncoin
