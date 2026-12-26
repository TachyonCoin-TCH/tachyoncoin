#include "tachyoncoin/types.hpp"
#include "tachyoncoin/hashstats.hpp"

#include <atomic>
#include <cstring>

namespace tachyoncoin {
namespace {

std::atomic<uint64_t> g_hashes_tried{0};

using Limbs = std::array<uint64_t, 4>;

Limbs target_limbs(const Hash& target) {
    Limbs limbs{};
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 0; b < 8; ++b) v = (v << 8) | target[i * 8 + b];
        limbs[3 - i] = v;
    }
    return limbs;
}

Hash limbs_to_be(const Limbs& limbs) {
    Hash out{};
    for (int i = 0; i < 4; ++i) {
        uint64_t v = limbs[3 - i];
        for (int b = 7; b >= 0; --b) {
            out[i * 8 + (7 - b)] = static_cast<uint8_t>(v >> (8 * b));
        }
    }
    return out;
}

std::optional<Limbs> mul_div_256(Limbs value, uint64_t mul, uint64_t div) {
    if (div == 0) return std::nullopt;
    uint64_t wide[5]{};
    u128 carry = 0;
    for (int i = 0; i < 4; ++i) {
        u128 prod = static_cast<u128>(value[i]) * mul + carry;
        wide[i] = static_cast<uint64_t>(prod);
        carry = prod >> 64;
    }
    wide[4] = static_cast<uint64_t>(carry);
    u128 rem = 0;
    uint64_t quot[5]{};
    for (int i = 4; i >= 0; --i) {
        u128 cur = (rem << 64) | wide[i];
        quot[i] = static_cast<uint64_t>(cur / div);
        rem = cur % div;
    }
    if (quot[4] != 0) return std::nullopt;
    return Limbs{quot[0], quot[1], quot[2], quot[3]};
}

uint64_t add_u64(Limbs& limbs, uint64_t add) {
    u128 carry = add;
    for (auto& limb : limbs) {
        u128 sum = static_cast<u128>(limb) + carry;
        limb = static_cast<uint64_t>(sum);
        carry = sum >> 64;
        if (carry == 0) break;
    }
    return static_cast<uint64_t>(carry);
}

bool shl1(Limbs& limbs) {
    uint64_t carry = 0;
    for (auto& limb : limbs) {
        uint64_t next = limb >> 63;
        limb = (limb << 1) | carry;
        carry = next;
    }
    return carry == 1;
}

bool ge(const Limbs& a, const Limbs& b) {
    for (int i = 3; i >= 0; --i) {
        if (a[i] < b[i]) return false;
        if (a[i] > b[i]) return true;
    }
    return true;
}

void sub(Limbs& a, const Limbs& b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t v1 = a[i] - b[i];
        bool b1 = a[i] < b[i];
        uint64_t v2 = v1 - borrow;
        bool b2 = v1 < borrow;
        a[i] = v2;
        borrow = (b1 || b2) ? 1 : 0;
    }
}

Limbs div_pow2_256(Limbs divisor) {
    Limbs quot{};
    Limbs rem{};
    rem[0] = 1;
    for (int i = 0; i < 256; ++i) {
        shl1(quot);
        bool overflow = shl1(rem);
        if (overflow || ge(rem, divisor)) {
            sub(rem, divisor);
            quot[0] |= 1;
        }
    }
    return quot;
}

}  // namespace

Hash compact_to_target(uint32_t bits) {
    // Reject negative compact targets (sign bit 0x00800000 set).
    if ((bits & 0x00800000u) != 0) return Hash{};
    size_t size = (bits >> 24) & 0xff;
    uint32_t word = bits & 0x007fffff;
    Hash target{};
    if (size <= 3 || word == 0 || size > 32) {
        if (size > 0 && size <= 3 && word != 0) {
            uint32_t mantissa = word >> (8 * (3 - static_cast<int>(size)));
            target[28] = static_cast<uint8_t>(mantissa >> 24);
            target[29] = static_cast<uint8_t>(mantissa >> 16);
            target[30] = static_cast<uint8_t>(mantissa >> 8);
            target[31] = static_cast<uint8_t>(mantissa);
        }
        return target;
    }
    size_t shift = size - 3;
    uint8_t be[4] = {static_cast<uint8_t>(word >> 24), static_cast<uint8_t>(word >> 16),
                     static_cast<uint8_t>(word >> 8), static_cast<uint8_t>(word)};
    uint8_t mantissa[3] = {be[1], be[2], be[3]};
    size_t start = 32 - 3 - shift;
    for (int i = 0; i < 3; ++i) target[start + i] = mantissa[i];
    return target;
}

uint32_t target_to_compact(const Hash& target) {
    int size = 32;
    while (size > 0 && target[32 - size] == 0) --size;
    if (size == 0) return 0;
    int start = 32 - size;
    uint8_t mantissa[3]{};
    for (int i = 0; i < 3; ++i) {
        if (start + i < 32) mantissa[i] = target[start + i];
    }
    if (mantissa[0] & 0x80) {
        uint8_t n0 = 0, n1 = mantissa[0], n2 = mantissa[1];
        mantissa[0] = n0;
        mantissa[1] = n1;
        mantissa[2] = n2;
        ++size;
    }
    uint32_t word = (uint32_t(mantissa[0]) << 16) | (uint32_t(mantissa[1]) << 8) | mantissa[2];
    return (static_cast<uint32_t>(size) << 24) | word;
}

bool hash_meets_target(const Hash& hash_raw, const Hash& target) {
    for (int i = 0; i < 32; ++i) {
        uint8_t hb = hash_raw[31 - i];
        uint8_t tb = target[i];
        if (hb < tb) return true;
        if (hb > tb) return false;
    }
    return true;
}

bool header_meets(const uint8_t* header, size_t n, uint32_t bits) {
    return hash_meets_target(sha256d(header, n), compact_to_target(bits));
}

uint32_t retarget_bits(uint32_t previous_bits, int64_t actual_timespan, const PowParams& params) {
    int64_t target_timespan = static_cast<int64_t>(params.target_timespan());
    if (target_timespan <= 0) return previous_bits;
    int64_t min_span = target_timespan / 4;
    int64_t max_span = target_timespan * 4;
    int64_t span = actual_timespan;
    if (span < min_span) span = min_span;
    if (span > max_span) span = max_span;
    if (span < 1) span = 1;
    auto limbs = mul_div_256(target_limbs(compact_to_target(previous_bits)), static_cast<uint64_t>(span),
                             static_cast<uint64_t>(target_timespan));
    if (!limbs) return params.pow_limit_bits;
    Hash be = limbs_to_be(*limbs);
    Hash limit = compact_to_target(params.pow_limit_bits);
    if (be > limit || be == Hash{}) be = limit;
    return target_to_compact(be);
}

Hash block_work(uint32_t bits) {
    auto limbs = target_limbs(compact_to_target(bits));
    uint64_t carry = add_u64(limbs, 1);
    if (carry != 0 || limbs == Limbs{}) return Hash{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    return limbs_to_be(div_pow2_256(limbs));
}

Hash add_work(const Hash& a, const Hash& b) {
    Hash out{};
    uint16_t carry = 0;
    for (int i = 31; i >= 0; --i) {
        uint16_t sum = uint16_t(a[i]) + uint16_t(b[i]) + carry;
        out[i] = static_cast<uint8_t>(sum & 0xff);
        carry = sum >> 8;
    }
    return out;
}

std::optional<uint32_t> mine_nonce(uint8_t* header, size_t n, uint32_t bits) {
    if (n < kHeaderLen) return std::nullopt;
    Hash target = compact_to_target(bits);
    uint64_t pending = 0;  // hashes tried since the last flush to the shared counter
    for (uint32_t nonce = 0; nonce < 4'000'000u; ++nonce) {
        header[kNonceOffset] = static_cast<uint8_t>(nonce);
        header[kNonceOffset + 1] = static_cast<uint8_t>(nonce >> 8);
        header[kNonceOffset + 2] = static_cast<uint8_t>(nonce >> 16);
        header[kNonceOffset + 3] = static_cast<uint8_t>(nonce >> 24);
        bool hit = hash_meets_target(sha256d(header, n), target);
        ++pending;
        if (hit) {
            g_hashes_tried.fetch_add(pending, std::memory_order_relaxed);
            return nonce;
        }
        if (pending >= 4096) {
            g_hashes_tried.fetch_add(pending, std::memory_order_relaxed);
            pending = 0;
        }
    }
    g_hashes_tried.fetch_add(pending, std::memory_order_relaxed);
    return std::nullopt;
}

uint64_t hashes_tried_total() { return g_hashes_tried.load(std::memory_order_relaxed); }
void hashes_tried_add(uint64_t n) { g_hashes_tried.fetch_add(n, std::memory_order_relaxed); }

uint64_t EmissionParams::subsidy_at(uint64_t height) const {
    if (halving_interval == 0 || initial_subsidy == 0) return 0;
    uint64_t era = height / halving_interval;
    if (era >= 63) return 0;
    return initial_subsidy >> era;
}
uint64_t EmissionParams::allowed_subsidy(uint64_t height, uint64_t already_minted) const {
    uint64_t room = max_supply > already_minted ? max_supply - already_minted : 0;
    uint64_t sub = subsidy_at(height);
    return sub < room ? sub : room;
}
uint64_t EmissionParams::next_halving_height(uint64_t height) const {
    if (halving_interval == 0) return 0;
    uint64_t era = height / halving_interval;
    return (era + 1) * halving_interval;
}
u128 EmissionParams::scheduled_supply() const {
    if (halving_interval == 0) return 0;
    return shift_sum(initial_subsidy) * static_cast<u128>(halving_interval);
}
u128 shift_sum(uint64_t reward) {
    u128 total = 0;
    while (reward > 0) {
        total += reward;
        reward >>= 1;
    }
    return total;
}
uint64_t minted_amount(uint64_t coinbase, uint64_t fees) { return coinbase > fees ? coinbase - fees : 0; }

}  // namespace tachyoncoin
