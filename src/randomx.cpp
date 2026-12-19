#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/hashstats.hpp"

#include "randomx.h"

#include <chrono>
#include <cstring>
#include <mutex>
#include <stdexcept>

namespace tachyoncoin {
namespace {

std::mutex g_mu;
RandomXMode g_mode = RandomXMode::Light;
randomx_flags g_flags = RANDOMX_FLAG_DEFAULT;
randomx_cache* g_cache = nullptr;
randomx_dataset* g_dataset = nullptr;
randomx_vm* g_vm = nullptr;
Hash g_seed{};
bool g_seed_set = false;
bool g_fast_ready = false;

randomx_flags detect_flags() {
    randomx_flags flags = randomx_get_flags();
    return flags;
}

void destroy_vm_locked() {
    if (g_vm) {
        randomx_destroy_vm(g_vm);
        g_vm = nullptr;
    }
}

void destroy_dataset_locked() {
    if (g_dataset) {
        randomx_release_dataset(g_dataset);
        g_dataset = nullptr;
    }
    g_fast_ready = false;
}

void destroy_cache_locked() {
    destroy_vm_locked();
    destroy_dataset_locked();
    if (g_cache) {
        randomx_release_cache(g_cache);
        g_cache = nullptr;
    }
    g_seed_set = false;
}

void ensure_locked(const Hash& seed) {
    if (!g_cache) {
        g_flags = detect_flags();
        g_cache = randomx_alloc_cache(g_flags);
        if (!g_cache) {
            g_flags = RANDOMX_FLAG_DEFAULT;
            g_cache = randomx_alloc_cache(g_flags);
        }
        if (!g_cache) throw Error("RandomX cache allocation failed");
    }
    if (!g_seed_set || g_seed != seed) {
        destroy_vm_locked();
        destroy_dataset_locked();
        randomx_init_cache(g_cache, seed.data(), seed.size());
        g_seed = seed;
        g_seed_set = true;
    }
    const bool want_fast = g_mode == RandomXMode::Fast;
    if (want_fast && !g_dataset) {
        g_dataset = randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT);
        if (g_dataset) {
            randomx_init_dataset(g_dataset, g_cache, 0, randomx_dataset_item_count());
            g_fast_ready = true;
        } else {
            g_fast_ready = false;
        }
    }
    if (!want_fast && g_dataset) {
        destroy_vm_locked();
        destroy_dataset_locked();
    }
    if (!g_vm) {
        randomx_flags vm_flags = g_flags;
        if (g_dataset && want_fast) {
            vm_flags |= RANDOMX_FLAG_FULL_MEM;
            g_vm = randomx_create_vm(vm_flags, nullptr, g_dataset);
        }
        if (!g_vm) {
            vm_flags = g_flags;
            g_vm = randomx_create_vm(vm_flags, g_cache, nullptr);
            g_fast_ready = false;
        }
        if (!g_vm) {
            g_vm = randomx_create_vm(RANDOMX_FLAG_DEFAULT, g_cache, nullptr);
        }
        if (!g_vm) throw Error("RandomX VM creation failed");
    }
}

}  // namespace

RandomXMode randomx_mode_from_name(std::string_view name) {
    if (name.empty() || name == "light") return RandomXMode::Light;
    if (name == "fast") return RandomXMode::Fast;
    throw Error("randomx_mode must be light or fast");
}

const char* randomx_mode_name(RandomXMode mode) {
    return mode == RandomXMode::Fast ? "fast" : "light";
}

uint64_t randomx_seed_height(uint64_t height, uint64_t activation_height) {
    if (activation_height == 0 || activation_height == kRandomXNever || height < activation_height) return 0;
    const uint64_t anchor = activation_height - 1;
    if (height < activation_height + kRandomXSeedLag) return anchor;
    const uint64_t lagged = height - kRandomXSeedLag;
    const uint64_t seed_h = lagged - (lagged % kRandomXEpochBlocks);
    if (seed_h < activation_height) return anchor;
    return seed_h;
}

Hash randomx_hash(const Hash& seed, const uint8_t* data, size_t n) {
    std::lock_guard lock(g_mu);
    ensure_locked(seed);
    Hash out{};
    randomx_calculate_hash(g_vm, data, n, out.data());
    return out;
}

bool randomx_header_meets(const Hash& seed, const uint8_t* header, size_t n, uint32_t bits) {
    return hash_meets_target(randomx_hash(seed, header, n), compact_to_target(bits));
}

std::optional<uint32_t> mine_nonce_randomx(uint8_t* header, size_t n, uint32_t bits, const Hash& seed) {
    if (n < kHeaderLen) return std::nullopt;
    Hash target = compact_to_target(bits);
    uint64_t pending = 0;
    // Bounded RandomX attempt budget per call so miners and RPC callers never stall
    // for hours on a single header: try at least 64 nonces, cap at 16,384 nonces or
    // ~5 seconds of wall time.
    constexpr uint32_t kMinAttempts = 64u;
    constexpr uint32_t kMaxAttempts = 16'384u;
    constexpr int64_t kMaxSearchMs = 5000;
    const auto started = std::chrono::steady_clock::now();
    for (uint32_t nonce = 0; nonce < kMaxAttempts; ++nonce) {
        header[kNonceOffset] = static_cast<uint8_t>(nonce);
        header[kNonceOffset + 1] = static_cast<uint8_t>(nonce >> 8);
        header[kNonceOffset + 2] = static_cast<uint8_t>(nonce >> 16);
        header[kNonceOffset + 3] = static_cast<uint8_t>(nonce >> 24);
        bool hit = hash_meets_target(randomx_hash(seed, header, n), target);
        ++pending;
        if (hit) {
            hashes_tried_add(pending);
            return nonce;
        }
        if (pending >= 8) {
            hashes_tried_add(pending);
            pending = 0;
            if (nonce + 1 >= kMinAttempts) {
                const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::steady_clock::now() - started)
                                            .count();
                if (elapsed_ms >= kMaxSearchMs) break;
            }
        }
    }
    hashes_tried_add(pending);
    return std::nullopt;
}

void randomx_set_mode(RandomXMode mode) {
    std::lock_guard lock(g_mu);
    if (g_mode == mode) return;
    destroy_vm_locked();
    if (mode == RandomXMode::Light) destroy_dataset_locked();
    g_mode = mode;
}

RandomXMode randomx_mode() {
    std::lock_guard lock(g_mu);
    return g_mode;
}

bool randomx_fast_ready() {
    std::lock_guard lock(g_mu);
    return g_fast_ready && g_dataset != nullptr;
}

Hash randomx_current_seed() {
    std::lock_guard lock(g_mu);
    return g_seed_set ? g_seed : Hash{};
}

void randomx_shutdown() {
    std::lock_guard lock(g_mu);
    destroy_cache_locked();
}

}  // namespace tachyoncoin
