#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/hashstats.hpp"

#include "randomx.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

namespace tachyoncoin {
namespace {

constexpr size_t kMaxSeedCaches = 8;

struct CacheHolder {
    randomx_cache* cache = nullptr;
    explicit CacheHolder(randomx_cache* c) : cache(c) {}
    ~CacheHolder() {
        if (cache) randomx_release_cache(cache);
    }
    CacheHolder(const CacheHolder&) = delete;
    CacheHolder& operator=(const CacheHolder&) = delete;
};

struct SeedSlot {
    Hash seed{};
    std::shared_ptr<CacheHolder> cache;
    uint64_t used = 0;
    bool occupied = false;
};

std::mutex g_mu;
RandomXMode g_mode = RandomXMode::Light;
// GB-70: lock-free mirrors for status RPCs. tachyoncoin_getmininginfo holds the
// node mutex and used to block on g_mu here, while mining threads held g_mu
// across each RandomX hash and re-took it immediately. The status call could
// starve while holding the node mutex, so every other RPC, the slot loop and
// P2P block acceptance queued behind it (local RPC timeouts, NODE OFFLINE,
// and orphan-parent timeouts that banned the IONOS seed).
std::atomic<RandomXMode> g_mode_pub{RandomXMode::Light};
std::atomic<bool> g_dataset_allocated_pub{false};
randomx_flags g_flags = RANDOMX_FLAG_DEFAULT;
SeedSlot g_slots[kMaxSeedCaches];
uint64_t g_clock = 1;
Hash g_current_seed{};
bool g_seed_set = false;

randomx_dataset* g_dataset = nullptr;
Hash g_dataset_seed{};
std::shared_ptr<CacheHolder> g_dataset_cache;
std::atomic<bool> g_fast_ready{false};
std::atomic<bool> g_fast_initing{false};
std::atomic<bool> g_stop_init{false};
std::thread g_init_thread;
std::mutex g_init_mu;
std::mutex g_prepare_mu;
Hash g_init_target{};

std::atomic<int> g_live_vms{0};

// Thread-local RandomX VMs. The destructor runs when the thread exits, including
// short-lived RPC worker threads, so a 2 MiB scratchpad cannot leak per request.
// randomx_destroy_vm only frees the VM and its scratchpad; it does not touch the
// shared cache/dataset. Destroying the VM before those globals is therefore safe
// even if process-exit order later releases the caches.
struct TlsRandomX {
    randomx_vm* light_vm = nullptr;
    Hash light_seed{};
    std::shared_ptr<CacheHolder> light_cache;
    randomx_vm* fast_vm = nullptr;
    Hash fast_seed{};
    randomx_dataset* fast_dataset = nullptr;

    ~TlsRandomX() { destroy_all(); }

    void destroy_light() {
        if (light_vm) {
            randomx_destroy_vm(light_vm);
            light_vm = nullptr;
            g_live_vms.fetch_sub(1, std::memory_order_relaxed);
        }
        light_cache.reset();
        light_seed = Hash{};
    }

    void destroy_fast() {
        if (fast_vm) {
            randomx_destroy_vm(fast_vm);
            fast_vm = nullptr;
            g_live_vms.fetch_sub(1, std::memory_order_relaxed);
        }
        fast_dataset = nullptr;
        fast_seed = Hash{};
    }

    void destroy_all() {
        destroy_light();
        destroy_fast();
    }
};

thread_local TlsRandomX tls_rx;

randomx_flags detect_flags() { return randomx_get_flags(); }

void destroy_tls_light() { tls_rx.destroy_light(); }

void destroy_tls_fast() { tls_rx.destroy_fast(); }

randomx_vm* create_vm_counted(randomx_flags flags, randomx_cache* cache, randomx_dataset* dataset) {
    randomx_vm* vm = randomx_create_vm(flags, cache, dataset);
    if (vm) g_live_vms.fetch_add(1, std::memory_order_relaxed);
    return vm;
}

void destroy_slot_locked(SeedSlot& slot) {
    slot.cache.reset();
    slot.occupied = false;
    slot.seed = Hash{};
    slot.used = 0;
}

void destroy_dataset_locked() {
    g_fast_ready.store(false);
    g_dataset_allocated_pub.store(false);
    if (g_dataset) {
        randomx_release_dataset(g_dataset);
        g_dataset = nullptr;
    }
    g_dataset_seed = Hash{};
    g_dataset_cache = nullptr;
}

SeedSlot* find_slot_locked(const Hash& seed) {
    for (auto& slot : g_slots) {
        if (slot.occupied && slot.seed == seed) return &slot;
    }
    return nullptr;
}

SeedSlot& ensure_slot_locked(const Hash& seed) {
    if (auto* hit = find_slot_locked(seed)) {
        hit->used = ++g_clock;
        g_current_seed = seed;
        g_seed_set = true;
        return *hit;
    }
    SeedSlot* victim = nullptr;
    for (auto& slot : g_slots) {
        if (!slot.occupied) {
            victim = &slot;
            break;
        }
    }
    if (!victim) {
        victim = &g_slots[0];
        for (auto& slot : g_slots) {
            if (g_dataset_cache && slot.cache == g_dataset_cache) continue;
            if (!victim->occupied || slot.used < victim->used) victim = &slot;
        }
        if (g_dataset_cache && victim->cache == g_dataset_cache) {
            for (auto& slot : g_slots) {
                if (slot.cache != g_dataset_cache) {
                    victim = &slot;
                    break;
                }
            }
        }
        destroy_slot_locked(*victim);
    }
    if (!g_flags) g_flags = detect_flags();
    randomx_cache* raw_cache = randomx_alloc_cache(g_flags);
    if (!raw_cache) {
        g_flags = RANDOMX_FLAG_DEFAULT;
        raw_cache = randomx_alloc_cache(g_flags);
    }
    if (!raw_cache) throw Error("RandomX cache allocation failed");
    randomx_init_cache(raw_cache, seed.data(), seed.size());
    victim->cache = std::make_shared<CacheHolder>(raw_cache);
    victim->seed = seed;
    victim->occupied = true;
    victim->used = ++g_clock;
    g_current_seed = seed;
    g_seed_set = true;
    return *victim;
}

randomx_vm* light_vm_for(const Hash& seed, const std::shared_ptr<CacheHolder>& holder, randomx_flags vm_flags) {
    if (tls_rx.light_vm && tls_rx.light_cache == holder && tls_rx.light_seed == seed) return tls_rx.light_vm;
    destroy_tls_light();
    tls_rx.light_vm = create_vm_counted(vm_flags, holder->cache, nullptr);
    if (!tls_rx.light_vm) tls_rx.light_vm = create_vm_counted(RANDOMX_FLAG_DEFAULT, holder->cache, nullptr);
    if (!tls_rx.light_vm) throw Error("RandomX VM creation failed");
    tls_rx.light_cache = holder;
    tls_rx.light_seed = seed;
    return tls_rx.light_vm;
}

randomx_vm* light_vm_locked(const Hash& seed) {
    SeedSlot& slot = ensure_slot_locked(seed);
    randomx_flags vm_flags = g_flags ? g_flags : detect_flags();
    return light_vm_for(seed, slot.cache, vm_flags);
}

Hash light_hash(const Hash& seed, const uint8_t* data, size_t n) {
    std::shared_ptr<CacheHolder> holder;
    randomx_flags vm_flags = RANDOMX_FLAG_DEFAULT;
    {
        std::lock_guard lock(g_mu);
        SeedSlot& slot = ensure_slot_locked(seed);
        holder = slot.cache;
        vm_flags = g_flags ? g_flags : detect_flags();
    }
    // randomx_cache is immutable after init; each thread hashes on its own VM
    // with g_mu unlocked so verification scales across CPU cores.
    randomx_vm* vm = light_vm_for(seed, holder, vm_flags);
    Hash out{};
    randomx_calculate_hash(vm, data, n, out.data());
    return out;
}

void init_dataset_range(randomx_dataset* dataset, randomx_cache* cache, unsigned long start, unsigned long count) {
    randomx_init_dataset(dataset, cache, start, count);
}

void join_init_thread() {
    std::thread worker;
    {
        std::lock_guard lock(g_init_mu);
        g_stop_init.store(true);
        if (g_init_thread.joinable()) worker = std::move(g_init_thread);
    }
    if (worker.joinable()) worker.join();
    g_stop_init.store(false);
    g_fast_initing.store(false);
}

void start_dataset_init_locked(const Hash& seed, std::shared_ptr<CacheHolder> cache) {
    if (g_mode != RandomXMode::Fast) return;
    if (g_fast_ready.load() && g_dataset && g_dataset_seed == seed) return;
    if (g_fast_initing.load() && g_init_target == seed) return;

    std::thread previous;
    {
        std::lock_guard init_lock(g_init_mu);
        g_stop_init.store(true);
        if (g_init_thread.joinable()) previous = std::move(g_init_thread);
    }
    if (previous.joinable()) previous.join();
    g_stop_init.store(false);

    {
        std::lock_guard lock(g_mu);
        destroy_dataset_locked();
        g_dataset = randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT);
        g_dataset_allocated_pub.store(g_dataset != nullptr);
        if (!g_dataset) {
            g_fast_ready.store(false);
            return;
        }
        g_dataset_seed = seed;
        g_dataset_cache = cache;
        g_init_target = seed;
    }

    g_fast_initing.store(true);
    randomx_dataset* dataset = g_dataset;
    std::shared_ptr<CacheHolder> init_cache = std::move(cache);
    Hash init_seed = seed;
    std::lock_guard init_lock(g_init_mu);
    g_init_thread = std::thread([dataset, init_cache, init_seed] {
        const unsigned long items = randomx_dataset_item_count();
        unsigned threads = std::thread::hardware_concurrency();
        if (threads == 0) threads = 1;
        if (threads > 8) threads = 8;
        std::vector<std::thread> pool;
        pool.reserve(threads);
        const unsigned long base = items / threads;
        const unsigned long rem = items % threads;
        unsigned long start = 0;
        for (unsigned i = 0; i < threads; ++i) {
            unsigned long count = base + (i < rem ? 1 : 0);
            if (count == 0) continue;
            pool.emplace_back(init_dataset_range, dataset, init_cache->cache, start, count);
            start += count;
        }
        for (auto& t : pool) t.join();
        if (g_stop_init.load()) {
            g_fast_initing.store(false);
            return;
        }
        std::lock_guard lock(g_mu);
        if (g_mode == RandomXMode::Fast && g_dataset == dataset && g_dataset_seed == init_seed) {
            g_fast_ready.store(true);
        }
        g_fast_initing.store(false);
    });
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
    return light_hash(seed, data, n);
}

bool randomx_header_meets(const Hash& seed, const uint8_t* header, size_t n, uint32_t bits) {
    return hash_meets_target(randomx_hash(seed, header, n), compact_to_target(bits));
}

Hash randomx_mine_hash(const Hash& seed, const uint8_t* data, size_t n) {
    Hash out{};
    randomx_vm* vm = nullptr;
    {
        std::lock_guard lock(g_mu);
        if (g_mode == RandomXMode::Fast && g_fast_ready.load() && g_dataset && g_dataset_seed == seed) {
            if (!tls_rx.fast_vm || tls_rx.fast_dataset != g_dataset || tls_rx.fast_seed != seed) {
                destroy_tls_fast();
                randomx_flags vm_flags = (g_flags ? g_flags : detect_flags()) | RANDOMX_FLAG_FULL_MEM;
                tls_rx.fast_vm = create_vm_counted(vm_flags, nullptr, g_dataset);
                if (tls_rx.fast_vm) {
                    tls_rx.fast_dataset = g_dataset;
                    tls_rx.fast_seed = seed;
                }
            }
            if (tls_rx.fast_vm) {
                vm = tls_rx.fast_vm;
            } else {
                vm = light_vm_locked(seed);
            }
        } else {
            vm = light_vm_locked(seed);
        }
        // Hash with the thread-local VM while g_mu protects cache/dataset lifetime.
        randomx_calculate_hash(vm, data, n, out.data());
    }
    return out;
}

bool randomx_mine_header_meets(const Hash& seed, const uint8_t* header, size_t n, uint32_t bits) {
    return hash_meets_target(randomx_mine_hash(seed, header, n), compact_to_target(bits));
}

std::optional<uint32_t> mine_nonce_randomx(uint8_t* header, size_t n, uint32_t bits, const Hash& seed) {
    if (n < kHeaderLen) return std::nullopt;
    randomx_prepare_fast(seed);
    uint64_t pending = 0;
    constexpr uint32_t kMinAttempts = 64u;
    constexpr uint32_t kMaxAttempts = 16'384u;
    constexpr int64_t kMaxSearchMs = 5000;
    const auto started = std::chrono::steady_clock::now();
    for (uint32_t nonce = 0; nonce < kMaxAttempts; ++nonce) {
        header[kNonceOffset] = static_cast<uint8_t>(nonce);
        header[kNonceOffset + 1] = static_cast<uint8_t>(nonce >> 8);
        header[kNonceOffset + 2] = static_cast<uint8_t>(nonce >> 16);
        header[kNonceOffset + 3] = static_cast<uint8_t>(nonce >> 24);
        bool hit = randomx_mine_header_meets(seed, header, n, bits);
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
    std::lock_guard prepare(g_prepare_mu);
    if (mode == RandomXMode::Light) join_init_thread();
    std::lock_guard lock(g_mu);
    if (g_mode == mode) {
        g_mode_pub.store(mode);
        return;
    }
    destroy_tls_light();
    destroy_tls_fast();
    if (mode == RandomXMode::Light) destroy_dataset_locked();
    g_mode = mode;
    g_mode_pub.store(mode);
}

RandomXMode randomx_mode() {
    // GB-70: never take g_mu here; callers may hold the node mutex.
    return g_mode_pub.load();
}

bool randomx_fast_ready() {
    return g_fast_ready.load() && g_dataset_allocated_pub.load();
}

bool randomx_fast_initializing() { return g_fast_initing.load(); }

bool randomx_dataset_allocated() {
    // GB-70: lock-free so status queries cannot stall behind mining hashes.
    return g_dataset_allocated_pub.load();
}

void randomx_prepare_fast(const Hash& seed) {
    std::lock_guard prepare(g_prepare_mu);
    std::shared_ptr<CacheHolder> cache;
    {
        std::lock_guard lock(g_mu);
        if (g_mode != RandomXMode::Fast) return;
        cache = ensure_slot_locked(seed).cache;
        if (g_fast_ready.load() && g_dataset && g_dataset_seed == seed) return;
        if (g_fast_initing.load() && g_init_target == seed) return;
    }
    start_dataset_init_locked(seed, cache);
}

Hash randomx_current_seed() {
    std::lock_guard lock(g_mu);
    return g_seed_set ? g_current_seed : Hash{};
}

void randomx_shutdown() {
    std::lock_guard prepare(g_prepare_mu);
    join_init_thread();
    std::lock_guard lock(g_mu);
    destroy_tls_light();
    destroy_tls_fast();
    destroy_dataset_locked();
    for (auto& slot : g_slots) destroy_slot_locked(slot);
    g_seed_set = false;
    g_current_seed = Hash{};
}

int randomx_live_vm_count() { return g_live_vms.load(std::memory_order_relaxed); }

}  // namespace tachyoncoin
