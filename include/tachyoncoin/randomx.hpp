#pragma once

#include "tachyoncoin/common.hpp"
#include "tachyoncoin/types.hpp"

#include <cstdint>
#include <string>

namespace tachyoncoin {

// Mainnet Phase 2 activation. 14700 sits inside the retarget window that runs
// from 14112 to 16128. Override with consensus.randomx_activation_height.
inline constexpr uint64_t kRandomXActivationHeight = 14700;
inline constexpr uint64_t kRandomXNever = ~uint64_t{0};
inline constexpr uint64_t kRandomXEpochBlocks = 2048;
inline constexpr uint64_t kRandomXSeedLag = 64;
// Calibrated for 1-second BlockDAG RandomX blocks on CPU miners: after the
// 600x BlockDAG target easing at block 14700, 0x1f035555 yields 0x2007cfff
// (~32.8 expected RandomX hashes, ~1.6 s on a 20 H/s light-mode CPU), with a
// 16-hash floor (0x200fffff) so LWMA can always adjust cleanly.
inline constexpr uint32_t kRandomXMainnetStartBits = 0x1f035555;
inline constexpr uint32_t kRandomXMainnetPowLimitBits = 0x200fffff;

enum class RandomXMode { Light, Fast };

RandomXMode randomx_mode_from_name(std::string_view name);
const char* randomx_mode_name(RandomXMode mode);

// Height of the ancestor whose block id is the RandomX key. Epochs are 2048
// blocks with a 64-block lag so a short reorg cannot thrash the seed.
uint64_t randomx_seed_height(uint64_t height, uint64_t activation_height);

// Validation hashes always use the light cache. They never allocate the 2 GB
// dataset and never wait for fast-mode dataset initialization.
Hash randomx_hash(const Hash& seed, const uint8_t* data, size_t n);
bool randomx_header_meets(const Hash& seed, const uint8_t* header, size_t n, uint32_t bits);

// Mining hashes. Fast mode uses the dataset when it is ready for `seed`;
// otherwise mining falls back to light mode while the dataset initializes.
std::optional<uint32_t> mine_nonce_randomx(uint8_t* header, size_t n, uint32_t bits, const Hash& seed);
Hash randomx_mine_hash(const Hash& seed, const uint8_t* data, size_t n);
bool randomx_mine_header_meets(const Hash& seed, const uint8_t* header, size_t n, uint32_t bits);

void randomx_set_mode(RandomXMode mode);
RandomXMode randomx_mode();
bool randomx_fast_ready();
bool randomx_fast_initializing();
bool randomx_dataset_allocated();
// Start background multi-threaded dataset init when fast mode is configured.
// No-op in light mode. Safe to call from the mining path.
void randomx_prepare_fast(const Hash& seed);
Hash randomx_current_seed();
void randomx_shutdown();
// Live thread-local RandomX VMs (light + fast). Used by tests to confirm
// short-lived threads destroy their 2 MiB scratchpads on exit.
int randomx_live_vm_count();

}  // namespace tachyoncoin
