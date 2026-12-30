#pragma once

#include "tachyoncoin/common.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tachyoncoin {

enum class NetworkKind { Mainnet, Testnet, Regtest };

struct NetworkParams {
    NetworkKind kind;
    const char* name;
    std::array<uint8_t, 4> magic;
    uint16_t p2p_port;
    uint16_t rpc_port;
    const char* address_prefix;
    const char* pq_address_prefix;
    uint8_t key_version;
    const char* chain_id;
    uint32_t pow_limit_bits;
    uint64_t halving_interval;
    uint64_t initial_subsidy;
    uint64_t max_supply;
    uint64_t retarget_interval;
    uint64_t target_spacing_secs;
};

// Genesis bits stay 0x1e0ffff0. The mainnet retarget ceiling matches the
// shipped config value 0x1e00fff0 so a node without that file uses the same limit.
inline constexpr uint32_t kLaunchPowLimitBits = 0x1e00fff0;

NetworkParams network_params(NetworkKind kind);
NetworkKind network_from_name(std::string_view name);
std::string default_data_dir(NetworkKind kind);
std::string encode_address_for(NetworkKind kind, const Pubkey& pub);

inline constexpr char kMainnetGenesisMessage[] = "Tachyoncoin genesis";
inline constexpr uint64_t kMainnetGenesisTimeMs = 1795737600000ULL;
extern const char* kMainnetGenesisHashHex;
bool mainnet_genesis_ready();
std::optional<std::vector<uint8_t>> mainnet_genesis_bytes();
std::optional<Hash> checkpoint_hash(NetworkKind kind, uint64_t height);
uint64_t highest_checkpoint(NetworkKind kind);  // last checkpointed height (H-3/H-4)
Hash min_chain_work(NetworkKind kind);         // floor on cumulative work a chain must beat
// Built-in seed peers the node binary dials unless TACHYON_NO_DEFAULT_SEEDS=1 (relay only, not consensus).
std::vector<std::string> default_seed_nodes(NetworkKind kind);

}  // namespace tachyoncoin
