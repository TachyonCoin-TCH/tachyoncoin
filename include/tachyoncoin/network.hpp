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
// First mainnet height at which DAG parent_hashes must be sorted and deduplicated.
// security_v2 (height 35000) began enforcing this, but mainnet blocks from 35000 through
// 38434 include unsorted parent lists that the network accepted before the rule reached
// the miners. A full scan of the archived mainnet chain found no unsorted, duplicate, or
// zero parent list at height 38435 or later. Blocks below this height keep the parent
// order they were mined with; the order is committed to by the block hash.
// First mainnet height at which security_v2 rules (full-blue-set GHOSTDAG k-cluster,
// canonical DAG parent lists, strict merged coinbase check, 15-minute future timestamp cap)
// apply. Mainnet blocks through 38434 were mined under pre-security_v2 rules (unsorted
// parent lists and 682 legacy GHOSTDAG blue-set mergesets from 37301 through 38434);
// height 38435 onward enforces security_v2 (e.g. full-blue-set k-cluster at height 75765).
inline constexpr uint64_t kMainnetSecurityV2Height = 38435;
inline constexpr uint64_t kMainnetCanonicalDagParentsHeight = kMainnetSecurityV2Height;
// Whether security_v2 rules apply to a block at this height.
bool security_v2_enforced(NetworkKind kind, uint64_t height, uint64_t configured_height);
// Whether the canonical DAG parent-list rule applies to a block at this height.
bool canonical_dag_parents_enforced(NetworkKind kind, uint64_t height, bool security_v2_active);
Hash min_chain_work(NetworkKind kind);         // floor on cumulative work a chain must beat
// Built-in seed peers the node binary dials unless TACHYON_NO_DEFAULT_SEEDS=1 (relay only, not consensus).
std::vector<std::string> default_seed_nodes(NetworkKind kind);

}  // namespace tachyoncoin
