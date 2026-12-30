#include "tachyoncoin/network.hpp"
#include "tachyoncoin/types.hpp"

#include <cstdlib>
#include <algorithm>

namespace tachyoncoin {
namespace {
const char* kMainnetGenesisHex =
    "544143482e626c6f636b2e76330b0074616368796f6e636f696e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000404d1aa20100007249f3f03cea6d8b7d4cc17c603bf852564541619c511cd88933de9656ae2e74434b205d7a6bc0d5789b6a3dc8af6f1cb92bf9e301475b3c1788c14c132f9d91000000000000000000000000f0ff0f1e29190900bb4fad2f3218d9158f8c73aab21aeaa85fe47d1c63a00cf28a7055d7287d593800000000130054616368796f6e636f696e2067656e65736973d9de2c048a48e1c7020dce5e09cf9d1c491bfd424939c0822300c8ebc9ddd28bb29256c0e7e04d688a1669334d1eadc32e62b867fe58c26f06bab84633bede09";
}
const char* kMainnetGenesisHashHex = "4ac52e650ea41f2fbaf445d30bb58dfd1bff2a3bdc7938333861f1e442000000";
bool mainnet_genesis_ready() { return kMainnetGenesisHex[0] != 0; }
std::optional<std::vector<uint8_t>> mainnet_genesis_bytes() { return hex_decode(kMainnetGenesisHex); }
struct Checkpoint { uint64_t height; const char* hash_hex; };
// Hard-coded checkpoints (H-3/H-4). Extend this table as the chain grows:
// add {height, "<block hash hex>"} for a confirmed block and rebuild.
// Hashes below were read twice from the public gateway rpc.tachyon-coin.com
// (the same source the explorer uses) on 2026-12-30. Do not add a hash that
// has not been checked the same way. scripts/fetch-checkpoint.py prints a
// candidate for the next release.
static const Checkpoint kMainnetCheckpoints[] = {
    {5094, "9c9cc4c12fa12facbe799333f4fff04ec1df7fc71d80b5ea4304d4b03a000000"},
    {14700, "9b4f33128632535fa1af3c7b93320004152f160ba083e4c781a58e961fc3121b"},
    {35000, "0b118a598aa8f654b2892890408dd8052b7f020af0f368516c1e52d396ee81d7"},
    {100000, "fcf2b87b862712d7f5fc11d6d0b0280a2e201bb33bff5c1d37c52964689e97fe"},
    {160000, "1fa0204301ccf8d7617ed2c699a49c5504bb8d61478f03682b25d7e26dc34d77"},
    {170000, "6172d188b77b397afba7edcb1deeecfddd5b14e73ec4eca6de844f0d0959c2a3"},
    {179000, "8ccb3268c772f61265a66236d7cb0cdf77e14eb01865151e3112ecbc870f1cc6"},
};
std::optional<Hash> checkpoint_hash(NetworkKind kind, uint64_t height) {
    if (kind == NetworkKind::Mainnet && height == 0 && mainnet_genesis_ready()) return parse_hash(kMainnetGenesisHashHex);
    if (kind == NetworkKind::Mainnet) {
        for (const auto& c : kMainnetCheckpoints)
            if (c.height == height) return parse_hash(c.hash_hex);
    }
    return std::nullopt;
}
bool security_v2_enforced(NetworkKind kind, uint64_t height, uint64_t configured_height) {
    uint64_t h = configured_height;
    if (kind == NetworkKind::Regtest && (h == kMainnetSecurityV2Height || h == 35000)) h = 1;
    if (kind == NetworkKind::Mainnet && h < kMainnetSecurityV2Height) h = kMainnetSecurityV2Height;
    return height >= h;
}
bool canonical_dag_parents_enforced(NetworkKind kind, uint64_t height, bool security_v2_active) {
    if (!security_v2_active) return false;
    if (kind == NetworkKind::Mainnet && height < kMainnetCanonicalDagParentsHeight) return false;
    return true;
}
uint64_t highest_checkpoint(NetworkKind kind) {
    uint64_t top = 0;
    if (kind == NetworkKind::Mainnet)
        for (const auto& c : kMainnetCheckpoints) top = std::max(top, c.height);
    return top;
}
Hash min_chain_work(NetworkKind kind) {
    // A synced chain must carry at least the work implied by reaching the last
    // checkpoint height at the launch difficulty. Zero when no checkpoint is set.
    if (kind != NetworkKind::Mainnet) return Hash{};
    uint64_t h = highest_checkpoint(kind);
    if (h == 0) return Hash{};
    // Floor stays tied to the original 5,094-block checkpoint and the easier
    // genesis bits. Later checkpoints must not raise this floor: post-2016 and
    // DAG work is not "launch bits times height".
    (void)h;
    Hash per = block_work(kMainnetGenesisBits);
    Hash total{};
    for (uint64_t i = 0; i < 5094; ++i) total = add_work(total, per);
    return total;
}

NetworkParams network_params(NetworkKind kind) {
    NetworkParams p{};
    p.kind = kind;
    p.halving_interval = kHalvingInterval;
    p.initial_subsidy = kInitialSubsidy;
    p.max_supply = kMaxSupplyBase;
    p.retarget_interval = kRetargetInterval;
    p.target_spacing_secs = kTargetSpacingSecs;
    p.pow_limit_bits = kLaunchPowLimitBits;
    if (kind == NetworkKind::Mainnet) {
        p.name = "mainnet";
        p.magic = {0x54, 0x43, 0x48, 0x4d};
        p.p2p_port = 9733;
        p.rpc_port = 9732;
        p.address_prefix = "tch1";
        p.pq_address_prefix = "tchq1";
        p.key_version = 0x54;
        p.chain_id = "tachyoncoin";
    } else if (kind == NetworkKind::Testnet) {
        p.name = "testnet";
        p.magic = {0x54, 0x43, 0x48, 0x54};
        p.p2p_port = 19733;
        p.rpc_port = 19732;
        p.address_prefix = "ttch1";
        p.pq_address_prefix = "ttchq1";
        p.key_version = 0x43;
        p.chain_id = "tachyoncoin-testnet";
    } else {
        p.name = "regtest";
        p.magic = {0x54, 0x43, 0x48, 0x52};
        p.p2p_port = 29733;
        p.rpc_port = 29732;
        p.address_prefix = "rtch1";
        p.pq_address_prefix = "rtchq1";
        p.key_version = 0x48;
        p.chain_id = "tachyoncoin-regtest";
        p.pow_limit_bits = kRegtestPowLimitBits;
    }
    return p;
}

NetworkKind network_from_name(std::string_view name) {
    if (name == "mainnet") return NetworkKind::Mainnet;
    if (name == "testnet") return NetworkKind::Testnet;
    if (name == "regtest" || name.empty()) return NetworkKind::Regtest;
    throw Error("unknown network '" + std::string(name) + "' (mainnet, testnet, regtest)");
}

std::string default_data_dir(NetworkKind kind) {
    const char* home = std::getenv("HOME");
    std::string base = home && home[0] ? home : ".";
    base += "/.tachyoncoin/";
    base += network_params(kind).name;
    return base;
}

std::string encode_address_for(NetworkKind kind, const Pubkey& pub) {
    auto checksum = sha256d(pub.data(), pub.size());
    auto p = network_params(kind);
    const char* prefix = is_pq_account(pub) ? p.pq_address_prefix : p.address_prefix;
    return std::string(prefix) + hex_encode(pub) + hex_encode(checksum.data(), 4);
}

std::vector<std::string> default_seed_nodes(NetworkKind kind) {
    // Add more always-on public nodes here as they appear (HOST:PORT). Users can also add seeds with
    // seednode = [...] in the config, <datadir>/seeds.txt, --seednode HOST:PORT or TACHYON_SEEDS.
    if (kind == NetworkKind::Mainnet) return {"67.217.243.187:9733", "67.217.243.187:9743"};
    return {};
}

}  // namespace tachyoncoin
