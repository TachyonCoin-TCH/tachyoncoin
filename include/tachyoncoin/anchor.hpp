#pragma once

#include "tachyoncoin/types.hpp"

#include <optional>

namespace tachyoncoin {

inline constexpr u128 kOneCentUsdMicros = 10'000;

struct FeeSchedule {
    uint64_t execution_fee = 1;
    uint64_t anchor_vbytes = 202;
    uint64_t sat_per_vb = 50;
    uint64_t spread_txs = 4096;
};

struct FeeQuote {
    uint64_t execution_fee = 0;
    uint64_t anchor_vbytes = 0;
    uint64_t sat_per_vb = 0;
    uint64_t anchor_cost_sats = 0;
    uint64_t spread_txs = 0;
    uint64_t anchor_share = 0;
    uint64_t total_sats = 0;
    u128 total_usd_micros = 0;
    uint64_t btc_price_usd = 0;
    bool is_subcent() const { return total_usd_micros < kOneCentUsdMicros; }
    std::string format_usd() const;
};

uint64_t opreturn_output_vbytes(uint64_t payload_len);
uint64_t estimate_anchor_vbytes(uint64_t payload_len);
uint64_t share_round_up(uint64_t cost, uint64_t batch);
u128 usd_micros(uint64_t sats, uint64_t btc_price_usd);
FeeQuote quote_fee(const FeeSchedule& schedule, uint64_t btc_price_usd);
std::optional<uint64_t> minimum_spread_for_subcent(uint64_t anchor_cost, uint64_t execution_fee, uint64_t price);
std::vector<FeeQuote> example_matrix(uint64_t spread_txs);

inline constexpr uint8_t kRegtestP2shVersion = 0xc4;
inline constexpr uint8_t kRegtestWifVersion = 0xef;

std::array<uint8_t, 33> pubkey_from_secret(const std::array<uint8_t, 32>& secret);
std::string wif_encode(const std::array<uint8_t, 32>& secret, uint8_t version);
std::array<uint8_t, 32> wif_decode(std::string_view wif);
std::vector<uint8_t> multisig_redeem_script(uint8_t threshold, std::vector<std::array<uint8_t, 33>> pubkeys);
std::array<uint8_t, 20> hash160(const uint8_t* data, size_t n);
std::vector<uint8_t> p2sh_script_pubkey(const std::vector<uint8_t>& redeem);
std::string p2sh_address(const std::vector<uint8_t>& redeem, uint8_t version);

struct AnchorCommitment {
    uint64_t batch_number = 0;
    Hash state_root{};
    Hash batch_hash{};
    std::array<uint8_t, 80> encode() const;
    static AnchorCommitment decode(const uint8_t* data, size_t n);
};

struct DepositMarker {
    Pubkey recipient{};
    std::array<uint8_t, 40> encode() const;
    static DepositMarker decode(const uint8_t* data, size_t n);
};

std::optional<std::vector<uint8_t>> opreturn_payload(const uint8_t* script, size_t n);
std::optional<std::vector<uint8_t>> opreturn_payload_hex(std::string_view hex);

enum class FinalityStepKind { Conflicted, InMempool, Anchored, Finalized };
struct FinalityStep {
    FinalityStepKind kind = FinalityStepKind::InMempool;
    uint64_t confs = 0;
    bool operator==(const FinalityStep& o) const { return kind == o.kind && confs == o.confs; }
};
FinalityStep classify_confirmations(int64_t confs, uint64_t required);

struct BridgeBook {
    bool paused = false;
    std::optional<std::string> pause_reason;
    void observe_credited(const std::vector<Hash>& credited, const std::vector<Hash>& still_in_chain);
};

}  // namespace tachyoncoin
