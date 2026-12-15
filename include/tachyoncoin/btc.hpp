#pragma once

#include "tachyoncoin/anchor.hpp"

#include <nlohmann/json.hpp>

namespace tachyoncoin {

struct RpcError : Error {
    using Error::Error;
};

struct Vout {
    uint32_t n = 0;
    uint64_t sats = 0;
    std::optional<std::string> address;
    std::string script_hex;
    std::string kind;
};
struct ChainTx {
    std::string txid;
    std::vector<std::pair<std::string, uint32_t>> vins;
    std::vector<Vout> vouts;
};
struct SpendInput {
    std::string txid;
    uint32_t vout = 0;
    uint64_t sats = 0;
    std::string script_pubkey_hex;
};
struct TxObs {
    std::string txid;
    FinalityStep step;
    int64_t raw_confirmations = 0;
};
struct AnchorObservation {
    std::string txid;
    uint64_t height = 0;
    uint64_t confs = 0;
    AnchorCommitment commitment;
};
struct SeenDeposit {
    std::string txid;
    Hash txid_bytes{};
    uint32_t vout = 0;
    uint64_t sats = 0;
    Pubkey recipient{};
    uint64_t height = 0;
    uint64_t confs = 0;
};
struct BridgeUtxo {
    std::string txid;
    uint32_t vout = 0;
    uint64_t sats = 0;
    std::string script_pubkey_hex;
    uint64_t height = 0;
};

std::string format_sats(uint64_t sats);
uint64_t json_sats(const nlohmann::json& v);

class BitcoinRpc {
public:
    BitcoinRpc(std::string url, std::string user, std::string password);
    BitcoinRpc() = default;
    nlohmann::json call(const std::string& method, const nlohmann::json& params) const;
    nlohmann::json call_wallet(const std::optional<std::string>& wallet, const std::string& method,
                               const nlohmann::json& params) const;
    std::string assert_safe_chain(const std::string& expected) const;
    uint64_t block_count() const;
    std::string block_hash(uint64_t height) const;
    std::string best_hash() const;
    std::pair<int64_t, ChainTx> raw_transaction(const std::string& txid) const;
    std::string send_opreturn(const std::string& wallet, const uint8_t* payload, size_t n) const;
    TxObs observe_txid(const std::string& wallet, const std::string& txid, uint64_t required) const;
    std::string sign_and_send_multisig(const std::vector<SpendInput>& inputs,
                                       const std::vector<std::pair<std::string, uint64_t>>& outputs,
                                       const std::vector<std::string>& wifs, const std::string& redeem_hex) const;
    void generate_to(const std::string& wallet, uint64_t n, const std::string& address) const;
    std::string new_address(const std::string& wallet) const;
    void create_wallet(const std::string& name) const;
    std::string send_to(const std::string& wallet, const std::string& address, uint64_t sats) const;
    void invalidate_block(const std::string& hash) const;

private:
    std::string url_;
    std::string auth_;
};

std::tuple<std::vector<AnchorObservation>, std::vector<SeenDeposit>, std::vector<BridgeUtxo>> scan_range(
    const BitcoinRpc& rpc, uint64_t from, uint64_t tip, const std::string& bridge_address);

nlohmann::json http_json(const std::string& url, const nlohmann::json& body,
                         const std::optional<std::string>& auth_header = std::nullopt);

}  // namespace tachyoncoin
