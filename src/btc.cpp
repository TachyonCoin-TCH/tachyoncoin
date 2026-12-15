#include "tachyoncoin/btc.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <set>

namespace tachyoncoin {
namespace {

size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* s = static_cast<std::string*>(userdata);
    s->append(ptr, size * nmemb);
    return size * nmemb;
}

std::string b64(std::string_view in) {
    static constexpr char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    uint32_t val = 0;
    int valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(t[(val >> valb) & 0x3f]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(t[((val << 8) >> (valb + 8)) & 0x3f]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

ChainTx parse_chain_tx(const nlohmann::json& tx) {
    ChainTx out;
    out.txid = tx.value("txid", "");
    if (tx.contains("vin")) {
        for (const auto& vin : tx["vin"]) {
            if (vin.contains("coinbase")) continue;
            if (vin.contains("txid") && vin.contains("vout")) {
                out.vins.emplace_back(vin["txid"].get<std::string>(), vin["vout"].get<uint32_t>());
            }
        }
    }
    if (tx.contains("vout")) {
        for (const auto& vout : tx["vout"]) {
            Vout v;
            v.n = vout.value("n", 0);
            v.sats = json_sats(vout.value("value", nlohmann::json(0)));
            auto spk = vout.value("scriptPubKey", nlohmann::json::object());
            if (spk.contains("address") && spk["address"].is_string()) v.address = spk["address"].get<std::string>();
            v.script_hex = spk.value("hex", "");
            v.kind = spk.value("type", "");
            out.vouts.push_back(std::move(v));
        }
    }
    return out;
}

}  // namespace

std::string format_sats(uint64_t sats) { return format_amount(sats); }

uint64_t json_sats(const nlohmann::json& v) {
    if (v.is_string()) {
        try {
            return parse_decimal_amount(v.get<std::string>());
        } catch (...) {
            return 0;
        }
    }
    if (v.is_number_float()) return static_cast<uint64_t>(std::llround(v.get<double>() * 100000000.0));
    if (v.is_number_unsigned()) return v.get<uint64_t>() * 100000000ULL;
    if (v.is_number_integer()) return static_cast<uint64_t>(v.get<int64_t>()) * 100000000ULL;
    return 0;
}

nlohmann::json http_json(const std::string& url, const nlohmann::json& body, const std::optional<std::string>& auth) {
    CURL* curl = curl_easy_init();
    if (!curl) throw RpcError("curl init");
    std::string payload = body.dump();
    std::string response;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    std::string auth_line;
    if (auth) {
        auth_line = "Authorization: " + *auth;
        headers = curl_slist_append(headers, auth_line.c_str());
    }
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    CURLcode rc = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    if (rc != CURLE_OK) throw RpcError(std::string("bitcoin rpc transport: ") + curl_easy_strerror(rc));
    if (response.empty()) throw RpcError("bitcoin rpc transport: empty response");
    auto value = nlohmann::json::parse(response, nullptr, false);
    if (value.is_discarded()) throw RpcError("bitcoin rpc transport: bad json");
    if (value.contains("error") && !value["error"].is_null()) {
        throw RpcError(value["error"].dump());
    }
    if (value.contains("result")) return value["result"];
    return value;
}

BitcoinRpc::BitcoinRpc(std::string url, std::string user, std::string password)
    : url_(std::move(url)), auth_("Basic " + b64(user + ":" + password)) {
    while (!url_.empty() && url_.back() == '/') url_.pop_back();
}
nlohmann::json BitcoinRpc::call(const std::string& method, const nlohmann::json& params) const {
    return call_wallet(std::nullopt, method, params);
}
nlohmann::json BitcoinRpc::call_wallet(const std::optional<std::string>& wallet, const std::string& method,
                                       const nlohmann::json& params) const {
    if (wallet) {
        for (char c : *wallet) {
            if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-')) {
                throw RpcError("wallet name has unexpected characters");
            }
        }
    }
    std::string url = wallet ? url_ + "/wallet/" + *wallet : url_;
    nlohmann::json body = {{"jsonrpc", "1.0"}, {"id", "tachyoncoin"}, {"method", method}, {"params", params}};
    try {
        return http_json(url, body, auth_);
    } catch (const RpcError&) {
        throw;
    }
}
std::string BitcoinRpc::assert_safe_chain(const std::string& expected) const {
    auto info = call("getblockchaininfo", nlohmann::json::array());
    std::string chain = info.value("chain", "");
    if (chain != "regtest" && chain != "signet" && chain != "test") {
        throw RpcError("refusing settlement chain '" + chain + "'; mainnet is disabled");
    }
    std::string want = expected == "testnet" ? "test" : expected;
    if (chain != want) throw RpcError("settlement chain is " + chain + ", config asked for " + want);
    return chain;
}
uint64_t BitcoinRpc::block_count() const { return call("getblockcount", nlohmann::json::array()).get<uint64_t>(); }
std::string BitcoinRpc::block_hash(uint64_t height) const {
    return call("getblockhash", nlohmann::json::array({height})).get<std::string>();
}
std::string BitcoinRpc::best_hash() const {
    return call("getbestblockhash", nlohmann::json::array()).get<std::string>();
}
std::pair<int64_t, ChainTx> BitcoinRpc::raw_transaction(const std::string& txid) const {
    auto v = call("getrawtransaction", nlohmann::json::array({txid, true}));
    int64_t confs = v.value("confirmations", 0);
    return {confs, parse_chain_tx(v)};
}
std::string BitcoinRpc::send_opreturn(const std::string& wallet, const uint8_t* payload, size_t n) const {
    nlohmann::json outs = {{"data", hex_encode(payload, n)}};
    auto raw = call("createrawtransaction", nlohmann::json::array({nlohmann::json::array(), outs}));
    auto funded = call_wallet(wallet, "fundrawtransaction",
                              nlohmann::json::array({raw.get<std::string>(), {{"fee_rate", 5}}}));
    auto signed_tx = call_wallet(wallet, "signrawtransactionwithwallet", nlohmann::json::array({funded.value("hex", "")}));
    if (!signed_tx.value("complete", false)) throw RpcError(signed_tx.dump());
    return call("sendrawtransaction", nlohmann::json::array({signed_tx.value("hex", "")})).get<std::string>();
}
TxObs BitcoinRpc::observe_txid(const std::string& wallet, const std::string& txid, uint64_t required) const {
    try {
        auto v = call_wallet(wallet, "gettransaction", nlohmann::json::array({txid}));
        int64_t confs = v.value("confirmations", 0);
        return {txid, classify_confirmations(confs, required), confs};
    } catch (const RpcError&) {
    }
    try {
        auto v = call("getrawtransaction", nlohmann::json::array({txid, true}));
        int64_t confs = v.value("confirmations", 0);
        return {txid, classify_confirmations(confs, required), confs};
    } catch (const RpcError&) {
        return {txid, classify_confirmations(-1, required), -1};
    }
}
std::string BitcoinRpc::sign_and_send_multisig(const std::vector<SpendInput>& inputs,
                                               const std::vector<std::pair<std::string, uint64_t>>& outputs,
                                               const std::vector<std::string>& wifs, const std::string& redeem_hex) const {
    nlohmann::json vins = nlohmann::json::array();
    for (const auto& i : inputs) vins.push_back({{"txid", i.txid}, {"vout", i.vout}});
    nlohmann::json outs = nlohmann::json::object();
    for (const auto& [addr, sats] : outputs) outs[addr] = format_sats(sats);
    auto raw = call("createrawtransaction", nlohmann::json::array({vins, outs}));
    nlohmann::json prevs = nlohmann::json::array();
    for (const auto& i : inputs) {
        prevs.push_back({{"txid", i.txid},
                         {"vout", i.vout},
                         {"scriptPubKey", i.script_pubkey_hex},
                         {"redeemScript", redeem_hex},
                         {"amount", format_sats(i.sats)}});
    }
    auto signed_tx = call("signrawtransactionwithkey", nlohmann::json::array({raw.get<std::string>(), wifs, prevs}));
    if (!signed_tx.value("complete", false)) throw RpcError(signed_tx.dump());
    return call("sendrawtransaction", nlohmann::json::array({signed_tx.value("hex", "")})).get<std::string>();
}
void BitcoinRpc::generate_to(const std::string& wallet, uint64_t n, const std::string& address) const {
    call_wallet(wallet, "generatetoaddress", nlohmann::json::array({n, address}));
}
std::string BitcoinRpc::new_address(const std::string& wallet) const {
    return call_wallet(wallet, "getnewaddress", nlohmann::json::array()).get<std::string>();
}
void BitcoinRpc::create_wallet(const std::string& name) const {
    try {
        call("createwallet", nlohmann::json::array({name}));
    } catch (const RpcError& e) {
        if (std::string(e.what()).find("already exists") == std::string::npos) throw;
    }
}
std::string BitcoinRpc::send_to(const std::string& wallet, const std::string& address, uint64_t sats) const {
    return call_wallet(wallet, "sendtoaddress", nlohmann::json::array({address, format_sats(sats)})).get<std::string>();
}
void BitcoinRpc::invalidate_block(const std::string& hash) const {
    call("invalidateblock", nlohmann::json::array({hash}));
}

std::tuple<std::vector<AnchorObservation>, std::vector<SeenDeposit>, std::vector<BridgeUtxo>> scan_range(
    const BitcoinRpc& rpc, uint64_t from, uint64_t tip, const std::string& bridge_address) {
    std::vector<AnchorObservation> anchors;
    std::vector<SeenDeposit> deposits;
    std::vector<BridgeUtxo> utxos;
    std::set<std::pair<std::string, uint32_t>> spent;
    for (uint64_t height = from; height <= tip; ++height) {
        auto hash = rpc.block_hash(height);
        auto block = rpc.call("getblock", nlohmann::json::array({hash, 2}));
        if (!block.contains("tx")) continue;
        for (const auto& raw : block["tx"]) {
            auto tx = parse_chain_tx(raw);
            for (const auto& vin : tx.vins) spent.insert(vin);
            std::optional<Pubkey> recipient;
            for (const auto& vout : tx.vouts) {
                if (vout.kind != "nulldata") continue;
                auto payload = opreturn_payload_hex(vout.script_hex);
                if (!payload) continue;
                try {
                    auto anchor = AnchorCommitment::decode(payload->data(), payload->size());
                    anchors.push_back({tx.txid, height, tip - height + 1, anchor});
                } catch (...) {
                    try {
                        auto marker = DepositMarker::decode(payload->data(), payload->size());
                        recipient = marker.recipient;
                    } catch (...) {
                    }
                }
            }
            for (const auto& vout : tx.vouts) {
                if (vout.address && *vout.address == bridge_address && vout.sats > 0) {
                    utxos.push_back({tx.txid, vout.n, vout.sats, vout.script_hex, height});
                    if (recipient) {
                        SeenDeposit d;
                        d.txid = tx.txid;
                        try {
                            auto raw_id = hex_decode(tx.txid);
                            if (raw_id.size() == 32) std::memcpy(d.txid_bytes.data(), raw_id.data(), 32);
                        } catch (...) {
                        }
                        d.vout = vout.n;
                        d.sats = vout.sats;
                        d.recipient = *recipient;
                        d.height = height;
                        d.confs = tip - height + 1;
                        deposits.push_back(d);
                    }
                }
            }
        }
    }
    utxos.erase(std::remove_if(utxos.begin(), utxos.end(),
                               [&](const BridgeUtxo& u) { return spent.count({u.txid, u.vout}) != 0; }),
                utxos.end());
    return {anchors, deposits, utxos};
}

}  // namespace tachyoncoin
