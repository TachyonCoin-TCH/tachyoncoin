#include "tachyoncoin/fees.hpp"
#include "tachyoncoin/node.hpp"
#include "tachyoncoin/stark.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

namespace {

void usage() {
    std::cerr << "usage: tachyoncoin-wallet <keygen|keygen-pq|balance|faucet|transfer|withdraw|fees|prove|bridge|stark-prove|stark-verify> [options]\n"
                 "  keygen --out FILE                 new ML-DSA-44 tchq1 wallet (default)\n"
                 "  keygen --type tchq1 --out FILE    same as the default\n"
                 "  keygen --type tch1 --out FILE     legacy Ed25519 tch1 wallet\n"
                 "  keygen --ed25519 --out FILE       same as --type tch1\n"
                 "  keygen --quiet --out FILE         write the key file and print only the address\n";
}

std::string flag(int argc, char** argv, const std::string& name) {
    for (int i = 1; i < argc - 1; ++i)
        if (argv[i] == name) return argv[i + 1];
    return "";
}

bool has_flag(int argc, char** argv, const std::string& name) {
    for (int i = 1; i < argc; ++i)
        if (argv[i] == name) return true;
    return false;
}

void write_keyfile(const std::string& path, const nlohmann::json& id, bool quiet) {
    std::ofstream file(path);
    if (!file) throw std::runtime_error("cannot write " + path);
    file << id.dump(2) << "\n";
    file.close();
    std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace);
    if (quiet) std::cout << id.at("address").get<std::string>() << "\n";
    else std::cout << id.dump(2) << "\n";
}

uint64_t fee_for_tx(const std::string& rpc, tachyoncoin::Transaction& tx, uint64_t min_fee) {
    // Consensus accepts any fee at or above min_fee. ML-DSA-44 witnesses are much
    // larger than Ed25519, so quote estimatefee against this transaction's weight
    // when the node offers it. A missing estimatefee method falls back to min_fee.
    uint64_t fee = min_fee;
    try {
        nlohmann::json params = nlohmann::json::object();
        // Weight is measured after a dummy signature so the quote matches the bytes miners see.
        tx.fee = min_fee;
        params["weight"] = tachyoncoin::tx_weight(tx);
        auto est = tachyoncoin::l2_call(rpc, "tachyoncoin_estimatefee", params);
        if (est.contains("recommended_fee")) {
            uint64_t rec = std::stoull(est["recommended_fee"].get<std::string>());
            if (rec > fee) fee = rec;
        } else if (est.contains("min_fee")) {
            uint64_t floor = std::stoull(est["min_fee"].get<std::string>());
            if (floor > fee) fee = floor;
        }
    } catch (...) {
    }
    if (fee < min_fee) fee = min_fee;
    tx.fee = fee;
    return fee;
}

nlohmann::json load_id(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot read " + path);
    return nlohmann::json::parse(std::string((std::istreambuf_iterator<char>(in)), {}));
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    std::string cmd = argv[1];
    try {
        if (cmd == "keygen-pq" || cmd == "keygen") {
            auto out = flag(argc, argv, "--out");
            if (out.empty()) throw std::runtime_error("--out is required");
            const bool quiet = has_flag(argc, argv, "--quiet");
            const std::string type = flag(argc, argv, "--type");
            const bool ed25519_flag = has_flag(argc, argv, "--ed25519");
            if (!type.empty() && type != "tch1" && type != "tchq1") {
                throw std::runtime_error("--type must be tchq1 or tch1");
            }
            if (cmd == "keygen-pq" && (ed25519_flag || type == "tch1")) {
                throw std::runtime_error("keygen-pq always creates a tchq1 wallet");
            }
            if (ed25519_flag && type == "tchq1") {
                throw std::runtime_error("--ed25519 conflicts with --type tchq1");
            }
            const bool ed25519 = cmd == "keygen" && (ed25519_flag || type == "tch1");
            if (ed25519) {
                auto key = tachyoncoin::Keypair::generate();
                nlohmann::json id = {{"scheme", "ed25519"},
                                     {"secret_hex", tachyoncoin::hex_encode(key.secret.data(), 32)},
                                     {"public_hex", tachyoncoin::hex_encode(key.public_key)},
                                     {"address", key.address()}};
                write_keyfile(out, id, quiet);
                return 0;
            }
            auto key = tachyoncoin::PqKeypair::generate();
            nlohmann::json id = {{"scheme", "ml-dsa-44"},
                                 {"seed_hex", tachyoncoin::hex_encode(key.seed.data(), key.seed.size())},
                                 {"public_hex", tachyoncoin::hex_encode(key.public_key.data(), key.public_key.size())},
                                 {"account_id_hex", tachyoncoin::hex_encode(key.account_id)},
                                 {"address", key.address()}};
            write_keyfile(out, id, quiet);
            return 0;
        }
        auto rpc = flag(argc, argv, "--rpc");
        if (cmd == "fees") {
            std::cout << tachyoncoin::l2_call(rpc, "tachyoncoin_getFeeSchedule", nlohmann::json::object()).dump(2) << "\n";
            return 0;
        }
        if (cmd == "bridge") {
            std::cout << tachyoncoin::l2_call(rpc, "tachyoncoin_getBridgeInfo", nlohmann::json::object()).dump(2) << "\n";
            return 0;
        }
        if (cmd == "balance") {
            auto id = load_id(flag(argc, argv, "--wallet"));
            std::cout << tachyoncoin::l2_call(rpc, "tachyoncoin_getAccount", {{"address", id["address"]}}).dump(2) << "\n";
            return 0;
        }
        if (cmd == "faucet") {
            auto id = load_id(flag(argc, argv, "--wallet"));
            std::cout << tachyoncoin::l2_call(rpc, "tachyoncoin_faucet", {{"address", id["address"]}, {"amount", flag(argc, argv, "--amount")}})
                             .dump(2)
                      << "\n";
            return 0;
        }
        if (cmd == "transfer" || cmd == "withdraw") {
            auto id = load_id(flag(argc, argv, "--wallet"));
            bool is_pq = id.value("scheme", "") == "ml-dsa-44" || (id.contains("seed_hex") && !id.contains("secret_hex"));
            auto acct = tachyoncoin::l2_call(rpc, "tachyoncoin_getAccount", {{"address", id["address"]}});
            auto fees = tachyoncoin::l2_call(rpc, "tachyoncoin_getFeeSchedule", nlohmann::json::object());
            auto head = tachyoncoin::l2_call(rpc, "tachyoncoin_getChainHead", nlohmann::json::object());
            uint64_t min_fee = std::stoull(fees["min_fee"].get<std::string>());
            uint64_t amount = tachyoncoin::parse_decimal_amount(flag(argc, argv, "--amount"));
            const bool pq_domain_ctx = head.value("stark_pi_mldsa_ctx_next_active", false) ||
                                       head.value("pq_sig_ctx", std::string{}) == tachyoncoin::kPqTxCtxV2;
            tachyoncoin::Transaction tx;
            if (is_pq) {
                auto pq_key = tachyoncoin::PqKeypair::from_seed_hex(id["seed_hex"].get<std::string>());
                if (cmd == "transfer") {
                    tx = tachyoncoin::Transaction::transfer(pq_key.account_id, tachyoncoin::decode_address(flag(argc, argv, "--to")), amount, min_fee,
                                                          acct["nonce"].get<uint64_t>(), head.value("chain_id", "tachyoncoin-dev"));
                } else {
                    tx = tachyoncoin::Transaction::withdraw(pq_key.account_id, amount, min_fee, acct["nonce"].get<uint64_t>(),
                                                          head.value("chain_id", "tachyoncoin-dev"), flag(argc, argv, "--btc-address"));
                }
                tx.sign_pq(pq_key, pq_domain_ctx);
                fee_for_tx(rpc, tx, min_fee);
                tx.sign_pq(pq_key, pq_domain_ctx);
            } else {
                auto key = tachyoncoin::Keypair::from_secret_hex(id["secret_hex"].get<std::string>());
                if (cmd == "transfer") {
                    tx = tachyoncoin::Transaction::transfer(key.public_key, tachyoncoin::decode_address(flag(argc, argv, "--to")), amount, min_fee,
                                                          acct["nonce"].get<uint64_t>(), head.value("chain_id", "tachyoncoin-dev"));
                } else {
                    tx = tachyoncoin::Transaction::withdraw(key.public_key, amount, min_fee, acct["nonce"].get<uint64_t>(),
                                                          head.value("chain_id", "tachyoncoin-dev"), flag(argc, argv, "--btc-address"));
                }
                tx.sign(key);
                fee_for_tx(rpc, tx, min_fee);
                tx.sign(key);
            }
            auto raw = tx.to_bytes();
            auto sent = tachyoncoin::l2_call(rpc, "tachyoncoin_sendTransaction", {{"tx", tachyoncoin::hex_encode(raw.data(), raw.size())}});
            std::cout << sent.dump(2) << "\n";
            uint64_t need = head.value("payment_confirmations", 6);
            uint64_t large_need = head.value("large_payment_confirmations", 16);
            uint64_t threshold = 10000ULL * tachyoncoin::kDecimals;
            if (head.contains("large_payment_threshold")) {
                try {
                    threshold = std::stoull(head["large_payment_threshold"].get<std::string>());
                } catch (...) {
                }
            }
            if (amount >= threshold) need = large_need;
            std::cerr << "Wait for " << need << " confirmations before treating this payment as settled";
            if (amount >= threshold) std::cerr << " (large payment)";
            std::cerr << ". Confirmations are not finality.\n";
            return 0;
        }
        if (cmd == "prove") {
            auto proof = tachyoncoin::l2_call(rpc, "tachyoncoin_getMerkleProof", {{"address", flag(argc, argv, "--address")}});
            tachyoncoin::BitcoinRpc btc(flag(argc, argv, "--btc-rpc"), flag(argc, argv, "--btc-user"), flag(argc, argv, "--btc-password"));
            tachyoncoin::MerkleProof merkle;
            merkle.address = tachyoncoin::decode_address(proof["address"].get<std::string>());
            merkle.balance = std::stoull(proof["anchored_balance"].get<std::string>());
            merkle.xsat = std::stoull(proof.value("anchored_xsat", "0"));
            merkle.nonce = proof["anchored_nonce"].get<uint64_t>();
            merkle.leaf = tachyoncoin::parse_hash(proof["leaf"].get<std::string>());
            merkle.root = tachyoncoin::parse_hash(proof["state_root"].get<std::string>());
            for (size_t i = 0; i < proof["siblings"].size() && i < merkle.siblings.size(); ++i)
                merkle.siblings[i] = tachyoncoin::parse_hash(proof["siblings"][i].get<std::string>());
            if (!merkle.verify()) throw std::runtime_error("Merkle branch does not match the claimed state root");
            auto tip = btc.block_count();
            auto scanned = tachyoncoin::scan_range(btc, 0, tip, "");
            auto batch_hash = tachyoncoin::parse_hash(proof["batch_hash"].get<std::string>());
            bool found = false;
            for (const auto& a : std::get<0>(scanned)) {
                if (a.commitment.state_root == merkle.root && a.commitment.batch_hash == batch_hash) found = true;
            }
            if (!found) throw std::runtime_error("the state root is not in a TachyonCoin OP_RETURN");
            std::cout << proof.dump(2) << "\n";
            return 0;
        }
        if (cmd == "stark-prove") {
            auto proof = tachyoncoin::stark_prove_fibonacci({1, 1});
            std::cout << tachyoncoin::hex_encode(proof.bytes.data(), proof.bytes.size()) << "\n";
            return 0;
        }
        if (cmd == "stark-verify") {
            auto hex = flag(argc, argv, "--proof");
            auto path = flag(argc, argv, "--proof-file");
            if (hex.empty() && !path.empty()) {
                std::ifstream in(path);
                if (!in) throw std::runtime_error("cannot read proof file");
                hex.assign(std::istreambuf_iterator<char>(in), {});
                while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r')) hex.pop_back();
            }
            if (hex.empty()) throw std::runtime_error("--proof or --proof-file is required");
            auto bytes = tachyoncoin::hex_decode(hex);
            auto parsed = tachyoncoin::stark_proof_from_bytes(bytes);
            std::string err;
            bool ok = tachyoncoin::stark_verify(parsed.air, parsed.public_inputs, bytes, &err);
            std::cout << (ok ? "ok" : err) << "\n";
            return ok ? 0 : 1;
        }
        usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
