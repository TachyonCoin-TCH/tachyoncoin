#include "tachyoncoin/demo.hpp"

#include "tachyoncoin/node.hpp"

#include <sodium.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

namespace tachyoncoin {

struct Log {
    std::string text;
    void line(const std::string& s) {
        text += s;
        text.push_back('\n');
        std::cout << s << "\n" << std::flush;
    }
};

struct Regtest {
    pid_t pid = -1;
    BitcoinRpc rpc{"", "", ""};
    Regtest() = default;
    Regtest(pid_t p, BitcoinRpc r) : pid(p), rpc(std::move(r)) {}
    Regtest(const Regtest&) = delete;
    Regtest& operator=(const Regtest&) = delete;
    Regtest(Regtest&& o) noexcept : pid(o.pid), rpc(std::move(o.rpc)) { o.pid = -1; }
    Regtest& operator=(Regtest&& o) noexcept {
        if (this != &o) {
            if (pid > 0) {
                kill(pid, SIGTERM);
                waitpid(pid, nullptr, 0);
            }
            pid = o.pid;
            rpc = std::move(o.rpc);
            o.pid = -1;
        }
        return *this;
    }
    ~Regtest() {
        if (pid > 0) {
            kill(pid, SIGTERM);
            waitpid(pid, nullptr, 0);
        }
    }
};

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    socklen_t len = sizeof(addr);
    getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    uint16_t port = ntohs(addr.sin_port);
    ::close(fd);
    return port;
}

std::string find_bitcoind() {
    if (const char* env = std::getenv("BITCOIND")) return env;
    if (std::filesystem::exists("/tmp/bitcoin-core/bin/bitcoind")) return "/tmp/bitcoin-core/bin/bitcoind";
    return "bitcoind";
}

Regtest start_bitcoind(const std::filesystem::path& data, uint16_t port, const std::string& bin) {
    auto dir = data / "bitcoind";
    std::filesystem::create_directories(dir);
    std::ofstream conf(dir / "bitcoin.conf");
    conf << "server=1\ntxindex=1\ndnsseed=0\nlisten=0\nfallbackfee=0.0002\n"
            "rpcuser=tachyoncoin\nrpcpassword=tachyoncoin-regtest-only\n\n[regtest]\nrpcbind=127.0.0.1\nrpcport="
         << port << "\n";
    conf.close();
    std::string datadir = "-datadir=" + dir.string();
    pid_t pid = fork();
    if (pid == 0) {
        int fd = ::open((data / "bitcoind.log").c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644);
        dup2(fd, 1);
        dup2(fd, 2);
        execl(bin.c_str(), bin.c_str(), "-regtest", datadir.c_str(), "-connect=0", nullptr);
        _exit(127);
    }
    if (pid < 0) throw Error("failed to start bitcoind");
    BitcoinRpc rpc("http://127.0.0.1:" + std::to_string(port), "tachyoncoin", "tachyoncoin-regtest-only");
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (std::chrono::steady_clock::now() < deadline) {
        try {
            rpc.assert_safe_chain("regtest");
            return {pid, std::move(rpc)};
        } catch (...) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    kill(pid, SIGTERM);
    waitpid(pid, nullptr, 0);
    throw Error("bitcoind did not become ready");
}

template <class Fn>
auto wait_for(std::chrono::milliseconds timeout, const std::string& what, Fn poll) {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    std::string last;
    while (std::chrono::steady_clock::now() < deadline) {
        try {
            if (auto value = poll()) return *value;
        } catch (const std::exception& e) {
            last = e.what();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
    throw Error(last.empty() ? "timed out waiting for " + what : "timed out waiting for " + what + ": " + last);
}

std::string node_text(const std::filesystem::path& dir, const std::string& listen, const std::string& mode,
                      const std::string& peer, const std::string& btc, const std::string& address, const std::string& redeem,
                      const std::string& pubs, const std::string& wifs, const Keypair& seq, const Keypair& prover,
                      const Keypair& faucet, const Keypair& fed, const std::string& genesis_hex, bool leader) {
    auto sec = [&](const Keypair& k) { return leader ? hex_encode(k.secret.data(), 32) : ""; };
    return "chain_id = \"tachyoncoin-dev\"\ndata_dir = \"" + dir.string() + "\"\nlisten = \"" + listen + "\"\nmode = \"" +
           mode + "\"\npeer_url = \"" + peer + "\"\nslot_ms = 400\nmax_txs_per_slot = 256\nfinality_confirmations = 3\n"
           "enable_faucet = " +
           std::string(leader ? "true" : "false") +
           "\ndisplay_btc_price_usd = 100000\ngenesis_timestamp_ms = 1700000000000\ngenesis_block_hex = \"" + genesis_hex +
           "\"\n[fees]\nexecution_fee = 1\nanchor_vbytes = 202\nsat_per_vb = 50\nspread_txs = 4096\n"
           "[batch]\nmax_blocks = 8\nmax_txs = 128\nmax_interval_ms = 1000\n"
           "[consensus]\nhalving_interval = 10\ninitial_subsidy = 5000000000\nmax_supply = 3000000000000000\n"
           "retarget_interval = 2016\ntarget_spacing_secs = 600\npow_limit_bits = 545259519\nmine = true\n"
           "[genesis]\nsequencer = \"" +
           seq.address() + "\"\nprover = \"" + prover.address() + "\"\nfaucet = \"" + faucet.address() + "\"\nfederation = \"" +
           fed.address() + "\"\nfee_collector = \"" + seq.address() + "\"\n[[genesis.allocations]]\naddress = \"" +
           faucet.address() + "\"\namount = 0\n[keys]\nsequencer_secret = \"" + sec(seq) + "\"\nprover_secret = \"" +
           sec(prover) + "\"\nfaucet_secret = \"" + sec(faucet) + "\"\nfederation_secret = \"" + sec(fed) +
           "\"\n[bitcoin]\nnetwork = \"regtest\"\nrpc_url = \"" + btc +
           "\"\nrpc_user = \"tachyoncoin\"\nrpc_password = \"tachyoncoin-regtest-only\"\nanchor_wallet = \"anchor\"\n"
           "[bridge]\nthreshold = 2\npubkey_hex = [" +
           pubs + "]\nredeem_script_hex = \"" + redeem + "\"\naddress = \"" + address + "\"\nsign_wifs = " + wifs +
           "\nminer_fee_sats = 10000\n";
}

void reorg_anchor(Log& log, BitcoinRpc& rpc, const std::string& url, const std::string& anchor_addr, const std::string& old_txid) {
    auto raw = rpc.call("getrawtransaction", nlohmann::json::array({old_txid, true}));
    std::string block_hash = raw.value("blockhash", "");
    if (block_hash.empty()) throw Error("anchor tx has no blockhash");
    rpc.invalidate_block(block_hash);
    log.line("invalidated settlement block " + block_hash + " that contained " + old_txid);
    try {
        rpc.call_wallet("anchor", "abandontransaction", nlohmann::json::array({old_txid}));
    } catch (...) {
    }
    if (raw.contains("vin") && !raw["vin"].empty()) {
        auto input = raw["vin"][0];
        std::string prev = input.value("txid", "");
        uint32_t vout = input.value("vout", 0);
        if (!prev.empty()) {
            auto prev_tx = rpc.call("getrawtransaction", nlohmann::json::array({prev, true}));
            uint64_t sats = 0;
            for (const auto& o : prev_tx["vout"]) {
                if (o.value("n", 0) == vout) sats = json_sats(o["value"]);
            }
            if (sats > 20000) {
                nlohmann::json outputs = {{anchor_addr, format_sats(sats - 10000)}};
                auto raw_spend = rpc.call("createrawtransaction", nlohmann::json::array({nlohmann::json::array({{{"txid", prev}, {"vout", vout}}}), outputs}));
                auto signed_tx = rpc.call_wallet("anchor", "signrawtransactionwithwallet", nlohmann::json::array({raw_spend.get<std::string>()}));
                if (signed_tx.value("complete", false)) {
                    try {
                        rpc.call("sendrawtransaction", nlohmann::json::array({signed_tx.value("hex", "")}));
                    } catch (...) {
                    }
                    log.line("spent the anchor input on a competing transaction");
                }
            }
        }
    }
    rpc.generate_to("anchor", 2, anchor_addr);
    std::string seen;
    auto new_txid = wait_for(std::chrono::seconds(20), "replacement anchor", [&]() -> std::optional<std::string> {
        auto batch = l2_call(url, "tachyoncoin_getBatch", {{"number", 1}});
        std::string txid = batch["anchor_txid"].is_string() ? batch["anchor_txid"].get<std::string>() : "";
        std::string finality = batch.value("finality", "");
        if (finality != seen) {
            log.line("after the reorg, batch 1 finality is " + finality);
            seen = finality;
        }
        if (!txid.empty() && txid != old_txid) return txid;
        return std::nullopt;
    });
    log.line("node anchored the batch again: " + new_txid);
    rpc.generate_to("anchor", 3, anchor_addr);
    auto confs = wait_for(std::chrono::seconds(15), "finality", [&]() -> std::optional<int64_t> {
        auto batch = l2_call(url, "tachyoncoin_getBatch", {{"number", 1}});
        if (batch.value("finality", "") == "finalized") return batch.value("confirmations", 0);
        return std::nullopt;
    });
    log.line("replacement anchor finalized, confirmations=" + std::to_string(confs));
}

std::string execute_demo(const std::string& bitcoind, const std::filesystem::path& data_dir, uint16_t btc_port) {
    if (btc_port == 0) btc_port = free_port();
    Log log;
    log.line("TachyonCoin regtest demo");
    log.line("Settlement chain: Bitcoin Core regtest only. No mainnet, no real coins.");
    FeeSchedule fees;
    fees.anchor_vbytes = estimate_anchor_vbytes(80);
    auto quote = quote_fee(fees, 100000);
    log.line("Fee model: 1 base-unit execution fee + ceil(anchor_vbytes * sat/vB / 4096).");
    log.line("Anchor size model: 202 vB (68 vB input + 31 vB change + 92 vB OP_RETURN + 11 vB overhead).");
    log.line("USD uses an assumed Bitcoin price. 1 xSAT base unit is pegged to 1 satoshi by the federation. Fees are TCH.");
    log.line("The quote uses 50 sat/vB so a full batch still covers the anchor at the top of the example range.");
    log.line("Default quote: " + std::to_string(quote.total_sats) + " sats = " + quote.format_usd() +
             " at an assumed $100000/BTC (under $0.01).");
    bool all_sub = true;
    for (const auto& row : example_matrix(fees.spread_txs))
        if (!row.is_subcent()) all_sub = false;
    if (!all_sub) throw Error("a fee quote exceeded one cent");
    log.line("Checked 5/10/20/50 sat/vB at $40k, $60k, $100k, $150k, and $200k per BTC: every quote is under $0.01.");
    log.line("A batch that seals before 4096 txs is subsidized by the anchor wallet. The user price does not rise.");

    State bench;
    std::vector<Keypair> keys;
    for (int i = 0; i < 64; ++i) {
        keys.push_back(Keypair::generate());
        bench.accounts[keys.back().public_key] = Account{1'000'000, 0, 0};
    }
    std::vector<Transaction> txs;
    for (int i = 0; i < 32; ++i) {
        auto tx = Transaction::transfer(keys[i].public_key, keys[i + 32].public_key, 1, 1, 0, "bench");
        tx.sign(keys[i]);
        txs.push_back(std::move(tx));
    }
    auto sched = schedule(bench, txs, "bench", 1, keys[0].public_key);
    std::vector<Transaction> flat;
    for (const auto& wave : sched.waves) flat.insert(flat.end(), wave.begin(), wave.end());
    auto started = std::chrono::steady_clock::now();
    auto exec = execute(bench, flat, "bench", 1, keys[0].public_key);
    auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started);
    log.line("local benchmark (this machine, in-process, not a network result): 32 disjoint transfers, " +
             std::to_string(exec.waves) + " wave, " + std::to_string(static_cast<int>(elapsed.count() * 1000)) + " ms, " +
             std::to_string(static_cast<int>(32.0 / elapsed.count())) + " tx/s");

    std::filesystem::create_directories(data_dir);
    auto regtest = start_bitcoind(data_dir, btc_port, bitcoind);
    auto info = regtest.rpc.assert_safe_chain("regtest");
    log.line("bitcoind chain=" + info + " blocks=" + std::to_string(regtest.rpc.block_count()) + " port=" + std::to_string(btc_port));
    regtest.rpc.create_wallet("anchor");
    regtest.rpc.create_wallet("user");
    auto anchor_addr = regtest.rpc.new_address("anchor");
    regtest.rpc.generate_to("anchor", 101, anchor_addr);
    auto user_fund = regtest.rpc.new_address("user");
    regtest.rpc.send_to("anchor", user_fund, 200'000'000);
    regtest.rpc.generate_to("anchor", 1, anchor_addr);
    log.line("funded the anchor wallet (101 blocks) and the depositor wallet (2 BTC)");

    std::vector<std::array<uint8_t, 32>> secrets;
    std::vector<std::array<uint8_t, 33>> pubs;
    for (int i = 0; i < 3; ++i) {
        std::array<uint8_t, 32> secret{};
        randombytes_buf(secret.data(), 32);
        while (true) {
            try {
                pubs.push_back(pubkey_from_secret(secret));
                secrets.push_back(secret);
                break;
            } catch (...) {
                randombytes_buf(secret.data(), 32);
            }
        }
    }
    auto script = multisig_redeem_script(2, pubs);
    auto address = p2sh_address(script, kRegtestP2shVersion);
    auto redeem_hex = hex_encode(script.data(), script.size());
    auto decoded = regtest.rpc.call("decodescript", nlohmann::json::array({redeem_hex}));
    if (decoded.value("p2sh", "") != address) throw Error("Core P2SH address does not match the local derivation");
    std::vector<std::string> wifs;
    for (const auto& s : secrets) wifs.push_back(wif_encode(s, kRegtestWifVersion));
    std::ofstream offline(data_dir / "federation-offline.wif");
    offline << "# Offline federation cosigner. The node is not given this key.\n" << wifs[2] << "\n";
    std::vector<std::string> pub_hex;
    for (const auto& p : pubs) pub_hex.push_back(hex_encode(p.data(), p.size()));
    std::sort(pub_hex.begin(), pub_hex.end());
    std::string pubs_toml;
    for (size_t i = 0; i < pub_hex.size(); ++i) pubs_toml += (i ? ", " : "") + ("\"" + pub_hex[i] + "\"");
    std::string online_wifs = "[\"" + wifs[0] + "\", \"" + wifs[1] + "\"]";
    log.line("federation bridge is 2-of-3 P2SH " + address + " (third key is offline at " + (data_dir / "federation-offline.wif").string() + ")");

    auto sequencer = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto federation = Keypair::generate();
    uint16_t leader_port = free_port();
    uint16_t follower_port = free_port();
    std::string leader_listen = "127.0.0.1:" + std::to_string(leader_port);
    std::string follower_listen = "127.0.0.1:" + std::to_string(follower_port);
    std::string btc_url = "http://127.0.0.1:" + std::to_string(btc_port);
    auto genesis_cfg = NodeConfig::from_toml(node_text(data_dir / "leader", leader_listen, "leader", "", btc_url, address, redeem_hex,
                                                      pubs_toml, online_wifs, sequencer, prover, faucet, federation, "", true));
    auto genesis = build_genesis(genesis_cfg, sequencer);
    auto genesis_hex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    auto leader_cfg = NodeConfig::from_toml(node_text(data_dir / "leader", leader_listen, "leader", "", btc_url, address, redeem_hex,
                                                     pubs_toml, online_wifs, sequencer, prover, faucet, federation, genesis_hex, true));
    std::ofstream(data_dir / "leader.toml") << node_text(data_dir / "leader", leader_listen, "leader", "", btc_url, address, redeem_hex,
                                                         pubs_toml, online_wifs, sequencer, prover, faucet, federation, genesis_hex, true);
    auto leader = start(leader_cfg);
    std::string leader_url = leader.rpc_url();
    auto follower_cfg = NodeConfig::from_toml(node_text(data_dir / "follower", follower_listen, "follower", leader_url, btc_url, address,
                                                       redeem_hex, pubs_toml, "[]", sequencer, prover, faucet, federation, genesis_hex, false));
    auto follower = start(follower_cfg);
    std::string follower_url = follower.rpc_url();
    log.line("leader " + leader_url + " and follower " + follower_url + " genesis " + hex_encode(leader.head().genesis_hash));
    if (leader.head().state_root != follower.head().state_root) throw Error("genesis roots differ");

    std::vector<Keypair> users;
    for (int i = 0; i < 4; ++i) users.push_back(Keypair::generate());
    for (const auto& user : users) {
        auto result = l2_call(leader_url, "tachyoncoin_faucet", {{"address", user.address()}, {"amount", "10"}});
        Preconfirmation pre;
        pre.tx_hash = parse_hash(result["tx_hash"].get<std::string>());
        pre.block_hash = parse_hash(result["block_hash"].get<std::string>());
        pre.state_root = parse_hash(result["state_root"].get<std::string>());
        pre.block_height = result["block_height"].get<uint64_t>();
        auto sig = hex_decode(result["preconfirmation"]["signature"].get<std::string>());
        std::memcpy(pre.signature.data(), sig.data(), 64);
        pre.verify(sequencer.public_key);
        log.line("faucet " + user.address() + " soft in " + std::to_string(result["latency_ms"].get<uint64_t>()) +
                 " ms (preconfirmation verified)");
    }
    uint64_t min_fee = leader.min_fee();
    auto tx_a = Transaction::transfer(users[0].public_key, users[1].public_key, 100'000'000, min_fee, 0, leader.head().chain_id);
    auto tx_b = Transaction::transfer(users[2].public_key, users[3].public_key, 100'000'000, min_fee, 0, leader.head().chain_id);
    tx_a.sign(users[0]);
    tx_b.sign(users[2]);
    auto ha = leader.admit(tx_a);
    auto hb = leader.admit(tx_b);
    auto ra = leader.wait_tx(ha, 3000);
    auto rb = leader.wait_tx(hb, 3000);
    log.line("parallel transfers soft in " + std::to_string(ra.latency_ms) + " ms and " + std::to_string(rb.latency_ms) + " ms");
    if (ra.block_height == rb.block_height) {
        auto summary = leader.block_summary(ra.block_height);
        log.line("slot block " + std::to_string(summary->height) + " executed " + std::to_string(summary->tx_count) + " txs in " +
                 std::to_string(summary->waves) + " wave(s)");
        if (summary->waves != 1) throw Error("expected one parallel wave");
    }
    auto acct0 = l2_call(leader_url, "tachyoncoin_getAccount", {{"address", users[0].address()}});
    auto extra = Transaction::transfer(users[0].public_key, users[1].public_key, parse_decimal_amount("1"), min_fee,
                                       acct0["nonce"].get<uint64_t>(), leader.head().chain_id);
    extra.sign(users[0]);
    auto included = l2_call(leader_url, "tachyoncoin_sendTransaction", {{"tx", hex_encode(extra.to_bytes().data(), extra.to_bytes().size())}});
    log.line("wallet transfer of 1 TCH included at height " + std::to_string(included["block_height"].get<uint64_t>()) +
             " (fee " + std::to_string(min_fee) + " base units)");

    auto batch = wait_for(std::chrono::seconds(15), "batch 1", [&]() -> std::optional<nlohmann::json> {
        try {
            return l2_call(leader_url, "tachyoncoin_getBatch", {{"number", 1}});
        } catch (const std::exception& e) {
            if (std::string(e.what()).find("no batch") != std::string::npos) return std::nullopt;
            throw;
        }
    });
    log.line("batch " + std::to_string(batch["number"].get<uint64_t>()) + " proved (mock Ed25519 proof) finality " +
             batch.value("finality", "") + " root " + batch.value("new_root", ""));
    auto anchored = wait_for(std::chrono::seconds(20), "anchor txid", [&]() -> std::optional<std::string> {
        auto b = l2_call(leader_url, "tachyoncoin_getBatch", {{"number", 1}});
        if (b["anchor_txid"].is_string()) return b["anchor_txid"].get<std::string>();
        return std::nullopt;
    });
    log.line("anchor broadcast in settlement tx " + anchored + " (0 confirmations, finality broadcast)");
    regtest.rpc.generate_to("anchor", 1, anchor_addr);
    auto confs = wait_for(std::chrono::seconds(10), "confirmations", [&]() -> std::optional<int64_t> {
        auto b = l2_call(leader_url, "tachyoncoin_getBatch", {{"number", 1}});
        auto c = b.value("confirmations", 0);
        auto f = b.value("finality", "");
        if (c >= 1 && (f == "anchored" || f == "finalized")) return c;
        return std::nullopt;
    });
    log.line("after 1 settlement block: batch 1 is anchored, confirmations=" + std::to_string(confs));
    regtest.rpc.generate_to("anchor", 2, anchor_addr);
    confs = wait_for(std::chrono::seconds(10), "finality", [&]() -> std::optional<int64_t> {
        auto b = l2_call(leader_url, "tachyoncoin_getBatch", {{"number", 1}});
        if (b.value("finality", "") == "finalized") return b.value("confirmations", 0);
        return std::nullopt;
    });
    log.line("after 3 settlement blocks: batch 1 is finalized, confirmations=" + std::to_string(confs));

    auto proof = l2_call(leader_url, "tachyoncoin_getMerkleProof", {{"address", users[1].address()}});
    MerkleProof merkle;
    merkle.address = decode_address(proof["address"].get<std::string>());
    merkle.balance = std::stoull(proof["anchored_balance"].get<std::string>());
    merkle.xsat = std::stoull(proof.value("anchored_xsat", "0"));
    merkle.nonce = proof["anchored_nonce"].get<uint64_t>();
    merkle.leaf = parse_hash(proof["leaf"].get<std::string>());
    merkle.root = parse_hash(proof["state_root"].get<std::string>());
    for (size_t i = 0; i < proof["siblings"].size() && i < merkle.siblings.size(); ++i)
        merkle.siblings[i] = parse_hash(proof["siblings"][i].get<std::string>());
    if (!merkle.verify()) throw Error("Merkle branch does not match the claimed state root");
    auto tip = regtest.rpc.block_count();
    auto [anchors, deposits, utxos] = scan_range(regtest.rpc, 0, tip, "");
    (void)deposits;
    (void)utxos;
    Hash batch_hash = parse_hash(proof["batch_hash"].get<std::string>());
    bool found = false;
    std::string found_txid;
    uint64_t found_confs = 0;
    for (const auto& a : anchors) {
        if (a.commitment.state_root == merkle.root && a.commitment.batch_hash == batch_hash) {
            found = true;
            found_txid = a.txid;
            found_confs = a.confs;
        }
    }
    if (!found) throw Error("the state root is not in a TachyonCoin OP_RETURN on the settlement chain");
    log.line("merkle check for batch " + std::to_string(proof["batch_number"].get<uint64_t>()) + ": leaf balance " +
             std::to_string(merkle.balance) + " matches state root " + hex_encode(merkle.root) + " in settlement tx " + found_txid +
             " (" + std::to_string(found_confs) + " confirmations)");
    log.line("anchored balance \"" + proof["anchored_balance_tch"].get<std::string>() + "\" TCH, soft balance \"" +
             proof["current_balance_tch"].get<std::string>() + "\" TCH");

    reorg_anchor(log, regtest.rpc, leader_url, anchor_addr, anchored);

    auto depositor = Keypair::generate();
    uint64_t deposit_sats = 50'000'000;
    auto marker = DepositMarker{depositor.public_key}.encode();
    nlohmann::json outputs = {{address, format_sats(deposit_sats)}, {"data", hex_encode(marker.data(), marker.size())}};
    auto raw = regtest.rpc.call("createrawtransaction", nlohmann::json::array({nlohmann::json::array(), outputs}));
    auto funded = regtest.rpc.call_wallet("user", "fundrawtransaction", nlohmann::json::array({raw.get<std::string>(), {{"fee_rate", 5}}}));
    auto signed_tx = regtest.rpc.call_wallet("user", "signrawtransactionwithwallet", nlohmann::json::array({funded.value("hex", "")}));
    if (!signed_tx.value("complete", false)) throw Error("deposit signature incomplete");
    auto deposit_txid = regtest.rpc.call("sendrawtransaction", nlohmann::json::array({signed_tx.value("hex", "")})).get<std::string>();
    log.line("deposited 0.50000000 BTC to the federation, settlement tx " + deposit_txid);
    regtest.rpc.generate_to("anchor", 3, anchor_addr);
    auto credited = wait_for(std::chrono::seconds(20), "deposit credit", [&]() -> std::optional<nlohmann::json> {
        auto acct = l2_call(leader_url, "tachyoncoin_getAccount", {{"address", depositor.address()}});
        if (std::stoull(acct.value("xsat", "0")) >= deposit_sats) return acct;
        return std::nullopt;
    });
    auto follower_acct = l2_call(follower_url, "tachyoncoin_getAccount", {{"address", depositor.address()}});
    log.line("leader credited \"" + credited["xsat_amount"].get<std::string>() + "\" xSAT after 3 confirmations; follower xSAT \"" +
             follower_acct["xsat_amount"].get<std::string>() + "\"");

    auto payout_addr = regtest.rpc.new_address("user");
    auto funded_fee = l2_call(leader_url, "tachyoncoin_faucet", {{"address", depositor.address()}, {"amount", "1"}});
    log.line("faucet sent 1 TCH to the depositor for the withdrawal fee (soft in " +
             std::to_string(funded_fee["latency_ms"].get<uint64_t>()) + " ms)");
    auto dep_acct = l2_call(leader_url, "tachyoncoin_getAccount", {{"address", depositor.address()}});
    auto burn = Transaction::withdraw(depositor.public_key, parse_decimal_amount("0.2"), min_fee, dep_acct["nonce"].get<uint64_t>(),
                                      leader.head().chain_id, payout_addr);
    burn.sign(depositor);
    auto burned = l2_call(leader_url, "tachyoncoin_sendTransaction", {{"tx", hex_encode(burn.to_bytes().data(), burn.to_bytes().size())}});
    std::string burn_hash = burned["tx_hash"].get<std::string>();
    log.line("withdrawal of 0.2 xSAT is soft in block " + std::to_string(burned["block_height"].get<uint64_t>()) + " (burn tx " + burn_hash + ")");
    std::string announced, mined_for;
    std::string payout = wait_for(std::chrono::seconds(40), "federation payout", [&]() -> std::optional<std::string> {
        auto tx = l2_call(leader_url, "tachyoncoin_getTransaction", {{"hash", burn_hash}});
        std::string finality = tx.value("finality", "");
        if (finality != announced) {
            log.line("withdrawal finality is now " + finality);
            announced = finality;
        }
        if (finality == "broadcast" && mined_for != "one") {
            regtest.rpc.generate_to("anchor", 1, anchor_addr);
            mined_for = "one";
        } else if (finality == "anchored" && mined_for != "final") {
            regtest.rpc.generate_to("anchor", 2, anchor_addr);
            mined_for = "final";
        }
        try {
            auto w = l2_call(leader_url, "tachyoncoin_getWithdrawal", {{"tx", burn_hash}});
            if (w["payout_txid"].is_string()) return w["payout_txid"].get<std::string>();
        } catch (...) {
        }
        return std::nullopt;
    });
    auto [pconfs, payout_tx] = regtest.rpc.raw_transaction(payout);
    (void)pconfs;
    uint64_t paid = 0;
    for (const auto& v : payout_tx.vouts)
        if (v.address && *v.address == payout_addr) paid = v.sats;
    if (paid > 19'990'000 + 1 || 19'990'000 > paid + 1) throw Error("payout output is " + std::to_string(paid) + " sats");
    log.line("federation paid " + std::to_string(paid) + " sats to " + payout_addr + " in settlement tx " + payout);
    regtest.rpc.generate_to("anchor", 1, anchor_addr);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        if (leader.head().height == follower.head().height && leader.head().state_root == follower.head().state_root && leader.head().height > 0)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (leader.head().state_root != follower.head().state_root) throw Error("roots diverged");
    log.line("both nodes agree on height " + std::to_string(leader.head().height) + " root " + hex_encode(leader.head().state_root));
    auto saved_root = leader.head().state_root;
    auto saved_height = leader.head().height;
    auto saved = leader.account(depositor.public_key);
    follower.stop();
    leader.stop();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    auto again = start(leader_cfg);
    if (again.head().height != saved_height || again.head().state_root != saved_root) throw Error("leader state did not survive restart");
    if (again.account(depositor.public_key).xsat != saved.xsat || again.account(depositor.public_key).balance != saved.balance) {
        throw Error("depositor balance did not survive restart");
    }
    log.line("leader restarted from disk at height " + std::to_string(saved_height) + ", root unchanged, depositor xSAT " +
             std::to_string(saved.xsat) + " TCH " + std::to_string(saved.balance));
    log.line("demo finished");
    again.stop();
    return log.text;
}

int run_demo(int argc, char** argv) {
    (void)argc;
    (void)argv;
    try {
        auto dir = std::filesystem::temp_directory_path() / "tachyoncoin-demo";
        std::filesystem::remove_all(dir);
        auto text = execute_demo(find_bitcoind(), dir, free_port());
        return text.find("demo finished") == std::string::npos ? 1 : 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}

}  // namespace tachyoncoin
