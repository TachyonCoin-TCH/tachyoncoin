#include "tachyoncoin/node.hpp"
#include "tachyoncoin/state.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>

namespace {

void write_file(const std::filesystem::path& path, const std::vector<uint8_t>& bytes) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

void write_text(const std::filesystem::path& path, const std::string& text) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream out(path);
    out << text;
}

tachyoncoin::Keypair key_at(uint8_t id) {
    std::array<uint8_t, 32> seed{};
    seed.fill(id);
    return tachyoncoin::Keypair::from_secret(seed);
}

std::vector<uint8_t> framed(const std::vector<tachyoncoin::Transaction>& txs) {
    std::vector<uint8_t> out;
    for (const auto& tx : txs) {
        auto raw = tx.to_bytes();
        uint32_t n = static_cast<uint32_t>(raw.size());
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(n >> (8 * i)));
        out.insert(out.end(), raw.begin(), raw.end());
    }
    return out;
}

}  // namespace

int main() {
    using namespace tachyoncoin;
    auto alice = key_at(1);
    auto bob = key_at(2);
    auto carol = key_at(3);
    auto fed = key_at(4);
    const std::string chain = "tachyoncoin-fuzz";

    auto transfer = Transaction::transfer(alice.public_key, bob.public_key, 50, 1, 0, chain);
    transfer.sign(alice);
    auto second = Transaction::transfer(carol.public_key, bob.public_key, 7, 1, 0, chain);
    second.sign(carol);
    auto withdraw = Transaction::withdraw(alice.public_key, 5, 1, 1, chain, "bcrt1qexampleaddress000000");
    withdraw.sign(alice);
    Hash deposit_id{};
    deposit_id[0] = 0xab;
    auto deposit = Transaction::deposit(fed.public_key, bob.public_key, 1000, 0, chain, deposit_id);
    deposit.sign(fed);

    write_file("fuzz/corpus/fuzz_tx_deserialize/transfer", transfer.to_bytes());
    write_file("fuzz/corpus/fuzz_tx_deserialize/withdraw", withdraw.to_bytes());
    write_file("fuzz/corpus/fuzz_tx_deserialize/deposit", deposit.to_bytes());
    write_file("fuzz/corpus/fuzz_tx_deserialize/empty", {});

    State state;
    state.accounts[alice.public_key] = Account{1'000'000, 1'000'000, 0};
    state.accounts[carol.public_key] = Account{1'000'000, 0, 0};
    state.accounts[bob.public_key] = Account{0, 0, 0};
    auto sched = schedule(state, {transfer, second}, chain, 0, fed.public_key);
    std::vector<Transaction> flat;
    for (const auto& wave : sched.waves)
        for (const auto& tx : wave) flat.push_back(tx);
    auto exec = execute(state, flat, chain, 0, fed.public_key);
    Block block;
    block.chain_id = chain;
    block.height = 1;
    block.parent = sha256(std::string_view("parent"));
    block.slot = 1;
    block.timestamp_ms = 1'700'000'000'000;
    block.tx_root = merkle_root({transfer.hash()});
    block.waves = exec.waves;
    block.coinbase = 5'000'000'000ull;
    block.bits = kRegtestPowLimitBits;
    block.miner = alice.public_key;
    block.txs = {transfer};
    auto mined = apply_coinbase(exec.state, block.miner, block.coinbase, transfer.fee, block.height, EmissionParams::production());
    block.state_root = mined.root();
    auto header = block.pow_header();
    auto nonce = mine_nonce(header.data(), header.size(), block.bits);
    if (!nonce) {
        std::cerr << "failed to mine a seed block\n";
        return 1;
    }
    block.nonce = *nonce;
    block.sign(alice);
    write_file("fuzz/corpus/fuzz_block_deserialize/mined", block.to_bytes());
    Block bare = block;
    bare.nonce = 0;
    bare.signature = {};
    write_file("fuzz/corpus/fuzz_block_deserialize/unmined", bare.to_bytes());
    write_file("fuzz/corpus/fuzz_block_deserialize/empty", {});

    write_text("fuzz/corpus/fuzz_rpc_json/supply",
               R"({"jsonrpc":"2.0","id":1,"method":"tachyoncoin_getsupply","params":{}})");
    write_text("fuzz/corpus/fuzz_rpc_json/mining",
               R"({"jsonrpc":"2.0","id":1,"method":"tachyoncoin_getmininginfo","params":{}})");
    write_text("fuzz/corpus/fuzz_rpc_json/head",
               R"({"jsonrpc":"2.0","id":1,"method":"tachyoncoin_getChainHead","params":{}})");
    write_text("fuzz/corpus/fuzz_rpc_json/bad", "{");
    write_text("fuzz/corpus/fuzz_rpc_json/empty", "");

    auto proof = exec.state.prove(bob.public_key);
    std::vector<uint8_t> proof_bytes;
    proof_bytes.insert(proof_bytes.end(), proof.address.begin(), proof.address.end());
    auto put_u64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) proof_bytes.push_back(static_cast<uint8_t>(v >> (8 * i)));
    };
    put_u64(proof.balance);
    put_u64(proof.xsat);
    put_u64(proof.nonce);
    proof_bytes.insert(proof_bytes.end(), proof.leaf.begin(), proof.leaf.end());
    for (const auto& sib : proof.siblings) proof_bytes.insert(proof_bytes.end(), sib.begin(), sib.end());
    proof_bytes.insert(proof_bytes.end(), proof.root.begin(), proof.root.end());
    write_file("fuzz/corpus/fuzz_merkle_proof/bob", proof_bytes);
    write_file("fuzz/corpus/fuzz_merkle_proof/empty", {});

    AnchorCommitment anchor{1, exec.state.root(), sha256(std::string_view("batch"))};
    auto anchor_bytes = anchor.encode();
    write_file("fuzz/corpus/fuzz_tach_opreturn/anchor", {anchor_bytes.begin(), anchor_bytes.end()});
    auto marker = DepositMarker{bob.public_key}.encode();
    write_file("fuzz/corpus/fuzz_tach_opreturn/deposit", {marker.begin(), marker.end()});
    std::vector<uint8_t> script{0x6a, 0x4c, 80};
    script.insert(script.end(), anchor_bytes.begin(), anchor_bytes.end());
    write_file("fuzz/corpus/fuzz_tach_opreturn/script", script);

    write_file("fuzz/corpus/fuzz_state_transition/two-transfers", framed({transfer, second}));
    write_file("fuzz/corpus/fuzz_state_transition/block", block.to_bytes());
    write_file("fuzz/corpus/fuzz_state_transition/empty", {});

    std::cout << "wrote fuzz/corpus seeds\n";
    return 0;
}
