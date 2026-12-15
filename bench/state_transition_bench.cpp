#include "tachyoncoin/state.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr int kWarmup = 200;
constexpr int kSamples = 3000;

std::vector<uint8_t> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + path.string());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), {});
}

tachyoncoin::State funded_for(const tachyoncoin::Transaction& tx) {
    tachyoncoin::State seed;
    seed.accounts[tx.sender] = tachyoncoin::Account{1'000'000'000'000ull, 1'000'000'000'000ull, tx.nonce};
    if (tx.receiver != tx.sender) {
        seed.accounts[tx.receiver] = tachyoncoin::Account{1'000'000'000'000ull, 1'000'000'000'000ull, 0};
    }
    return seed;
}

// One inclusion of the block: parse, check and apply the transaction, pay the
// coinbase, and read the post-state root. The funded accounts already exist,
// the way they would on a node that is about to take the block.
tachyoncoin::Hash transition(const std::vector<uint8_t>& bytes, const tachyoncoin::State& seed) {
    using namespace tachyoncoin;
    Block block = Block::from_bytes(bytes);
    if (block.txs.size() != 1) throw std::runtime_error("expected one transaction");
    const Transaction& tx = block.txs[0];
    auto exec = execute(seed, block.txs, tx.chain_id, 0, tx.sender);
    State next = apply_coinbase(std::move(exec.state), block.miner, block.coinbase, tx.fee, block.height,
                                EmissionParams::production());
    return next.root();
}

double percentile(std::vector<double> values, double p) {
    if (values.empty()) return 0;
    std::sort(values.begin(), values.end());
    double rank = p * static_cast<double>(values.size() - 1);
    size_t i = static_cast<size_t>(rank);
    double frac = rank - static_cast<double>(i);
    if (i + 1 >= values.size()) return values.back();
    return values[i] * (1.0 - frac) + values[i + 1] * frac;
}

std::vector<double> time_loop(const std::vector<uint8_t>& bytes, const tachyoncoin::State& seed, bool warm) {
    using clock = std::chrono::steady_clock;
    if (warm) {
        auto block = tachyoncoin::Block::from_bytes(bytes);
        block.txs[0].verify_signature();
    }
    for (int i = 0; i < kWarmup; ++i) {
        auto root = transition(bytes, seed);
        if (root[0] == 0xFF && root[1] == 0xFF) std::cerr << "unreachable\n";
    }
    std::vector<double> samples;
    samples.reserve(kSamples);
    tachyoncoin::Hash last{};
    for (int i = 0; i < kSamples; ++i) {
        if (!warm) tachyoncoin::clear_signature_cache();
        auto t0 = clock::now();
        last = transition(bytes, seed);
        auto t1 = clock::now();
        samples.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    if (tachyoncoin::hex_encode(last).empty()) std::cerr << "no root\n";
    return samples;
}

void report(const char* label, const std::vector<double>& samples) {
    double sum = 0;
    for (double v : samples) sum += v;
    std::cout << label << " n=" << samples.size() << " median_us=" << percentile(samples, 0.50)
              << " p99_us=" << percentile(samples, 0.99) << " min_us=" << percentile(samples, 0.0)
              << " mean_us=" << (sum / static_cast<double>(samples.size())) << "\n";
}

template <class F>
double median_call(F&& fn) {
    using clock = std::chrono::steady_clock;
    for (int i = 0; i < 50; ++i) fn();
    std::vector<double> samples;
    samples.reserve(500);
    for (int i = 0; i < 500; ++i) {
        auto t0 = clock::now();
        fn();
        auto t1 = clock::now();
        samples.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    return percentile(samples, 0.50);
}

}  // namespace

std::vector<uint8_t> sample_block() {
    using namespace tachyoncoin;
    std::array<uint8_t, 32> sender_seed{}, receiver_seed{}, miner_seed{};
    sender_seed.fill(0x11);
    receiver_seed.fill(0x22);
    miner_seed.fill(0x33);
    auto sender = Keypair::from_secret(sender_seed);
    auto receiver = Keypair::from_secret(receiver_seed);
    auto miner = Keypair::from_secret(miner_seed);
    Transaction tx = Transaction::transfer(sender.public_key, receiver.public_key, 1, 1, 0, "tachyoncoin");
    tx.sign(sender);
    Block block;
    block.chain_id = "tachyoncoin";
    block.height = 1;
    block.coinbase = 5'000'000'000ull;
    block.miner = miner.public_key;
    block.txs = {tx};
    block.tx_root = merkle_root({tx.hash()});
    return block.to_bytes();
}

int main(int argc, char** argv) {
    auto bytes = argc > 1 ? read_file(argv[1]) : sample_block();
    auto block = tachyoncoin::Block::from_bytes(bytes);
    auto seed = funded_for(block.txs[0]);
    auto exec = tachyoncoin::execute(seed, block.txs, block.txs[0].chain_id, 0, block.txs[0].sender);
    auto next = tachyoncoin::apply_coinbase(exec.state, block.miner, block.coinbase, block.txs[0].fee, block.height,
                                          tachyoncoin::EmissionParams::production());
    std::cout << "root " << tachyoncoin::hex_encode(next.root()) << "\n";
    std::cout << "parallel_eq_sequential "
              << (exec.state.root() ==
                  tachyoncoin::execute_sequential(seed, block.txs, block.txs[0].chain_id, 0, block.txs[0].sender)
                      .state.root())
              << "\n";

    auto cold = time_loop(bytes, seed, false);
    report("cold", cold);

    // Warm: the signature was checked once, as it would be at preconfirmation,
    // and the timed region still runs the full inclusion path.
    auto warm = time_loop(bytes, seed, true);
    report("warm", warm);

    auto tx = block.txs[0];
    std::cout << "part verify_cold_us=" << median_call([&] {
        tachyoncoin::clear_signature_cache();
        tx.verify_signature();
    }) << "\n";
    std::cout << "part verify_warm_us=" << median_call([&] { tx.verify_signature(); }) << "\n";
    std::cout << "part parse_us=" << median_call([&] { auto b = tachyoncoin::Block::from_bytes(bytes); (void)b.txs.size(); })
              << "\n";
    std::cout << "part root_fresh_us=" << median_call([&] {
        tachyoncoin::State changed = next;
        changed.accounts[tx.sender].nonce += 1;
        auto r = changed.root();
        (void)r;
    }) << "\n";
    std::cout << "part root_repeat_us=" << median_call([&] { auto r = next.root(); (void)r; }) << "\n";
    std::cout << "part hash_node_chain_us=";
    {
        using clock = std::chrono::steady_clock;
        tachyoncoin::Hash h{};
        auto t0 = clock::now();
        constexpr int kChain = 256;
        constexpr int kRep = 200;
        for (int n = 0; n < kRep; ++n) {
            for (int i = 0; i < kChain; ++i) {
                // Hash a 76-byte node image through the public SHA-256.
                uint8_t buf[76];
                std::memcpy(buf, "TACH.node.v1", 12);
                std::memcpy(buf + 12, h.data(), 32);
                std::memcpy(buf + 44, h.data(), 32);
                h = tachyoncoin::sha256(buf, sizeof(buf));
            }
        }
        auto us = std::chrono::duration<double, std::micro>(clock::now() - t0).count();
        std::cout << (us / kRep) << " digest0=" << int(h[0]) << "\n";
    }
    return 0;
}
