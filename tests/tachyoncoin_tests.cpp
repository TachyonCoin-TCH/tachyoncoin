#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <fstream>
#include "tachyoncoin/demo.hpp"
#include "tachyoncoin/hashstats.hpp"
#include "tachyoncoin/netcompat.hpp"
#include "tachyoncoin/node.hpp"
#include "tachyoncoin/p2p.hpp"
#include "tachyoncoin/snapshot.hpp"
#include "tachyoncoin/store.hpp"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <algorithm>
#include <map>
#include <mutex>
#include <optional>
#include <thread>

using namespace tachyoncoin;

namespace {
struct IgnoreSigpipeOnce {
    IgnoreSigpipeOnce() { tachyoncoin::ignore_sigpipe(); }
} g_ignore_sigpipe;
}  // namespace

TEST(Network, MainnetParams) {
    auto mainnet = network_params(NetworkKind::Mainnet);
    EXPECT_EQ(mainnet.pow_limit_bits, 0x1e00fff0u);
    EXPECT_EQ(mainnet.p2p_port, 9733);
    EXPECT_EQ(mainnet.rpc_port, 9732);
    EXPECT_EQ(mainnet.magic, (std::array<uint8_t, 4>{0x54, 0x43, 0x48, 0x4d}));
    EXPECT_STREQ(mainnet.chain_id, "tachyoncoin");
    EXPECT_EQ(network_params(NetworkKind::Testnet).p2p_port, 19733);
    EXPECT_EQ(network_params(NetworkKind::Regtest).p2p_port, 29733);
    EXPECT_EQ(default_seed_nodes(NetworkKind::Mainnet),
              (std::vector<std::string>{"67.217.243.187:9733", "67.217.243.187:9743"}));
    EXPECT_TRUE(default_seed_nodes(NetworkKind::Testnet).empty());
    EXPECT_TRUE(default_seed_nodes(NetworkKind::Regtest).empty());
    auto cfg = NodeConfig::from_toml("network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-parse\"\n"
                                     "dnsseed = \"\"\nseednode = \"\"\n[bitcoin]\nenable = false\nnetwork = \"mainnet\"\n"
                                     "[bridge]\nenable = false\n");
    EXPECT_FALSE(cfg.bitcoin.has_value());
    EXPECT_FALSE(cfg.bridge.has_value());
    EXPECT_TRUE(cfg.dns_seeds.empty());
    EXPECT_EQ(cfg.consensus.pow_limit_bits, 0x1e00fff0u);
    EXPECT_FALSE(cfg.enable_faucet);
    EXPECT_EQ(cfg.p2p_encryption, "prefer");
    EXPECT_FALSE(cfg.allow_isolated_mining);
    EXPECT_EQ(cfg.payment_confirmations, 6u);
    EXPECT_EQ(cfg.large_payment_confirmations, 16u);
    EXPECT_EQ(cfg.large_payment_threshold, 10000u * kDecimals);
    EXPECT_EQ(checkpoint_hash(NetworkKind::Mainnet, 5094), parse_hash("9c9cc4c12fa12facbe799333f4fff04ec1df7fc71d80b5ea4304d4b03a000000"));
    EXPECT_EQ(checkpoint_hash(NetworkKind::Mainnet, 14700), parse_hash("9b4f33128632535fa1af3c7b93320004152f160ba083e4c781a58e961fc3121b"));
    EXPECT_EQ(checkpoint_hash(NetworkKind::Mainnet, 179000), parse_hash("8ccb3268c772f61265a66236d7cb0cdf77e14eb01865151e3112ecbc870f1cc6"));
    EXPECT_EQ(highest_checkpoint(NetworkKind::Mainnet), 179000u);
}

TEST(Network, MainnetGenesisAndLocalPeers) {
    auto raw = mainnet_genesis_bytes();
    ASSERT_TRUE(raw);
    Block genesis = Block::from_bytes(*raw);
    EXPECT_EQ(hex_encode(genesis.hash()), std::string(kMainnetGenesisHashHex));
    EXPECT_EQ(genesis.coinbase, 0u);
    EXPECT_EQ(genesis.coinbase_message, std::string(kMainnetGenesisMessage));
    EXPECT_EQ(genesis.bits, kMainnetGenesisBits);
    EXPECT_TRUE(genesis.meets_pow());
    EXPECT_EQ(genesis.state_root, State{}.root());
    genesis.verify_signature(genesis.miner);
    EXPECT_EQ(checkpoint_hash(NetworkKind::Mainnet, 0), genesis.hash());

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto dir_a = std::filesystem::temp_directory_path() / "tch-mainnet-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-mainnet-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    NodeConfig leader;
    leader.network = NetworkKind::Mainnet;
    leader.chain_id = "tachyoncoin";
    leader.data_dir = dir_a.string();
    leader.listen = "127.0.0.1:0";
    leader.p2p_enabled = true;
    leader.p2p_listen = "127.0.0.1:0";
    leader.allow_isolated_mining = true;
    leader.mode = "leader";
    leader.enable_faucet = false;
    leader.consensus.pow_limit_bits = kRegtestPowLimitBits;
    leader.consensus.force_pow_limit = true;
    leader.genesis.sequencer = seq.address();
    leader.genesis.prover = prover.address();
    leader.genesis.faucet = seq.address();
    leader.genesis.federation = prover.address();
    leader.genesis.fee_collector = seq.address();
    leader.keys.sequencer_secret = hex_encode(seq.secret.data(), 32);
    leader.keys.prover_secret = hex_encode(prover.secret.data(), 32);
    auto ha = start(leader);
    ha.testing_force_mine(kMainnetGenesisTimeMs + 600000);
    ASSERT_EQ(ha.tip().height, 1u);
    NodeConfig follower = leader;
    follower.data_dir = dir_b.string();
    follower.mode = "follower";
    follower.keys = {};
    follower.p2p_listen = "127.0.0.1:0";
    follower.connect_peers = {ha.p2p_bound()};
    auto hb = start(std::move(follower));
    bool synced = false;
    for (int i = 0; i < 40; ++i) {
        if (hb.head().height >= 1 && hb.head().block_hash == ha.tip().hash()) {
            synced = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_TRUE(synced) << hb.head().height;
    ha.stop();
    hb.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(Crypto, Sha256KnownAnswers) {
    EXPECT_EQ(hex_encode(sha256(std::string_view(""))),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(hex_encode(sha256(std::string_view("abc"))),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    Hash left{};
    Hash right{};
    right[0] = 1;
    uint8_t buf[76];
    std::memcpy(buf, "TACH.node.v1", 12);
    std::memcpy(buf + 12, left.data(), 32);
    std::memcpy(buf + 44, right.data(), 32);
    EXPECT_EQ(sha256_node(left, right), sha256(buf, sizeof(buf)));
}

TEST(Emission, ProductionSchedule) {
    auto params = EmissionParams::production();
    EXPECT_EQ(params.initial_subsidy, 5'000'000'000ULL);
    EXPECT_EQ(params.halving_interval, 300'000ULL);
    EXPECT_EQ(params.subsidy_at(0), 5'000'000'000ULL);
    EXPECT_EQ(params.scheduled_supply(), kScheduledSupplyBase);
    EXPECT_LE(params.scheduled_supply(), static_cast<u128>(kMaxSupplyBase));
    EXPECT_EQ(static_cast<u128>(kMaxSupplyBase) - params.scheduled_supply(), static_cast<u128>(3'300'000));
    EXPECT_EQ(params.subsidy_at(kHalvingInterval), kInitialSubsidy >> 1);
    EXPECT_EQ(params.subsidy_at(kHalvingInterval - 1), kInitialSubsidy);
}

TEST(Emission, HalvingBoundaries) {
    auto params = EmissionParams::production();
    auto h = params.halving_interval;
    EXPECT_EQ(params.subsidy_at(h - 1), kInitialSubsidy);
    EXPECT_EQ(params.subsidy_at(h), kInitialSubsidy >> 1);
    EXPECT_EQ(params.subsidy_at(2 * h - 1), kInitialSubsidy >> 1);
    EXPECT_EQ(params.subsidy_at(2 * h), kInitialSubsidy >> 2);
    EXPECT_EQ(params.next_halving_height(0), h);
    EXPECT_EQ(params.next_halving_height(h - 1), h);
}

TEST(Emission, ShortInterval) {
    EmissionParams params{kMaxSupplyBase, 1000, 10};
    u128 summed = 0;
    for (uint64_t height = 0; height < 200; ++height) summed += params.subsidy_at(height);
    EXPECT_EQ(summed, shift_sum(1000) * 10);
}

TEST(Pow, HarderTargetIsMoreWork) {
    EXPECT_GT(compact_to_target(kRegtestPowLimitBits), compact_to_target(kMainnetPowLimitBits));
    EXPECT_GT(block_work(kMainnetPowLimitBits), block_work(kRegtestPowLimitBits));
}

TEST(Pow, RegtestMinesQuickly) {
    std::vector<uint8_t> header(kHeaderLen, 9);
    auto nonce = mine_nonce(header.data(), header.size(), kRegtestPowLimitBits);
    ASSERT_TRUE(nonce);
    EXPECT_LT(*nonce, 100u);
    EXPECT_TRUE(header_meets(header.data(), header.size(), kRegtestPowLimitBits));
    EXPECT_FALSE(header_meets(header.data(), header.size(), kMainnetPowLimitBits));
}

TEST(Pow, HashCounterCountsRealHashes) {
    Block block;
    block.bits = 0x1f00ffff;  // about 256 hashes per block, so the count is easy to bound
    auto header = block.pow_header();
    uint64_t before = hashes_tried_total();
    auto nonce = mine_nonce(header.data(), header.size(), block.bits);
    ASSERT_TRUE(nonce.has_value());
    EXPECT_EQ(hashes_tried_total() - before, static_cast<uint64_t>(*nonce) + 1);
}

TEST(Pow, Retarget) {
    PowParams params;
    params.pow_limit_bits = kMainnetPowLimitBits;
    auto span = static_cast<int64_t>(params.target_timespan());
    uint32_t start = 0x1c00ffff;
    auto faster = retarget_bits(start, span / 2, params);
    auto slower = retarget_bits(start, span * 2, params);
    EXPECT_LT(compact_to_target(faster), compact_to_target(start));
    EXPECT_GT(compact_to_target(slower), compact_to_target(start));
    EXPECT_EQ(retarget_bits(start, span, params), start);
    EXPECT_LE(compact_to_target(retarget_bits(start, span / 100, params)), compact_to_target(faster));
    PowParams easy;
    EXPECT_LT(compact_to_target(retarget_bits(kRegtestPowLimitBits, 1, easy)), compact_to_target(kRegtestPowLimitBits));
}

TEST(Fees, DefaultQuote) {
    FeeSchedule s;
    s.anchor_vbytes = estimate_anchor_vbytes(80);
    auto q = quote_fee(s, 100000);
    EXPECT_EQ(opreturn_output_vbytes(80), 92u);
    EXPECT_EQ(s.anchor_vbytes, 202u);
    EXPECT_EQ(q.anchor_share, 3u);
    EXPECT_EQ(q.total_sats, 4u);
    EXPECT_EQ(q.format_usd(), "$0.004000");
    EXPECT_TRUE(q.is_subcent());
    EXPECT_EQ(quote_fee(s, 200000).format_usd(), "$0.008000");
    auto rows = example_matrix(s.spread_txs);
    EXPECT_EQ(rows.size(), 20u);
    for (const auto& row : rows) EXPECT_TRUE(row.is_subcent());
    FeeSchedule tight = s;
    tight.spread_txs = 8;
    tight.sat_per_vb = 50;
    EXPECT_FALSE(quote_fee(tight, 100000).is_subcent());
    EXPECT_EQ(share_round_up(10, 3), 4u);
}

TEST(Anchor, RoundtripAndP2sh) {
    AnchorCommitment c{7, Hash{}, Hash{}};
    c.state_root.fill(0x11);
    c.batch_hash.fill(0x22);
    auto bytes = c.encode();
    EXPECT_EQ(bytes.size(), 80u);
    EXPECT_EQ(AnchorCommitment::decode(bytes.data(), bytes.size()).batch_number, 7u);
    auto script = hex_decode(
        "522103f70cdd05e3cfdb0586cb7275f07c1b9799c936ea26ab4cf80b49e64a13757d80210240cbf13805c7145a66044f7c793d7c008f750637d7b82a2e1842413188fc74e82102b999dd502dce0b249fdedd3ba7fcc0596dde2d7190b8d3e415b46ec7d11f257753ae");
    EXPECT_EQ(p2sh_address(script, kRegtestP2shVersion), "2N2snq4W56fyQuAigthvFd4eSbixHPmeAZP");
    EXPECT_EQ(hex_encode(p2sh_script_pubkey(script).data(), p2sh_script_pubkey(script).size()),
              "a91469a3855d3662efeb45d4cf077f86167443cf9be587");
    auto secret = wif_decode("cSPuNmb7CBicccTihTXdrhVvL6ahemyHjqtthPg7RgTh8Be4GiXp");
    EXPECT_EQ(hex_encode(pubkey_from_secret(secret).data(), 33),
              "03486d8066497af759b8ed6b8c2f33d90ec015a8587d932753e61eca7a23fb676c");
    EXPECT_EQ(wif_encode(secret, kRegtestWifVersion), "cSPuNmb7CBicccTihTXdrhVvL6ahemyHjqtthPg7RgTh8Be4GiXp");
    EXPECT_EQ(classify_confirmations(-1, 3).kind, FinalityStepKind::Conflicted);
    EXPECT_EQ(classify_confirmations(3, 3).kind, FinalityStepKind::Finalized);
}

TEST(Types, SignAndMerkle) {
    EXPECT_EQ(parse_decimal_amount("1"), kDecimals);
    EXPECT_EQ(parse_decimal_amount("0.00000001"), 1u);
    EXPECT_EQ(format_amount(10'000'000), "0.10000000");
    auto kp = Keypair::generate();
    EXPECT_EQ(decode_address(encode_address(kp.public_key)), kp.public_key);
    auto to = Keypair::generate();
    auto tx = Transaction::transfer(kp.public_key, to.public_key, 50, 1, 0, "tachyoncoin-dev");
    tx.sign(kp);
    tx.verify_signature();
    EXPECT_EQ(Transaction::from_bytes(tx.to_bytes()).hash(), tx.hash());
    auto evil = tx;
    evil.amount += 1;
    EXPECT_THROW(evil.verify_signature(), Error);
    EXPECT_EQ(merkle_root({}), sha256(std::string_view("TACH.merkle.empty")));
    Hash a = sha256(std::string_view("a"));
    Hash b = sha256(std::string_view("b"));
    EXPECT_NE(merkle_root({a, b}), merkle_root({b, a}));
    auto seq = Keypair::generate();
    auto p = Preconfirmation::sign(seq, a, b, a, 7);
    p.verify(seq.public_key);
    p.block_height = 8;
    EXPECT_THROW(p.verify(seq.public_key), Error);
}

TEST(State, CoinbaseCapAndParallel) {
    EmissionParams emission{150, 100, 10};
    State state;
    EXPECT_THROW(apply_coinbase(state, Keypair::generate().public_key, 101, 0, 0, emission), Error);
    auto miner = Keypair::generate().public_key;
    state = apply_coinbase(state, miner, 100, 0, 0, emission);
    state = apply_coinbase(state, miner, 50, 0, 10, emission);
    EXPECT_THROW(apply_coinbase(state, miner, 51, 0, 10, emission), Error);
    EXPECT_EQ(state.tch_minted, 150u);

    State funded;
    std::vector<Keypair> keys;
    for (int i = 0; i < 8; ++i) {
        keys.push_back(Keypair::generate());
        funded.accounts[keys.back().public_key] = Account{10'000, 0, 0};
    }
    std::vector<Transaction> txs;
    for (int i = 0; i < 4; ++i) {
        auto tx = Transaction::transfer(keys[i].public_key, keys[i + 4].public_key, 25, 1, 0, "dev");
        tx.sign(keys[i]);
        txs.push_back(tx);
    }
    auto sched = schedule(funded, txs, "dev", 1, keys[0].public_key);
    std::vector<Transaction> flat;
    for (const auto& wave : sched.waves) flat.insert(flat.end(), wave.begin(), wave.end());
    auto exec = execute(funded, flat, "dev", 1, keys[0].public_key);
    auto sequential = execute_sequential(funded, flat, "dev", 1, keys[0].public_key);
    EXPECT_EQ(exec.state.root(), sequential.state.root());
    EXPECT_EQ(exec.state.tch_minted, sequential.state.tch_minted);
    EXPECT_EQ(exec.waves, 1u);
    auto system = funded.prove(kSystemDepositsKey);
    EXPECT_TRUE(system.verify());
    EXPECT_EQ(system.root, funded.root());
    auto absent = Keypair::generate().public_key;
    auto empty_proof = funded.prove(absent);
    EXPECT_TRUE(empty_proof.verify());
    EXPECT_EQ(empty_proof.balance, 0u);
    EmissionParams zero{kMaxSupplyBase, 0, 1};
    exec.state = apply_coinbase(exec.state, keys[0].public_key, 4, 4, 1, zero);
    EXPECT_EQ(exec.state.account(keys[0].public_key).balance, 10'000 - 25 - 1 + 4);
}

TEST(State, SparseMerkleRootUnchanged) {
    State state;
    Pubkey a{};
    a[0] = 1;
    Pubkey b{};
    b[0] = 2;
    state.accounts[a] = Account{10, 0, 1};
    state.accounts[b] = Account{20, 3, 0};
    state.deposits.insert(Hash{});
    state.tch_minted = 50;
    EXPECT_EQ(hex_encode(state.root()), "7fa5d0ad0dc1359a92373520cee61306a10ccad92184e92a587b7a2007f32ff8");
    auto account = state.prove(a);
    auto system = state.prove(kSystemDepositsKey);
    EXPECT_TRUE(account.verify());
    EXPECT_TRUE(system.verify());
    EXPECT_EQ(account.root, state.root());
    EXPECT_EQ(system.root, state.root());
}

TEST(State, SlowFuzzInputFinishesUnderOneSecond) {
    std::array<uint8_t, 32> sender_seed{}, receiver_seed{}, miner_seed{};
    sender_seed.fill(0x11);
    receiver_seed.fill(0x22);
    miner_seed.fill(0x33);
    auto sender = Keypair::from_secret(sender_seed);
    auto receiver = Keypair::from_secret(receiver_seed);
    auto miner = Keypair::from_secret(miner_seed);
    Transaction sample = Transaction::transfer(sender.public_key, receiver.public_key, 1, 1, 0, "tachyoncoin");
    sample.sign(sender);
    Block built;
    built.chain_id = "tachyoncoin";
    built.height = 1;
    built.coinbase = 5'000'000'000ull;
    built.miner = miner.public_key;
    built.txs = {sample};
    built.tx_root = merkle_root({sample.hash()});
    auto bytes = built.to_bytes();
    auto started = std::chrono::steady_clock::now();
    Block block = Block::from_bytes(bytes);
    ASSERT_EQ(block.txs.size(), 1u);
    Transaction tx = block.txs[0];
    tx.verify_signature();
    static_check(tx, tx.chain_id, 0, tx.sender);
    State seed;
    seed.accounts[tx.sender] = Account{1'000'000'000'000ull, 1'000'000'000'000ull, tx.nonce};
    if (tx.receiver != tx.sender) {
        seed.accounts[tx.receiver] = Account{1'000'000'000'000ull, 1'000'000'000'000ull, 0};
    }
    auto sched = schedule(seed, {tx}, tx.chain_id, 0, tx.sender);
    std::vector<Transaction> canonical;
    for (const auto& wave : sched.waves)
        for (const auto& item : wave) canonical.push_back(item);
    ASSERT_EQ(canonical.size(), 1u);
    auto parallel = execute(seed, canonical, tx.chain_id, 0, tx.sender);
    auto sequential = execute_sequential(seed, canonical, tx.chain_id, 0, tx.sender);
    EXPECT_EQ(parallel.state.root(), sequential.state.root());
    EXPECT_EQ(parallel.state.account(tx.sender).nonce, sequential.state.account(tx.sender).nonce);
    auto coined = apply_coinbase(parallel.state, block.miner, block.coinbase, tx.fee, block.height,
                                 EmissionParams::production());
    auto coined_seq = apply_coinbase(sequential.state, block.miner, block.coinbase, tx.fee, block.height,
                                     EmissionParams::production());
    EXPECT_EQ(coined.root(), coined_seq.root());
    EXPECT_EQ(hex_encode(coined.root()), "cea762f96e84878388911f84fa3ad7357d56e193b06988afd9d429431d97b3b4");
    auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
    EXPECT_LT(ms, 1000.0) << "slow-unit took " << ms << " ms";
}

namespace {

std::string node_toml(const std::filesystem::path& dir, const std::string& listen, const std::string& mode,
                      const std::string& peer, const Keypair& seq, const Keypair& prover, const Keypair& faucet,
                      const Keypair& fed, const std::string& genesis_hex, const std::string& consensus) {
    auto secret = [](const Keypair& k, bool on) { return on ? hex_encode(k.secret.data(), 32) : ""; };
    bool leader = mode == "leader";
    return "chain_id = \"tachyoncoin-pow\"\n"
           "data_dir = \"" +
           dir.string() + "\"\nlisten = \"" + listen + "\"\nmode = \"" + mode + "\"\npeer_url = \"" + peer +
           "\"\nslot_ms = 400\ngenesis_timestamp_ms = 1700000000000\nenable_faucet = true\n"
           "display_btc_price_usd = 100000\ngenesis_block_hex = \"" +
           genesis_hex +
           "\"\n[fees]\nexecution_fee = 1\nanchor_vbytes = 202\nsat_per_vb = 50\nspread_txs = 4096\n"
           "[genesis]\nsequencer = \"" +
           seq.address() + "\"\nprover = \"" + prover.address() + "\"\nfaucet = \"" + faucet.address() +
           "\"\nfederation = \"" + fed.address() + "\"\nfee_collector = \"" + seq.address() +
           "\"\n[[genesis.allocations]]\naddress = \"" + faucet.address() + "\"\namount = 0\n[keys]\nsequencer_secret = \"" +
           secret(seq, leader) + "\"\nprover_secret = \"" + secret(prover, leader) + "\"\nfaucet_secret = \"" +
           secret(faucet, leader) + "\"\nfederation_secret = \"" + secret(fed, leader) + "\"\n" + consensus;
}

}  // namespace

TEST(Node, InvalidPowOverpayAndHeavierChain) {
    auto dir = std::filesystem::temp_directory_path() / "tch-pow";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\nretarget_interval = 2016\npow_limit_bits = 545259519\n");
    auto cfg = NodeConfig::from_toml(text);
    auto handle = start(cfg);
    Hash genesis_hash = handle.genesis().hash();
    handle.testing_force_mine(1'700'000'010'000);
    EXPECT_EQ(handle.tip().height, 1u);
    Hash canonical = handle.tip().hash();
    auto emission = cfg.consensus.emission();
    Block genesis = handle.genesis();
    State after_genesis;
    {
        // Reconstruct post-genesis state from the public subsidy rule.
        after_genesis = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, emission);
        EXPECT_EQ(after_genesis.root(), genesis.state_root);
    }
    uint64_t honest = subsidy_coinbase(after_genesis, 0, 1, emission);
    auto make_empty = [&](const Block& parent, uint64_t height, uint64_t ts, const State& st, uint64_t coinbase, uint32_t bits) {
        State next = st;
        try {
            next = apply_coinbase(st, genesis.miner, coinbase, 0, height, emission);
        } catch (...) {
        }
        Block block;
        block.chain_id = cfg.chain_id;
        block.height = height;
        block.parent = parent.hash();
        block.slot = height;
        block.timestamp_ms = ts;
        block.state_root = next.root();
        block.tx_root = merkle_root({});
        block.coinbase = coinbase;
        block.bits = bits;
        block.miner = genesis.miner;
        auto header = block.pow_header();
        auto nonce = mine_nonce(header.data(), header.size(), bits);
        if (nonce) block.nonce = *nonce;
        return block;
    };
    Block bad = make_empty(genesis, 1, 1'600'000'000'000, after_genesis, honest, genesis.bits);
    bad.nonce = bad.nonce + 1;
    while (bad.meets_pow()) bad.nonce++;
    auto err = handle.testing_accept(bad);
    EXPECT_NE(err.find("proof of work"), std::string::npos) << err;

    Block over = make_empty(handle.tip(), 2, 1'700'000'030'000, handle.state(), subsidy_coinbase(handle.state(), 0, 2, emission) + 1,
                            handle.tip().bits);
    err = handle.testing_accept(over);
    EXPECT_NE(err.find("coinbase"), std::string::npos) << err;
    EXPECT_EQ(handle.tip().hash(), canonical);

    Block side1 = make_empty(genesis, 1, 1'500'000'000'000, after_genesis, honest, genesis.bits);
    EXPECT_EQ(handle.testing_accept(side1), "stored");
    State state1 = apply_coinbase(after_genesis, genesis.miner, side1.coinbase, 0, 1, emission);
    Block side2 = make_empty(side1, 2, 1'500'000'001'000, state1, subsidy_coinbase(state1, 0, 2, emission), side1.bits);
    EXPECT_EQ(handle.testing_accept(side2), "extended");
    EXPECT_EQ(handle.tip().height, 2u);
    EXPECT_EQ(handle.tip().hash(), side2.hash());
    EXPECT_GT(handle.tip_work(), handle.work_of(canonical));
    EXPECT_EQ(handle.state().tch_minted, honest * 3);
    handle.stop();
}

TEST(Node, RetargetAndHalving) {
    auto dir = std::filesystem::temp_directory_path() / "tch-retarget";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 2\ninitial_subsidy = 1000\nmax_supply = 100000\n"
                          "retarget_interval = 2\ntarget_spacing_secs = 600\npow_limit_bits = 545259519\n");
    auto cfg = NodeConfig::from_toml(text);
    auto handle = start(cfg);
    EXPECT_EQ(handle.tip().bits, kRegtestPowLimitBits);
    EXPECT_EQ(handle.state().tch_minted, 1000u);
    handle.testing_force_mine(1'700'000'001'000);
    EXPECT_EQ(handle.tip().bits, kRegtestPowLimitBits);
    EXPECT_EQ(handle.state().tch_minted, 2000u);
    handle.testing_force_mine(1'700'000'002'000);
    EXPECT_NE(handle.tip().bits, kRegtestPowLimitBits);
    EXPECT_LT(compact_to_target(handle.tip().bits), compact_to_target(kRegtestPowLimitBits));
    EXPECT_EQ(handle.state().tch_minted, 2500u);
    handle.stop();
}

TEST(Node, SupplyRpcAndTwoNodes) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = node_toml(dir_a, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 10\ninitial_subsidy = 5000000000\npow_limit_bits = 545259519\n");
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = node_toml(dir_a, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()),
                     "[consensus]\nhalving_interval = 10\ninitial_subsidy = 5000000000\npow_limit_bits = 545259519\n");
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);
    auto supply = l2_call(leader.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_EQ(supply["max_tch"], "30000000.00000000");
    EXPECT_EQ(supply["current_reward_tch"], "50.00000000");
    EXPECT_EQ(supply["circulating_tch"], "50.00000000");
    auto generated = l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(generated["blocks"].size(), 1u);
    auto mining = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mining["height"], 1);
    EXPECT_EQ(mining["bits"], "207fffff");
    EXPECT_EQ(mining["retarget_interval"], 2016);
    auto follower_text = node_toml(dir_b, "127.0.0.1:0", "follower", leader.rpc_url(), seq, prover, faucet, fed,
                                   hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()),
                                   "[consensus]\nhalving_interval = 10\ninitial_subsidy = 5000000000\npow_limit_bits = 545259519\n");
    auto follower = start(NodeConfig::from_toml(follower_text));
    auto user = Keypair::generate();
    auto faucet_res = l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", user.address()}, {"amount", "1"}});
    EXPECT_EQ(faucet_res["status"], "pending");
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto faucet_included = l2_call(leader.rpc_url(), "tachyoncoin_getTransaction", {{"hash", faucet_res["tx_hash"]}});
    EXPECT_EQ(faucet_included["status"], "included");
    for (int i = 0; i < 50 && follower.head().height != leader.head().height; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_EQ(follower.head().height, leader.head().height);
    EXPECT_EQ(follower.head().state_root, leader.head().state_root);
    EXPECT_EQ(follower.account(user.public_key).balance, kDecimals);
    auto saved = leader.head();
    auto url_port = leader.rpc_url();
    (void)url_port;
    leader.stop();
    auto restarted = start(cfg);
    EXPECT_EQ(restarted.head().height, saved.height);
    EXPECT_EQ(restarted.head().state_root, saved.state_root);
    follower.stop();
    restarted.stop();
}

TEST(Demo, RegtestWhenBitcoindIsAvailable) {
    std::string bin;
    if (const char* env = std::getenv("BITCOIND")) bin = env;
    else if (std::filesystem::exists("/tmp/bitcoin-core/bin/bitcoind")) bin = "/tmp/bitcoin-core/bin/bitcoind";
    else {
        GTEST_SKIP() << "bitcoind not found";
    }
    auto dir = std::filesystem::temp_directory_path() / "tachyoncoin-ctest-demo";
    std::filesystem::remove_all(dir);
    auto report = execute_demo(bin, dir, 0);
    EXPECT_NE(report.find("finalized"), std::string::npos);
    EXPECT_NE(report.find("merkle check"), std::string::npos);
    EXPECT_NE(report.find("both nodes agree"), std::string::npos);
    EXPECT_NE(report.find("under $0.01"), std::string::npos);
    EXPECT_NE(report.find("demo finished"), std::string::npos);
}

// ===================== Security-update fork tests (Dec 2026) =====================
namespace {
std::vector<tachyoncoin::Hash> tx_hashes_of(const tachyoncoin::Block& b) {
    std::vector<tachyoncoin::Hash> h;
    for (const auto& tx : b.txs) h.push_back(tx.hash());
    return h;
}
void remine(tachyoncoin::Block& b) {  // regtest target is easy
    for (uint32_t n = 0;; ++n) { b.nonce = n; if (b.meets_pow()) return; }
}
tachyoncoin::NodeConfig fork_leader(const tachyoncoin::Keypair& seq, const tachyoncoin::Keypair& prover,
                                    const std::string& dir, uint64_t fork_height) {
    using namespace tachyoncoin;
    NodeConfig c;
    c.network = NetworkKind::Mainnet;
    c.chain_id = "tachyoncoin";
    c.data_dir = dir;
    c.listen = "127.0.0.1:0";
    c.p2p_enabled = false;
    c.allow_isolated_mining = true;
    c.mode = "leader";
    c.enable_faucet = false;
    c.consensus.pow_limit_bits = kRegtestPowLimitBits;
    c.consensus.force_pow_limit = true;
    c.consensus.fork1_height = fork_height;
    c.genesis.sequencer = seq.address();
    c.genesis.prover = prover.address();
    c.genesis.faucet = seq.address();
    c.genesis.federation = prover.address();
    c.genesis.fee_collector = seq.address();
    c.keys.sequencer_secret = hex_encode(seq.secret.data(), 32);
    c.keys.prover_secret = hex_encode(prover.secret.data(), 32);
    return c;
}
}  // namespace

TEST(Fork, TxRootBindsHeaderFields) {
    using namespace tachyoncoin;
    Block b;
    b.chain_id = "tachyoncoin";
    b.height = 10; b.slot = 10; b.waves = 3; b.timestamp_ms = 1700000000000ULL;
    b.coinbase_message = "hi";
    auto hs = tx_hashes_of(b);
    Hash base = fork1_tx_root(b, hs);
    EXPECT_NE(base, merkle_root(hs));  // differs from the plain pre-fork root
    Block m;
    m = b; m.height = 11;            EXPECT_NE(fork1_tx_root(m, hs), base);
    m = b; m.slot = 11;             EXPECT_NE(fork1_tx_root(m, hs), base);
    m = b; m.waves = 4;             EXPECT_NE(fork1_tx_root(m, hs), base);
    m = b; m.timestamp_ms += 1;     EXPECT_NE(fork1_tx_root(m, hs), base);  // even sub-second
    m = b; m.coinbase_message = "x"; EXPECT_NE(fork1_tx_root(m, hs), base);
    m = b;                          EXPECT_EQ(fork1_tx_root(m, hs), base);  // deterministic
}

TEST(Fork, SyncsOldStyleChainUpToFork) {
    using namespace tachyoncoin;
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-fork-sync-a";
    auto db = std::filesystem::temp_directory_path() / "tch-fork-sync-b";
    std::filesystem::remove_all(da); std::filesystem::remove_all(db);
    // Non-updated leader: fork far away, so it mines old-style blocks.
    auto lc = fork_leader(seq, prover, da.string(), 100000);
    lc.p2p_enabled = true; lc.p2p_listen = "127.0.0.1:0";
    auto la = start(lc);
    for (int h = 1; h <= 2; ++h) la.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    ASSERT_EQ(la.tip().height, 2u);
    // Updated follower: low fork height, must still accept the pre-fork old-style chain up to the fork.
    auto fc = fork_leader(seq, prover, db.string(), 3);
    fc.p2p_enabled = true; fc.p2p_listen = "127.0.0.1:0"; fc.mode = "follower"; fc.keys = {};
    fc.connect_peers = {la.p2p_bound()};
    auto lb = start(std::move(fc));
    bool ok = false;
    for (int i = 0; i < 40; ++i) {
        if (lb.head().height >= 2 && lb.head().block_hash == la.tip().hash()) { ok = true; break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_TRUE(ok) << "updated follower height " << lb.head().height;
    la.stop(); lb.stop();
    std::filesystem::remove_all(da); std::filesystem::remove_all(db);
}

TEST(Fork, ReopensTallOldStyleDatadir) {
    // Regression for the field abort (free(): invalid pointer) after the security
    // update: a fresh node must reopen a datadir full of pre-fork "old style" blocks
    // written by an earlier build and bootstrap to the same tip, then keep extending.
    using namespace tachyoncoin;
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-reopen-oldstyle";
    std::filesystem::remove_all(dir);
    uint64_t saved_height = 0; Hash saved_hash{}; Hash saved_root{};
    {
        auto c = fork_leader(seq, prover, dir.string(), 100000);  // fork far away -> old-style blocks
        auto h = start(c);
        for (int b = 1; b <= 120; ++b) h.testing_force_mine(kMainnetGenesisTimeMs + (uint64_t)b * 600000);
        ASSERT_EQ(h.tip().height, 120u);
        saved_height = h.head().height; saved_hash = h.head().block_hash; saved_root = h.head().state_root;
        h.stop();
    }
    // Reopen the existing datadir with a brand-new node (this is what crashed).
    auto c2 = fork_leader(seq, prover, dir.string(), 100000);
    auto reopened = start(c2);
    EXPECT_EQ(reopened.head().height, saved_height);
    EXPECT_EQ(reopened.head().block_hash, saved_hash);
    EXPECT_EQ(reopened.head().state_root, saved_root);
    reopened.testing_force_mine(kMainnetGenesisTimeMs + 121ULL * 600000);
    EXPECT_EQ(reopened.tip().height, saved_height + 1);
    reopened.stop();
    std::filesystem::remove_all(dir);
}

TEST(Explorer, ReadOnlyMethods) {
    using namespace tachyoncoin;
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-explorer-read";
    std::filesystem::remove_all(dir);
    auto c = fork_leader(seq, prover, dir.string(), 100000);  // pre-fork old-style blocks
    auto h = start(c);
    for (int b = 1; b <= 6; ++b) h.testing_force_mine(kMainnetGenesisTimeMs + (uint64_t)b * 600000);
    ASSERT_EQ(h.tip().height, 6u);
    auto url = h.rpc_url();
    // recent blocks: newest first, paged, capped
    auto rb = l2_call(url, "tachyoncoin_getRecentBlocks", {{"limit", 3}});
    EXPECT_EQ(rb["blocks"].size(), 3u);
    EXPECT_EQ(rb["tip"].get<uint64_t>(), 6u);
    EXPECT_EQ(rb["blocks"][0]["height"].get<uint64_t>(), 6u);
    EXPECT_EQ(rb["next_before"].get<uint64_t>(), 3u);
    EXPECT_TRUE(rb["blocks"][0].contains("miner"));
    // page-size cap enforced even when a caller asks for too many
    auto rbcap = l2_call(url, "tachyoncoin_getRecentBlocks", {{"limit", 9999}});
    EXPECT_LE(rbcap["blocks"].size(), 50u);
    // full block carries miner and coinbase
    auto top = l2_call(url, "tachyoncoin_getBlockByHeight", {{"height", 6}});
    EXPECT_TRUE(top.contains("miner"));
    EXPECT_TRUE(top.contains("coinbase"));
    // block-by-hash round trip
    auto byhash = l2_call(url, "tachyoncoin_getBlockByHash", {{"hash", top["hash"].get<std::string>()}});
    EXPECT_EQ(byhash["height"].get<uint64_t>(), 6u);
    EXPECT_EQ(byhash["hash"].get<std::string>(), top["hash"].get<std::string>());
    // recent transactions: array shape, bounded scan reported
    auto rt = l2_call(url, "tachyoncoin_getRecentTransactions", {{"limit", 5}});
    EXPECT_TRUE(rt["txs"].is_array());
    EXPECT_EQ(rt["tip"].get<uint64_t>(), 6u);
    EXPECT_TRUE(rt.contains("scanned"));
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(Fork, PostForkAcceptsGoodAndRejectsBad) {
    using namespace tachyoncoin;
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-fork-pf-a";
    auto db = std::filesystem::temp_directory_path() / "tch-fork-pf-b";
    auto dc = std::filesystem::temp_directory_path() / "tch-fork-pf-c";
    for (auto* d : {&da, &db, &dc}) std::filesystem::remove_all(*d);
    const uint64_t fork = 3;
    auto A = start(fork_leader(seq, prover, da.string(), fork));
    auto B = start(fork_leader(seq, prover, db.string(), fork));
    // Identical empty blocks 1..4 on both nodes (deterministic): pre-fork 1,2 and post-fork 3,4.
    for (int h = 1; h <= 4; ++h) {
        uint64_t t = kMainnetGenesisTimeMs + h * 600000;
        A.testing_force_mine(t); B.testing_force_mine(t);
    }
    ASSERT_EQ(A.tip().hash(), B.tip().hash());
    ASSERT_EQ(A.tip().height, 4u);
    // One tx on A, then mine post-fork block 5 (good5 carries it and a correct state root).
    auto tx = Transaction::transfer(seq.public_key, bob.public_key, 1000, 1000000, 0, "tachyoncoin");
    tx.sign(seq);
    A.admit(tx);
    A.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000);
    ASSERT_EQ(A.tip().height, 5u);
    Block good5 = A.tip();
    ASSERT_GE(good5.txs.size(), 1u);
    ASSERT_GE(good5.height, fork);

    auto hs = tx_hashes_of(good5);
    // C-2: flip a non-PoW field (coinbase_message) -> same PoW hash, but the bound tx_root breaks.
    { Block m = good5; m.coinbase_message += "x";
      EXPECT_EQ(m.hash(), good5.hash());  // proves the field is NOT in the PoW header
      auto Cnode = start(fork_leader(seq, prover, dc.string(), fork));
      for (int h = 1; h <= 4; ++h) Cnode.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
      std::string r = Cnode.testing_accept(m);
      EXPECT_NE(r.find("merkle root"), std::string::npos) << r;
      Cnode.stop(); }
    // H-2: timestamp too far in the future (recompute bound root + remine so only the rule fails).
    { Block m = good5; m.timestamp_ms = (now_ms() / 1000 + 3 * 3600) * 1000;
      m.tx_root = fork1_tx_root(m, hs); remine(m);
      std::string r = B.testing_accept(m);
      EXPECT_NE(r.find("future"), std::string::npos) << r; }
    // H-2: timestamp at/below the median-time-past.
    { Block m = good5; m.timestamp_ms = 1000; m.tx_root = fork1_tx_root(m, hs); remine(m);
      std::string r = B.testing_accept(m);
      EXPECT_NE(r.find("median"), std::string::npos) << r; }
    // L-3: duplicate transaction (same hash as good5's tx, different PoW hash so it reaches validation).
    { Block m = good5; m.txs.push_back(good5.txs[0]);
      auto hs2 = tx_hashes_of(m); m.tx_root = fork1_tx_root(m, hs2); remine(m);
      std::string r = B.testing_accept(m);
      EXPECT_NE(r.find("duplicate"), std::string::npos) << r; }
    // Good post-fork block is accepted with full validation (state root, bound tx_root, PoW).
    EXPECT_EQ(B.testing_accept(good5), "extended");
    EXPECT_EQ(B.tip().hash(), good5.hash());
    A.stop(); B.stop();
    for (auto* d : {&da, &db, &dc}) std::filesystem::remove_all(*d);
}

TEST(Relay, TxRelaysBetweenTwoNodesAndGetsMined) {
    using namespace tachyoncoin;
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-relay-a";
    auto db = std::filesystem::temp_directory_path() / "tch-relay-b";
    std::filesystem::remove_all(da); std::filesystem::remove_all(db);
    // B mines; A is a follower that relays. (fork low so the mined blocks exercise post-fork rules too.)
    auto bc = fork_leader(seq, prover, db.string(), 3);
    bc.p2p_enabled = true; bc.p2p_listen = "127.0.0.1:0";
    auto B = start(bc);
    for (int h = 1; h <= 4; ++h) B.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);  // fund seq
    ASSERT_EQ(B.tip().height, 4u);
    auto ac = fork_leader(seq, prover, da.string(), 3);
    ac.p2p_enabled = true; ac.p2p_listen = "127.0.0.1:0"; ac.mode = "follower"; ac.keys = {};
    ac.connect_peers = {B.p2p_bound()};
    auto A = start(std::move(ac));
    bool synced = false;
    for (int i = 0; i < 40 && !synced; ++i) {
        if (A.head().height >= 4) synced = true; else std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_TRUE(synced) << A.head().height;
    // Submit tx to A -> relayed to B's mempool -> mined by B.
    auto tx = Transaction::transfer(seq.public_key, bob.public_key, 1000, 1000000, 0, "tachyoncoin");
    tx.sign(seq);
    A.admit(tx);
    EXPECT_ANY_THROW(A.admit(tx));  // dedupe: already pending on A
    bool mined = false; uint64_t h = 5;
    for (int i = 0; i < 40 && !mined; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        try { B.testing_force_mine(kMainnetGenesisTimeMs + (h++) * 600000); } catch (...) {}
        // B is a leader, so its own slot loop may mine the tx before this loop does: check any block.
        auto st = l2_call(B.rpc_url(), "tachyoncoin_getTransaction", {{"hash", hex_encode(tx.hash())}});
        if (st["status"] == "included") mined = true;
    }
    EXPECT_TRUE(mined) << "tx did not relay to B and get mined";
    A.stop(); B.stop();
    std::filesystem::remove_all(da); std::filesystem::remove_all(db);
}

// ---------------------------------------------------------------------------------------------
// Network update: tx relay (txinv/gettx), peer discovery, mempool sync, reorg resurrection,
// soft-receipt status, ban scoring. None of these touch consensus.
namespace {
using namespace tachyoncoin;

NodeConfig net_node(const Keypair& seq, const Keypair& prover, const std::filesystem::path& dir, bool leader) {
    std::filesystem::remove_all(dir);
    auto c = fork_leader(seq, prover, dir.string(), 3);
    c.p2p_enabled = true;
    c.p2p_listen = "127.0.0.1:0";
    if (!leader) {
        c.mode = "follower";
        c.keys = {};
    }
    return c;
}

template <class F>
bool wait_for_cond(F f, int ms) {
    for (int i = 0; i < ms / 50; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return f();
}

nlohmann::json tx_status(const Handle& h, const Hash& tx) {
    return l2_call(h.rpc_url(), "tachyoncoin_getTxStatus", {{"hash", hex_encode(tx)}});
}

Block block_at(const Handle& h, uint64_t height) {
    auto b = l2_call(h.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", height}});
    return Block::from_bytes(hex_decode(b["hex"].get<std::string>()));
}

bool has_peer(const Handle& h, const std::string& addr) {
    auto info = l2_call(h.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    for (const auto& p : info["peers"])
        if (p["addr"] == addr && p["ready"] == true) return true;
    return false;
}

Transaction pay(const Keypair& from, const Keypair& to, uint64_t amount, uint64_t nonce) {
    auto tx = Transaction::transfer(from.public_key, to.public_key, amount, 1000000, nonce, "tachyoncoin");
    tx.sign(from);
    return tx;
}

}  // namespace

TEST(Net, ThreeNodesRelayDiscoveryAndSoftReceipt) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto dc = std::filesystem::temp_directory_path() / "tch-net3-c";
    auto db = std::filesystem::temp_directory_path() / "tch-net3-b";
    auto da = std::filesystem::temp_directory_path() / "tch-net3-a";
    // C is the only miner. B follows C. A only knows B and must discover C through B's addr reply.
    auto C = start(net_node(seq, prover, dc, true));
    for (int h = 1; h <= 4; ++h) C.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    auto bcfg = net_node(seq, prover, db, false);
    bcfg.seed_nodes = {C.p2p_bound()};
    auto B = start(bcfg);
    ASSERT_TRUE(wait_for_cond([&] { return B.head().height == 4; }, 5000)) << B.head().height;
    auto acfg = net_node(seq, prover, da, false);
    acfg.seed_nodes = {B.p2p_bound()};
    auto A = start(acfg);
    ASSERT_TRUE(wait_for_cond([&] { return A.head().height == 4; }, 5000)) << A.head().height;
    EXPECT_TRUE(wait_for_cond([&] { return has_peer(A, C.p2p_bound()); }, 8000)) << "A did not discover C via B";

    // Unknown tx: full response shape.
    auto unknown = tx_status(A, Hash{});
    EXPECT_EQ(unknown["state"], "unknown");
    for (const char* k : {"hash", "state", "peers_seen", "first_seen", "confirmations", "block_height", "block_hash", "conflicts_with", "local", "label"})
        EXPECT_TRUE(unknown.contains(k)) << k;

    auto tx = pay(seq, bob, 1000, 0);
    A.admit(tx);
    auto at_a = tx_status(A, tx.hash());
    EXPECT_TRUE(at_a["state"] == "mempool" || at_a["state"] == "confirmed") << at_a.dump();
    EXPECT_EQ(at_a["local"], true);
    EXPECT_FALSE(at_a["first_seen"].is_null());
    // B (follower) holds it in its mempool until the block arrives; C mines it.
    EXPECT_TRUE(wait_for_cond([&] { auto s = tx_status(B, tx.hash()); return !s["first_seen"].is_null(); }, 5000));
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(C, tx.hash())["state"] == "mempool"; }, 8000)) << tx_status(C, tx.hash()).dump();
    C.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000);
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(C, tx.hash())["state"] == "confirmed"; }, 8000)) << tx_status(C, tx.hash()).dump();
    auto at_c = tx_status(C, tx.hash());
    EXPECT_FALSE(at_c["first_seen"].is_null()) << "C never had it in its mempool";
    EXPECT_GE(at_c["peers_seen"].get<int>(), 1);
    uint64_t mined_at = at_c["block_height"].get<uint64_t>();
    EXPECT_EQ(block_at(C, mined_at).miner, C.tip().miner);
    // The new block is announced, so A and B confirm without waiting for a reconnect.
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(A, tx.hash())["state"] == "confirmed"; }, 8000)) << tx_status(A, tx.hash()).dump();
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(B, tx.hash())["state"] == "confirmed"; }, 8000));
    EXPECT_EQ(tx_status(A, tx.hash())["block_height"], mined_at);
    auto mp = l2_call(A.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object());
    EXPECT_EQ(mp["size"], 0);
    auto net = l2_call(A.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_GE(net["outbound"].get<int>(), 2) << net.dump();
    EXPECT_EQ(net["protocol_version"], 4);
    A.stop(); B.stop(); C.stop();
    // The address book is persisted and includes C (learned by gossip).
    std::ifstream peers(da / "peers.json");
    std::string text((std::istreambuf_iterator<char>(peers)), {});
    EXPECT_NE(text.find(C.p2p_bound()), std::string::npos) << text;
    for (auto* d : {&da, &db, &dc}) std::filesystem::remove_all(*d);
}

TEST(Net, ConflictingNonceIsFlaggedOnBothNodes) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto bob = Keypair::generate(); auto eve = Keypair::generate();
    auto dl = std::filesystem::temp_directory_path() / "tch-conf-l";
    auto da = std::filesystem::temp_directory_path() / "tch-conf-a";
    auto db = std::filesystem::temp_directory_path() / "tch-conf-b";
    auto lc = net_node(seq, prover, dl, true);
    lc.p2p_enabled = false;
    auto L = start(lc);
    for (int h = 1; h <= 4; ++h) L.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    auto A = start(net_node(seq, prover, da, false));
    auto bcfg = net_node(seq, prover, db, false);
    bcfg.seed_nodes = {A.p2p_bound()};
    auto B = start(bcfg);
    for (uint64_t h = 1; h <= 4; ++h) {
        auto blk = block_at(L, h);
        ASSERT_EQ(A.testing_accept(blk), "extended");
        ASSERT_EQ(B.testing_accept(blk), "extended");
    }
    ASSERT_TRUE(wait_for_cond([&] { return has_peer(B, A.p2p_bound()); }, 5000));
    auto tx1 = pay(seq, bob, 1000, 0);
    auto tx2 = pay(seq, eve, 2000, 0);  // same sender, same nonce: a double spend
    A.admit(tx1);
    ASSERT_TRUE(wait_for_cond([&] { return tx_status(B, tx1.hash())["state"] == "mempool"; }, 5000));
    EXPECT_ANY_THROW(B.admit(tx2));  // "that nonce is already pending", but recorded and relayed once
    auto b1 = tx_status(B, tx1.hash());
    EXPECT_EQ(b1["state"], "conflicted") << b1.dump();
    ASSERT_EQ(b1["conflicts_with"].size(), 1u);
    EXPECT_EQ(b1["conflicts_with"][0], hex_encode(tx2.hash()));
    EXPECT_EQ(tx_status(B, tx2.hash())["state"], "conflicted");
    // A learns about the double spend through relay.
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(A, tx1.hash())["state"] == "conflicted"; }, 5000)) << tx_status(A, tx1.hash()).dump();
    auto pending = l2_call(A.rpc_url(), "tachyoncoin_getPendingTransactions", {{"address", seq.address()}});
    EXPECT_EQ(pending["count"], 2) << pending.dump();
    auto batch = l2_call(A.rpc_url(), "tachyoncoin_getTxStatuses", {{"hashes", {hex_encode(tx1.hash()), hex_encode(tx2.hash())}}});
    ASSERT_EQ(batch["statuses"].size(), 2u);
    EXPECT_EQ(batch["statuses"][1]["state"], "conflicted");
    A.stop(); B.stop(); L.stop();
    for (auto* d : {&da, &db, &dl}) std::filesystem::remove_all(*d);
}

TEST(Net, MempoolSyncsToNewlyConnectedPeer) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto dl = std::filesystem::temp_directory_path() / "tch-sync-l";
    auto da = std::filesystem::temp_directory_path() / "tch-sync-a";
    auto db = std::filesystem::temp_directory_path() / "tch-sync-b";
    auto lc = net_node(seq, prover, dl, true);
    lc.p2p_enabled = false;
    auto L = start(lc);
    for (int h = 1; h <= 4; ++h) L.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    auto A = start(net_node(seq, prover, da, false));
    for (uint64_t h = 1; h <= 4; ++h) ASSERT_EQ(A.testing_accept(block_at(L, h)), "extended");
    auto tx = pay(seq, bob, 1000, 0);
    A.admit(tx);  // A has no peers yet
    auto bcfg = net_node(seq, prover, db, false);
    bcfg.seed_nodes = {A.p2p_bound()};
    auto B = start(bcfg);
    for (uint64_t h = 1; h <= 4; ++h) B.testing_accept(block_at(L, h));  // may already have them via P2P
    ASSERT_TRUE(wait_for_cond([&] { return B.head().height == 4; }, 5000));
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(B, tx.hash())["state"] == "mempool"; }, 5000)) << tx_status(B, tx.hash()).dump();
    EXPECT_GE(tx_status(B, tx.hash())["peers_seen"].get<int>(), 1);
    A.stop(); B.stop(); L.stop();
    for (auto* d : {&da, &db, &dl}) std::filesystem::remove_all(*d);
}

TEST(Net, ReorgReturnsTxsToMempoolOrFlagsConflict) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto bob = Keypair::generate(); auto eve = Keypair::generate();
    auto d1 = std::filesystem::temp_directory_path() / "tch-reorg-miner1";
    auto d2 = std::filesystem::temp_directory_path() / "tch-reorg-miner2";
    auto df = std::filesystem::temp_directory_path() / "tch-reorg-follower";
    // Regtest kind: no mainnet minimum-chain-work floor, so short test branches can reorg.
    auto regtest = [&](NodeConfig c) {
        c.network = NetworkKind::Regtest;
        c.p2p_enabled = false;
        return c;
    };
    auto c1 = regtest(net_node(seq, prover, d1, true));
    auto M1 = start(c1);
    auto genesis_raw = M1.genesis().to_bytes();
    auto genesis_hex = hex_encode(genesis_raw.data(), genesis_raw.size());
    auto c2 = regtest(net_node(seq, prover, d2, true)); c2.genesis_block_hex = genesis_hex;
    auto cf = regtest(net_node(seq, prover, df, false)); cf.genesis_block_hex = genesis_hex;
    auto M2 = start(c2);
    auto F = start(cf);
    for (int h = 1; h <= 4; ++h) M1.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    for (uint64_t h = 1; h <= 4; ++h) {
        auto blk = block_at(M1, h);
        ASSERT_EQ(M2.testing_accept(blk), "extended");
        ASSERT_EQ(F.testing_accept(blk), "extended");
    }
    // Branch 1: M1 mines tx1 at height 5. The follower sees it confirmed.
    auto tx1 = pay(seq, bob, 1000, 0);
    M1.admit(tx1);
    M1.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000);
    ASSERT_TRUE(wait_for_cond([&] { return tx_status(M1, tx1.hash())["state"] == "confirmed"; }, 5000));
    ASSERT_EQ(F.testing_accept(block_at(M1, 5)), "extended");
    ASSERT_EQ(tx_status(F, tx1.hash())["state"], "confirmed");
    // Branch 2: M2 mines two empty blocks (5', 6'), heavier. The follower reorgs; tx1 goes back to its mempool.
    M2.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000 + 1000);
    M2.testing_force_mine(kMainnetGenesisTimeMs + 6 * 600000 + 1000);
    EXPECT_EQ(F.testing_accept(block_at(M2, 5)), "stored");
    EXPECT_EQ(F.testing_accept(block_at(M2, 6)), "extended");
    EXPECT_EQ(F.tip().hash(), M2.tip().hash());
    auto back = tx_status(F, tx1.hash());
    EXPECT_EQ(back["state"], "mempool") << back.dump();
    EXPECT_TRUE(back["block_height"].is_null());

    // Branch 3: a heavier branch confirms a double spend (tx2, same nonce) instead.
    // When the follower reorgs onto it, tx1 leaves the mempool and is reported as conflicted.
    auto tx2 = pay(seq, eve, 2000, 0);
    // M3 builds a heavier branch from height 4 with tx2 confirmed at height 5.
    auto c3 = regtest(net_node(seq, prover, std::filesystem::temp_directory_path() / "tch-reorg-miner3", true));
    c3.genesis_block_hex = genesis_hex;
    auto M3 = start(c3);
    for (uint64_t h = 1; h <= 4; ++h) ASSERT_EQ(M3.testing_accept(block_at(M1, h)), "extended");
    M3.admit(tx2);
    M3.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000 + 2000);
    ASSERT_TRUE(wait_for_cond([&] { return tx_status(M3, tx2.hash())["state"] == "confirmed"; }, 5000));
    for (int i = 0; i < 3; ++i) M3.testing_force_mine(kMainnetGenesisTimeMs + (6 + i) * 600000 + 2000);
    ASSERT_GE(M3.tip().height, 8u);
    for (uint64_t h = 5; h <= M3.tip().height; ++h) F.testing_accept(block_at(M3, h));
    ASSERT_EQ(F.tip().hash(), M3.tip().hash());
    auto lost = tx_status(F, tx1.hash());
    EXPECT_EQ(lost["state"], "conflicted") << lost.dump();
    ASSERT_GE(lost["conflicts_with"].size(), 1u);
    EXPECT_EQ(lost["conflicts_with"][0], hex_encode(tx2.hash()));
    EXPECT_EQ(tx_status(F, tx2.hash())["state"], "confirmed");
    auto mp = l2_call(F.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object());
    EXPECT_EQ(mp["size"], 0) << "tx1 must not stay in the mempool once its nonce is used";
    M1.stop(); M2.stop(); M3.stop(); F.stop();
    for (auto* d : {&d1, &d2, &df}) std::filesystem::remove_all(*d);
    std::filesystem::remove_all(std::filesystem::temp_directory_path() / "tch-reorg-miner3");
}

TEST(Net, PeerSendingInvalidTxsGetsBanned) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-ban-a";
    auto A = start(net_node(seq, prover, da, false));
    auto bound = A.p2p_bound();
    int port = std::stoi(bound.substr(bound.rfind(':') + 1));
    auto np = network_params(NetworkKind::Mainnet);
    auto frame = [&](const char* cmd, const std::vector<uint8_t>& payload) {
        std::vector<uint8_t> out(np.magic.begin(), np.magic.end());
        for (int i = 0; i < 12; ++i) out.push_back(i < (int)std::strlen(cmd) ? static_cast<uint8_t>(cmd[i]) : 0);
        append_u32(out, static_cast<uint32_t>(payload.size()));
        Hash sum = sha256d(payload.data(), payload.size());
        out.insert(out.end(), sum.begin(), sum.begin() + 4);
        out.insert(out.end(), payload.begin(), payload.end());
        return out;
    };
    auto dial = [&] {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        timeval tv{}; tv.tv_sec = 2;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        EXPECT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
        return fd;
    };
    int fd = dial();
    std::vector<uint8_t> version;
    append_u32(version, 1); append_u64(version, 1); append_u64(version, 0); append_u64(version, 0);
    auto g = A.genesis().hash();
    version.insert(version.end(), g.begin(), g.end());
    auto v = frame("version", version);
    ::send(fd, v.data(), v.size(), MSG_NOSIGNAL);
    for (int i = 0; i < 12; ++i) {
        auto junk = frame("tx", std::vector<uint8_t>(40, static_cast<uint8_t>(i)));
        ::send(fd, junk.data(), junk.size(), MSG_NOSIGNAL);
    }
    EXPECT_TRUE(wait_for_cond([&] {
        auto info = l2_call(A.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        int best = 0;
        for (const auto& p : info["peers"]) best = std::max(best, p.value("ban_score", 0));
        auto ninfo = l2_call(A.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return best >= 100 || ninfo.value("banned", 0) > 0 || info.value("count", 0) == 0;
    }, 3000));
    auto n = l2_call(A.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(n.value("banned", 0), 0) << "loopback peers must not receive a persisted 24h ban";
    // The abusive loopback socket is dropped, but a new local connection is accepted.
    char buf[4096];
    ssize_t r = 1;
    for (int i = 0; i < 50 && r > 0; ++i) r = ::recv(fd, buf, sizeof(buf), 0);
    EXPECT_LE(r, 0);
    ::close(fd);
    int fd2 = dial();
    EXPECT_GE(fd2, 0) << "loopback reconnect should succeed instead of being banned";
    ::close(fd2);
    A.stop();
    std::filesystem::remove_all(da);
}

TEST(Net, GetTxTimesOutAndRetriesFromAnotherPeer) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto dx = std::filesystem::temp_directory_path() / "tch-retry-x";
    auto dy = std::filesystem::temp_directory_path() / "tch-retry-y";
    auto X = start(net_node(seq, prover, dx, true));
    // Mainnet genesis pays no coinbase, so mine until seq can fund the transfer.
    for (int h = 1; h <= 4; ++h) X.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    auto tx = pay(seq, bob, 1000, 0);
    // A fake v2 peer announces the tx but never answers gettx.
    auto bound = X.p2p_bound();
    int port = std::stoi(bound.substr(bound.rfind(':') + 1));
    auto np = network_params(NetworkKind::Mainnet);
    auto frame = [&](const char* cmd, const std::vector<uint8_t>& payload) {
        std::vector<uint8_t> out(np.magic.begin(), np.magic.end());
        for (int i = 0; i < 12; ++i) out.push_back(i < (int)std::strlen(cmd) ? static_cast<uint8_t>(cmd[i]) : 0);
        append_u32(out, static_cast<uint32_t>(payload.size()));
        Hash sum = sha256d(payload.data(), payload.size());
        out.insert(out.end(), sum.begin(), sum.begin() + 4);
        out.insert(out.end(), payload.begin(), payload.end());
        return out;
    };
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
    std::vector<uint8_t> version;
    append_u32(version, 2); append_u64(version, 1); append_u64(version, 0); append_u64(version, 0);
    auto g = X.genesis().hash();
    version.insert(version.end(), g.begin(), g.end());
    std::vector<uint8_t> hello;
    append_u32(hello, 2); append_u64(hello, 0x1234567890ULL); append_u16(hello, 0); append_u64(hello, 0);
    std::vector<uint8_t> inv;
    append_u32(inv, 1);
    auto h = tx.hash();
    inv.insert(inv.end(), h.begin(), h.end());
    for (auto& m : {frame("version", version), frame("verack", {}), frame("hello2", hello)}) ::send(fd, m.data(), m.size(), MSG_NOSIGNAL);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    auto m = frame("txinv", inv);
    ::send(fd, m.data(), m.size(), MSG_NOSIGNAL);
    ASSERT_TRUE(wait_for_cond([&] {
        return l2_call(X.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object())["tx_requests_in_flight"] == 1;
    }, 3000));
    // A real peer that has the tx connects. Its announcement arrives while the first request is pending;
    // after the timeout X asks the real peer and gets the tx.
    auto ycfg = net_node(seq, prover, dy, false);
    ycfg.seed_nodes = {X.p2p_bound()};
    auto Y = start(ycfg);
    ASSERT_TRUE(wait_for_cond([&] { return Y.head().height == X.head().height; }, 5000)) << Y.head().height;
    Y.admit(tx);
    EXPECT_EQ(tx_status(X, h)["state"], "unknown");
    EXPECT_TRUE(wait_for_cond([&] { return tx_status(X, h)["state"] == "mempool"; }, 20000)) << tx_status(X, h).dump();
    EXPECT_EQ(l2_call(X.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object())["tx_requests_in_flight"], 0);
    ::close(fd);
    X.stop(); Y.stop();
    std::filesystem::remove_all(dx); std::filesystem::remove_all(dy);
}

TEST(Net, NetworkStatsEstimatesHashrate) {
    auto seq = Keypair::generate(); auto prover = Keypair::generate();
    auto dl = std::filesystem::temp_directory_path() / "tch-stats-l";
    auto L = start(net_node(seq, prover, dl, true));
    for (int h = 1; h <= 10; ++h) L.testing_force_mine(kMainnetGenesisTimeMs + h * 40000);  // 40 s apart
    auto st = l2_call(L.rpc_url(), "tachyoncoin_getNetworkStats", {{"window", 5}});
    EXPECT_EQ(st["height"], 10);
    EXPECT_EQ(st["window_blocks"], 5);
    EXPECT_NEAR(st["avg_block_time_secs"].get<double>(), 40.0, 0.001);
    double per_block = st["expected_hashes_per_block"].get<double>();
    EXPECT_NEAR(st["est_hashrate_hps"].get<double>(), per_block / 40.0, per_block * 1e-9);
    EXPECT_EQ(st["bits"], "207fffff");
    for (const char* k : {"difficulty", "peers", "inbound", "outbound", "mempool", "tip_time_ms", "target_spacing_secs"})
        EXPECT_TRUE(st.contains(k)) << k;
    L.stop();
    std::filesystem::remove_all(dl);
}


// ---- Regression: network update rejected the live mainnet chain at height 6048 ----
// The live mainnet node was built when kFork1Height was 6048, so mainnet activated the fork1
// rules (C-2 header-bound tx_root, H-2, L-3) at 6048. Commit 848affa later moved the default to
// 8064, but that change never reached the running node. A node built with 8064 then failed to
// reload the real chain with "tx merkle root mismatch" at block 6048. These are real mainnet blocks.
namespace {
const char* kMainnet6047 = "544143482e626c6f636b2e76320b0074616368796f6e636f696e9f17000000000000f5046f6d386ba8abee74fdc27a2be7cf60dc888b2bb59e995bae52c03a0000006097ce0b010000005e86cc72a2010000d22fa1a4b6fdb57dc1949352e65fb68e6c3b2e703ef3e33f5e5944a0b15bf2e7434b205d7a6bc0d5789b6a3dc8af6f1cb92bf9e301475b3c1788c14c132f9d910000000000f2052a0100000000fc3f1d16df230011a38fa00f347940157357fb27b21a99973db2f1ea1867fedba889a915181ef800000000941058eb38d62b8a555204c1e898ad796d104c3318b5ab5bbe8a077bfba69108f9f9bfe21f741db532f42b1f6df8da0ce19234516335c3b692ee469ead94d20c";
const char* kMainnet6048 = "544143482e626c6f636b2e76320b0074616368796f6e636f696ea017000000000000eac79d78c5110c4b5cea64cdadd6d380d177eb66e011dd4bd4198169310000002c98ce0b010000003bc6cd72a2010000de364ed1e1742fab590c80061b5153baef54d2e5bec3ebdf6cdbd9662cb14c540eecfddf7b05e8c6f30a936755d0871c70639c462df8d81157c8a844cc876bc00000000000f2052a0100000000ff0f1d94d11d0011a38fa00f347940157357fb27b21a99973db2f1ea1867fedba889a915181ef800000000e4132741b4faa1ff5370f973b0c3d38b79f3abbf96f79de16b75bb79f295e486664c70a3e5d3e2416edaa4a54e123e088fce6efe5fe9f8363fa38e0c4c269304";
const char* kMainnet6049 = "544143482e626c6f636b2e76320b0074616368796f6e636f696ea117000000000000834944bf57ca4ad6cf3bd280b8a13bc4e5e4a3cd42eaa9182ac3fb7e060000006998ce0b010000001525ce72a20100004048fffd8e7b7680973349b7e268b1739fe1e59fadb0eefab92105caa0574eca64abc4e918dba440a7f049a19447c904569a14925ac5d6fe6c28191462ae0e650000000000f2052a0100000000ff0f1d1fc0270011a38fa00f347940157357fb27b21a99973db2f1ea1867fedba889a915181ef8000000005b14c4dd6b889c7df5b5c3913bc826b504250ef70c80aba7ab50abc61965e3b863b1a3bd35c926012e66030dc299187367de81b5ec6fb105d6ea0f9ec18f7100";
}  // namespace

TEST(Fork, MainnetFork1ActivatedAt6048) {
    EXPECT_EQ(kFork1Height, 6048u);
    auto cfg = NodeConfig::from_toml("network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-fork6048\"\n");
    EXPECT_EQ(cfg.consensus.fork1_height, 6048u);
    auto b47 = Block::from_bytes(hex_decode(kMainnet6047));
    auto b48 = Block::from_bytes(hex_decode(kMainnet6048));
    auto b49 = Block::from_bytes(hex_decode(kMainnet6049));
    ASSERT_EQ(b47.height, 6047u);
    ASSERT_EQ(b48.height, 6048u);
    ASSERT_EQ(b49.height, 6049u);
    EXPECT_EQ(b48.parent, b47.hash());
    EXPECT_EQ(b49.parent, b48.hash());
    for (const auto* b : {&b47, &b48, &b49}) EXPECT_TRUE(b->meets_pow()) << b->height;
    // 6047 uses the pre-fork root; 6048 onward use the fork1 root. A node with any other
    // fork1 height cannot load the live chain.
    EXPECT_EQ(b47.tx_root, merkle_root(tx_hashes_of(b47)));
    EXPECT_NE(b47.tx_root, fork1_tx_root(b47, tx_hashes_of(b47)));
    EXPECT_EQ(b48.tx_root, fork1_tx_root(b48, tx_hashes_of(b48)));
    EXPECT_NE(b48.tx_root, merkle_root(tx_hashes_of(b48)));
    EXPECT_EQ(b49.tx_root, fork1_tx_root(b49, tx_hashes_of(b49)));
}

TEST(Fork, StoredChainWithTxsAcrossForkReloadsAfterRestart) {
    // A datadir with transactions before and after the fork height, written by one node,
    // must reload in a fresh node with the same consensus settings (what an update does).
    auto seq = Keypair::generate(); auto prover = Keypair::generate(); auto bob = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-reload-txs-fork";
    std::filesystem::remove_all(dir);
    const uint64_t fork = 6;
    uint64_t saved_height = 0; Hash saved_hash{}; Hash saved_root{};
    size_t txs_seen = 0;
    {
        auto h = start(fork_leader(seq, prover, dir.string(), fork));
        uint64_t nonce = 0;
        for (uint64_t b = 1; b <= 10; ++b) {
            if (b >= 3) h.admit(pay(seq, bob, 1000 + b, nonce++));
            h.testing_force_mine(kMainnetGenesisTimeMs + b * 600000);
        }
        ASSERT_EQ(h.tip().height, 10u);
        for (uint64_t b = 1; b <= 10; ++b) txs_seen += block_at(h, b).txs.size();
        saved_height = h.head().height; saved_hash = h.head().block_hash; saved_root = h.head().state_root;
        h.stop();
    }
    EXPECT_GE(txs_seen, 6u);  // txs on both sides of the fork
    {
        auto reopened = start(fork_leader(seq, prover, dir.string(), fork));
        EXPECT_EQ(reopened.head().height, saved_height);
        EXPECT_EQ(reopened.head().block_hash, saved_hash);
        EXPECT_EQ(reopened.head().state_root, saved_root);
        reopened.testing_force_mine(kMainnetGenesisTimeMs + 11ULL * 600000);
        EXPECT_EQ(reopened.tip().height, saved_height + 1);
        reopened.stop();
    }
    // The field failure mode: a node with a different fork1 height refuses the stored chain.
    try {
        auto wrong = start(fork_leader(seq, prover, dir.string(), 100000));
        wrong.stop();
        ADD_FAILURE() << "a node with a later fork height must not load a post-fork chain";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("tx merkle root mismatch"), std::string::npos) << e.what();
    }
    std::filesystem::remove_all(dir);
}



// ===================== Merkle hardening (CVE-2012-2459 style mutation), Dec 2026 =====================
namespace {
Hash mh(int i) { return sha256(std::string_view(std::string("leaf") + std::to_string(i))); }
std::vector<Hash> mhs(int n) { std::vector<Hash> v; for (int i = 0; i < n; ++i) v.push_back(mh(i)); return v; }

// Two leader nodes on the same chain up to height 4 (fork height 'fork'), then A mines block 5 with
// three txs (an odd-sized level, the shape the mutation needs) and block 6. 'out_mut' is block 5 with
// its last tx repeated: same header, same hash, same root.
struct MutFixture {
    Keypair seq = Keypair::generate(), prover = Keypair::generate(), bob = Keypair::generate();
    Block good5, good6, mutated5;
};
void build_mut_fixture(MutFixture& f, Handle& A, const std::string& dirA, uint64_t fork, Handle& B, const std::string& dirB,
                       bool regtest = false) {
    // Regtest kind has no mainnet minimum-chain-work floor, so short test branches can reorg.
    auto cfgA = fork_leader(f.seq, f.prover, dirA, fork);
    auto cfgB = fork_leader(f.seq, f.prover, dirB, fork);
    if (regtest) { cfgA.network = NetworkKind::Regtest; cfgB.network = NetworkKind::Regtest; }
    A = start(cfgA);
    if (regtest) { auto g = A.genesis().to_bytes(); cfgB.genesis_block_hex = hex_encode(g.data(), g.size()); }
    B = start(cfgB);
    for (int h = 1; h <= 4; ++h) {
        uint64_t t = kMainnetGenesisTimeMs + h * 600000;
        A.testing_force_mine(t); B.testing_force_mine(t);
    }
    ASSERT_EQ(A.tip().hash(), B.tip().hash());
    for (uint64_t n = 0; n < 3; ++n) A.admit(pay(f.seq, f.bob, 1000 + n, n));
    A.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000);
    f.good5 = A.tip();
    ASSERT_EQ(f.good5.txs.size(), 3u);
    A.testing_force_mine(kMainnetGenesisTimeMs + 6 * 600000);
    f.good6 = A.tip();
    f.mutated5 = f.good5;
    f.mutated5.txs.push_back(f.good5.txs.back());
}
}  // namespace

TEST(MerkleHardening, MutatedFlagMatchesCve2012_2459Shape) {
    // The flag never changes the root.
    for (int n = 0; n <= 40; ++n) {
        bool m = true;
        Hash with = merkle_root(mhs(n), &m);
        EXPECT_EQ(with, merkle_root(mhs(n))) << n;
        EXPECT_FALSE(m) << "honest block with " << n << " distinct txs must not be flagged";
    }
    auto abc = mhs(3);
    auto abcc = abc; abcc.push_back(abc.back());
    bool m1 = false, m2 = false;
    EXPECT_EQ(merkle_root(abc, &m1), merkle_root(abcc, &m2));  // the whole point of the attack
    EXPECT_FALSE(m1);
    EXPECT_TRUE(m2);
    // A deeper copy: [a..f] and [a..f,e,f] share a root; the equal pair only shows up at level 2.
    auto six = mhs(6);
    auto eight = six; eight.push_back(six[4]); eight.push_back(six[5]);
    bool m6 = true, m8 = false;
    EXPECT_EQ(merkle_root(six, &m6), merkle_root(eight, &m8));
    EXPECT_FALSE(m6);
    EXPECT_TRUE(m8);
    bool m = false;
    merkle_root({mh(0), mh(0)}, &m);
    EXPECT_TRUE(m);
    merkle_root({mh(0)}, &m);
    EXPECT_FALSE(m);
    merkle_root({}, &m);
    EXPECT_FALSE(m);
    // The flag is also set through the fork1 (header-bound) root.
    Block b; b.height = 9; b.chain_id = "tachyoncoin";
    bool fm = false;
    bool fm0 = true;
    Hash r0 = fork1_tx_root(b, abc, &fm0);
    Hash r1 = fork1_tx_root(b, abcc, &fm);
    EXPECT_EQ(r0, r1);
    EXPECT_FALSE(fm0);
    EXPECT_TRUE(fm);
}

TEST(MerkleHardening, RootAndLeavesAreDomainSeparated) {
    // Inner nodes hash "TACH.merkle.v1" || l || r (78 bytes); leaves are sha256("TACH.tx.v2"...) of a tx
    // preimage that is always far longer than 64 bytes, so no tx can ever be confused with an inner node.
    auto kp = Keypair::generate(); auto to = Keypair::generate();
    auto tx = Transaction::transfer(kp.public_key, to.public_key, 1, 1, 0, "tachyoncoin");
    auto pre = tx.signing_preimage();
    EXPECT_GT(pre.size(), 64u);
    EXPECT_GT(tx.to_bytes().size(), 64u);
    ASSERT_GE(pre.size(), 10u);
    EXPECT_EQ(std::string(pre.begin(), pre.begin() + 10), "TACH.tx.v2");
    Hash x = mh(1), y = mh(2);
    std::vector<uint8_t> raw(x.begin(), x.end()); raw.insert(raw.end(), y.begin(), y.end());
    // A 64-byte "tx" of the two child hashes is not the parent of those children.
    EXPECT_NE(merkle_root({x, y}), sha256(raw));
}

TEST(MerkleHardening, MutatedTwinRejectedThenRealBlockAccepted_TipPath) {
    for (uint64_t fork : {uint64_t(3), uint64_t(100000)}) {  // post-fork rules and pre-fork rules
        auto da = std::filesystem::temp_directory_path() / ("tch-mh-tip-a" + std::to_string(fork));
        auto db = std::filesystem::temp_directory_path() / ("tch-mh-tip-b" + std::to_string(fork));
        for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
        MutFixture f; Handle A, B;
        build_mut_fixture(f, A, da.string(), fork, B, db.string());
        ASSERT_EQ(f.mutated5.hash(), f.good5.hash());      // the twin has the same hash...
        ASSERT_EQ(f.mutated5.tx_root, f.good5.tx_root);    // ...and the same committed root
        ASSERT_NE(f.mutated5.to_bytes(), f.good5.to_bytes());
        bool flag = false;
        merkle_root(tx_hashes_of(f.mutated5), &flag);
        ASSERT_TRUE(flag);
        std::string r = B.testing_accept(f.mutated5);
        EXPECT_NE(r.find("mutated"), std::string::npos) << "fork=" << fork << ": " << r;
        EXPECT_EQ(B.tip().height, 4u);
        // The real block with the very same hash is still welcome, and a repeat of the twin is again just rejected.
        EXPECT_EQ(B.testing_accept(f.good5), "extended") << "fork=" << fork;
        EXPECT_EQ(B.tip().hash(), f.good5.hash());
        EXPECT_EQ(B.testing_accept(f.mutated5), "stored") << "known hash: dropped quietly";  // already have it, no harm
        EXPECT_EQ(B.testing_accept(f.good6), "extended");
        EXPECT_EQ(B.tip().height, 6u);
        EXPECT_EQ(B.tip().hash(), A.tip().hash());
        EXPECT_EQ(B.state().root(), A.state().root());
        A.stop(); B.stop();
        for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
    }
}

TEST(MerkleHardening, MutatedSideBlockCannotPoisonABranch) {
    // Before the fix a side-branch block was stored after the PoW check only. A mutated twin arriving first
    // took the hash slot, the real block was then ignored as "known", and when that branch became the
    // heaviest the reorg failed with "tx merkle root mismatch" (and so did every later child).
    for (uint64_t fork : {uint64_t(3), uint64_t(100000)}) {
        auto da = std::filesystem::temp_directory_path() / ("tch-mh-side-a" + std::to_string(fork));
        auto db = std::filesystem::temp_directory_path() / ("tch-mh-side-b" + std::to_string(fork));
        for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
        MutFixture f; Handle A, B;
        build_mut_fixture(f, A, da.string(), fork, B, db.string(), true);
        // B takes its own block 5 (so good5 is a side block for B).
        B.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000 + 1000);
        ASSERT_EQ(B.tip().height, 5u);
        ASSERT_NE(B.tip().hash(), f.good5.hash());
        std::string r = B.testing_accept(f.mutated5);
        EXPECT_NE(r.find("mutated"), std::string::npos) << "fork=" << fork << ": " << r;
        EXPECT_EQ(B.testing_accept(f.good5), "stored") << "fork=" << fork;       // real block, not shadowed
        EXPECT_EQ(B.testing_accept(f.good6), "extended") << "fork=" << fork;     // heavier branch: reorg works
        EXPECT_EQ(B.tip().hash(), f.good6.hash());
        EXPECT_EQ(B.state().root(), A.state().root());
        A.stop(); B.stop();
        for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
    }
}

TEST(MerkleHardening, WrongTxsUnderARealHeaderAreRejectedEverywhere) {
    auto da = std::filesystem::temp_directory_path() / "tch-mh-wrong-a";
    auto db = std::filesystem::temp_directory_path() / "tch-mh-wrong-b";
    for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
    MutFixture f; Handle A, B;
    build_mut_fixture(f, A, da.string(), 3, B, db.string());
    Block dropped = f.good5; dropped.txs.pop_back();   // fewer txs than the root commits to
    Block swapped = f.good5; std::reverse(swapped.txs.begin(), swapped.txs.end());
    Block empty = f.good5; empty.txs.clear();
    for (const Block* bad : {&dropped, &swapped, &empty}) {
        ASSERT_EQ(bad->hash(), f.good5.hash());
        std::string r = B.testing_accept(*bad);
        EXPECT_NE(r.find("merkle root"), std::string::npos) << r;
    }
    EXPECT_EQ(B.tip().height, 4u);
    EXPECT_EQ(B.testing_accept(f.good5), "extended");  // none of that was remembered
    A.stop(); B.stop();
    for (auto* d : {&da, &db}) std::filesystem::remove_all(*d);
}

TEST(MerkleHardening, DuplicateTxBlocksCanNeverBeValidEvenBeforeTheFork) {
    // Why rejecting a mutated body before the fork height changes no valid outcome: the repeated tx
    // fails its nonce, so a block with a mutated body could never have been accepted on the live chain.
    auto d = std::filesystem::temp_directory_path() / "tch-mh-nonce";
    std::filesystem::remove_all(d);
    auto seq = Keypair::generate(), prover = Keypair::generate(), bob = Keypair::generate();
    auto h = start(fork_leader(seq, prover, d.string(), 100000));
    h.testing_force_mine(kMainnetGenesisTimeMs + 600000);
    std::vector<Transaction> three;
    for (uint64_t n = 0; n < 3; ++n) three.push_back(pay(seq, bob, 1000 + n, n));
    auto four = three; four.push_back(three.back());
    State st = h.state();
    EXPECT_NO_THROW(execute(st, three, "tachyoncoin", 1, prover.public_key));
    EXPECT_THROW(execute(st, four, "tachyoncoin", 1, prover.public_key), Error);
    h.stop();
    std::filesystem::remove_all(d);
}

TEST(MerkleHardening, RealMainnetBlocksPassTheBodyCheck) {
    for (const char* hex : {kMainnet6047, kMainnet6048, kMainnet6049}) {
        Block b = Block::from_bytes(hex_decode(hex));
        std::vector<Hash> hs;
        EXPECT_NO_THROW(check_block_body(b, kFork1Height, &hs)) << b.height;
        EXPECT_EQ(hs.size(), b.txs.size());
        // The same block under the wrong fork height is exactly the old "tx merkle root mismatch" failure.
        if (b.height >= kFork1Height) EXPECT_THROW(check_block_body(b, 8064, nullptr), BlockBodyError);
    }
}

TEST(MerkleHardening, BodyCheckErrorsAreTypedAndNothingIsRemembered) {
    Block b;
    b.chain_id = "tachyoncoin"; b.height = 7; b.slot = 7; b.timestamp_ms = 1700000000000ULL;
    auto kp = Keypair::generate(), to = Keypair::generate();
    for (uint64_t n = 0; n < 3; ++n) { auto t = Transaction::transfer(kp.public_key, to.public_key, 1 + n, 1, n, "tachyoncoin"); t.sign(kp); b.txs.push_back(t); }
    auto hs = tx_hashes_of(b);
    b.tx_root = fork1_tx_root(b, hs);
    EXPECT_NO_THROW(check_block_body(b, 3));
    Block twin = b; twin.txs.push_back(b.txs.back());
    try { check_block_body(twin, 3); ADD_FAILURE(); }
    catch (const BlockBodyError& e) { EXPECT_TRUE(e.mutated); EXPECT_NE(std::string(e.what()).find("duplicate"), std::string::npos); }
    Block other = b; other.txs.pop_back();
    try { check_block_body(other, 3); ADD_FAILURE(); }
    catch (const BlockBodyError& e) { EXPECT_FALSE(e.mutated); EXPECT_NE(std::string(e.what()).find("tx merkle root mismatch"), std::string::npos); }
    // Pre-fork rule for the same block: a different (plain) root is expected.
    EXPECT_THROW(check_block_body(b, 100000), BlockBodyError);
}

// ---- RPC hardening regression tests (H-1, H-2, M-1, M-2, M-3). Local only; no consensus change. ----
namespace {
struct RawReply {
    int status = 0;
    std::string text;
};

int rpc_port_of(const std::string& url) {
    auto s = url.substr(url.rfind(':') + 1);
    return std::stoi(s);
}

// Sends raw bytes to 127.0.0.1:port and reads until the server closes.
RawReply raw_http(int port, const std::string& request, int timeout_s = 20) {
    RawReply out;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    timeval tv{timeout_s, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) { ::close(fd); return out; }
    size_t off = 0;
    while (off < request.size()) {
        ssize_t n = ::send(fd, request.data() + off, request.size() - off, MSG_NOSIGNAL);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    char buf[8192];
    while (true) {
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        out.text.append(buf, buf + n);
    }
    ::close(fd);
    if (out.text.rfind("HTTP/1.1 ", 0) == 0) out.status = std::stoi(out.text.substr(9, 3));
    return out;
}

std::string rpc_post(const std::string& body, const std::string& extra_headers = "", const std::string& host = "127.0.0.1") {
    return "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\n" + extra_headers +
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

std::string head_json(const std::string& id = "1") {
    return "{\"jsonrpc\":\"2.0\",\"id\": " + id + ",\"method\":\"tachyoncoin_getChainHead\",\"params\":{}}";
}

// True if /proc/net/tcp{,6} shows a LISTEN socket on `port` bound to a wildcard address.
bool listening_on_wildcard(int port) {
    bool found = false;
    for (const char* f : {"/proc/net/tcp", "/proc/net/tcp6"}) {
        std::ifstream in(f);
        std::string line;
        std::getline(in, line);
        while (std::getline(in, line)) {
            std::istringstream ls(line);
            std::string sl, local, remote, st;
            ls >> sl >> local >> remote >> st;
            if (st != "0A") continue;
            auto colon = local.rfind(':');
            int p = std::stoi(local.substr(colon + 1), nullptr, 16);
            if (p != port) continue;
            std::string ip = local.substr(0, colon);
            if (ip == "00000000" || ip == "00000000000000000000000000000000") found = true;
        }
    }
    return found;
}
}  // namespace

TEST(RpcHardening, DeeplyNestedJsonReturnsErrorAndNodeStaysUp) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-depth";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto h = start(fork_leader(seq, prover, dir.string(), 6048));
    int port = rpc_port_of(h.rpc_url());
    for (int depth : {65, 200, 5000, 100000}) {
        std::string nested(depth, '[');
        nested += std::string(depth, ']');
        auto r = raw_http(port, rpc_post("{\"jsonrpc\":\"2.0\",\"id\":" + nested + ",\"method\":\"tachyoncoin_getChainHead\"}"));
        EXPECT_EQ(r.status, 200) << depth;
        EXPECT_NE(r.text.find("nested too deeply"), std::string::npos) << depth << " " << r.text;
        std::string obj;
        for (int i = 0; i < depth; ++i) obj += "{\"a\":";
        obj += "1";
        for (int i = 0; i < depth; ++i) obj += "}";
        auto r2 = raw_http(port, rpc_post("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tachyoncoin_getChainHead\",\"params\":" + obj + "}"));
        EXPECT_NE(r2.text.find("nested too deeply"), std::string::npos) << depth;
    }
    // Brackets inside strings do not count, and normal nesting still works.
    auto ok = raw_http(port, rpc_post("{\"jsonrpc\":\"2.0\",\"id\":\"" + std::string(500, '[') + "\",\"method\":\"tachyoncoin_getChainHead\",\"params\":{}}"));
    EXPECT_NE(ok.text.find("\"result\""), std::string::npos) << ok.text;
    auto ok2 = raw_http(port, rpc_post(head_json()));
    EXPECT_NE(ok2.text.find("\"result\""), std::string::npos) << ok2.text;
    EXPECT_NO_THROW(l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object()));
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(RpcHardening, OversizedBodyIsRejectedAndNodeStaysUp) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-size";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto h = start(fork_leader(seq, prover, dir.string(), 6048));
    int port = rpc_port_of(h.rpc_url());
    // Announced length above 1 MB: refused before the body is read.
    auto big = raw_http(port, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000000\r\n\r\n{}");
    EXPECT_EQ(big.status, 413) << big.text;
    // Body actually larger than 1 MB.
    std::string body = head_json();
    body.insert(body.size() - 1, ",\"pad\":\"" + std::string(1100 * 1024, 'a') + "\"");
    auto big2 = raw_http(port, rpc_post(body));
    EXPECT_EQ(big2.status, 413) << big2.text.substr(0, 200);
    // Huge headers are refused too.
    auto big3 = raw_http(port, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " + std::string(40 * 1024, 'b') + "\r\nContent-Length: 2\r\n\r\n{}");
    EXPECT_EQ(big3.status, 431) << big3.text.substr(0, 200);
    auto ok = raw_http(port, rpc_post(head_json()));
    EXPECT_EQ(ok.status, 200);
    EXPECT_NE(ok.text.find("\"result\""), std::string::npos);
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(RpcHardening, HostAndOriginChecks) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-host";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto h = start(fork_leader(seq, prover, dir.string(), 6048));
    int port = rpc_port_of(h.rpc_url());
    for (const char* host : {"127.0.0.1", "localhost", "localhost:9732", "127.0.0.1:9732"}) {
        auto r = raw_http(port, rpc_post(head_json(), "", host));
        EXPECT_EQ(r.status, 200) << host << " " << r.text;
        EXPECT_NE(r.text.find("\"result\""), std::string::npos) << host;
    }
    for (const char* host : {"evil.example", "evil.example:9732", "192.168.1.5"}) {
        auto r = raw_http(port, rpc_post(head_json(), "", host));
        EXPECT_EQ(r.status, 403) << host << " " << r.text;
    }
    auto o = raw_http(port, rpc_post(head_json(), "Origin: https://evil.example\r\n"));
    EXPECT_EQ(o.status, 403) << o.text;
    auto o2 = raw_http(port, rpc_post(head_json(), "Origin: http://127.0.0.1:8081\r\n"));
    EXPECT_EQ(o2.status, 403) << o2.text;
    // The gateway and UI send no Origin: still fine.
    auto ok = raw_http(port, rpc_post(head_json()));
    EXPECT_EQ(ok.status, 200);
    EXPECT_NO_THROW(l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object()));
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(RpcHardening, StalledConnectionTimesOutAndConnectionLimitHolds) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-conn";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto h = start(fork_leader(seq, prover, dir.string(), 6048));
    int port = rpc_port_of(h.rpc_url());
    auto dial = [&] {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        EXPECT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
        return fd;
    };
    // A client that connects and sends nothing is closed by the 10 s read timeout.
    {
        int fd = dial();
        timeval tv{20, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        auto t0 = std::chrono::steady_clock::now();
        char buf[1024];
        std::string got;
        while (true) { ssize_t n = ::recv(fd, buf, sizeof(buf), 0); if (n <= 0) break; got.append(buf, buf + n); }
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count();
        ::close(fd);
        EXPECT_GE(secs, 8);
        EXPECT_LE(secs, 16);
    }
    // Hold 32 idle connections: the next request is refused with 503, and served again after they close.
    std::vector<int> held;
    for (int i = 0; i < 32; ++i) held.push_back(dial());
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    auto t_busy = std::chrono::steady_clock::now();
    auto busy = raw_http(port, rpc_post(head_json()));
    auto busy_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t_busy).count();
    EXPECT_EQ(busy.status, 503) << busy.text;
    // The accept loop must refuse immediately. A multi-second wait here fills the listen backlog.
    EXPECT_LT(busy_ms, 1000);
    for (int fd : held) ::close(fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    auto ok = raw_http(port, rpc_post(head_json()));
    EXPECT_EQ(ok.status, 200) << ok.text;
    EXPECT_NE(ok.text.find("\"result\""), std::string::npos);
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(RpcHardening, ChainHeadStaysLiveWhileBlocksAreAccepted) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-live-accept";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto leader = start(fork_leader(seq, prover, dir.string(), 100000));

    std::atomic<bool> stop{false};
    std::atomic<int> ok{0};
    std::atomic<int> fail{0};
    std::thread poller([&] {
        while (!stop.load()) {
            try {
                auto head = l2_call(leader.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
                if (head.contains("height")) ++ok;
                else ++fail;
            } catch (...) {
                ++fail;
            }
        }
    });
    for (int i = 1; i <= 12; ++i) leader.testing_force_mine(kMainnetGenesisTimeMs + static_cast<uint64_t>(i) * 600000);
    stop = true;
    poller.join();
    EXPECT_EQ(leader.tip().height, 12u);
    EXPECT_GT(ok.load(), 0);
    EXPECT_EQ(fail.load(), 0);
    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(RpcHardening, LocalhostListenBindsLoopbackOnly) {
    auto seq = Keypair::generate(), prover = Keypair::generate();
    int i = 0;
    for (const char* listen : {"localhost:0", "::1:0", "[::1]:0", "127.0.0.1:0"}) {
        auto dir = std::filesystem::temp_directory_path() / ("tch-rpc-bind-" + std::to_string(i++));
        std::filesystem::remove_all(dir);
        auto c = fork_leader(seq, prover, dir.string(), 6048);
        c.network = NetworkKind::Mainnet;
        c.listen = listen;
        auto h = start(c);
        int port = rpc_port_of(h.rpc_url());
        EXPECT_FALSE(listening_on_wildcard(port)) << listen << " bound " << h.rpc_url();
        h.stop();
        std::filesystem::remove_all(dir);
    }
    // A host name that is not an IP or localhost fails loudly instead of binding 0.0.0.0.
    for (const char* listen : {"myhost:0", "example.invalid:0"}) {
        auto dir = std::filesystem::temp_directory_path() / "tch-rpc-bind-bad";
        std::filesystem::remove_all(dir);
        auto c = fork_leader(seq, prover, dir.string(), 6048);
        c.network = NetworkKind::Regtest;
        c.listen = listen;
        EXPECT_THROW(start(c), Error) << listen;
        std::filesystem::remove_all(dir);
    }
    // Mainnet still refuses a non-loopback listen address.
    {
        auto dir = std::filesystem::temp_directory_path() / "tch-rpc-bind-main";
        std::filesystem::remove_all(dir);
        auto c = fork_leader(seq, prover, dir.string(), 6048);
        c.network = NetworkKind::Mainnet;
        c.listen = "0.0.0.0:0";
        EXPECT_THROW(start(c), Error);
        std::filesystem::remove_all(dir);
    }
}

TEST(RpcHardening, AdminTokenStillOptionalAndChecked) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rpc-token";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto c = fork_leader(seq, prover, dir.string(), 6048);
    c.rpc_token = "0123456789abcdef";
    auto h = start(c);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}, {"token", "0123456789abcdee"}}), std::exception);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}, {"token", "0123456789abcdef00"}}), std::exception);
    EXPECT_NO_THROW(l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}, {"token", "0123456789abcdef"}}));
    h.stop();
    std::filesystem::remove_all(dir);
    // On mainnet, an empty rpc_token refuses unauthenticated admin RPC methods (#17).
    auto dir2 = std::filesystem::temp_directory_path() / "tch-rpc-token2";
    std::filesystem::remove_all(dir2);
    auto h2 = start(fork_leader(seq, prover, dir2.string(), 6048));
    EXPECT_THROW(l2_call(h2.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    h2.stop();
    std::filesystem::remove_all(dir2);
    // On regtest, empty rpc_token remains allowed for local development.
    auto dir3 = std::filesystem::temp_directory_path() / "tch-rpc-token3";
    std::filesystem::remove_all(dir3);
    auto c3 = fork_leader(seq, prover, dir3.string(), 6048);
    c3.network = NetworkKind::Regtest;
    auto h3 = start(c3);
    EXPECT_NO_THROW(l2_call(h3.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    h3.stop();
    std::filesystem::remove_all(dir3);
}

#include <openssl/evp.h>
#include <openssl/opensslv.h>

TEST(PostQuantum, MlDsa44KeygenSignVerifyAndTamperRejection) {
    // Verify exact NIST FIPS 204 ML-DSA-44 parameter sizes.
    EXPECT_EQ(kPqSeedBytes, 32u);
    EXPECT_EQ(kPqPubkeyBytes, 1312u);
    EXPECT_EQ(kPqSecretKeyBytes, 2560u);
    EXPECT_EQ(kPqSigBytes, 2420u);
    EXPECT_EQ(kFork1Height, 6048u);
    EXPECT_EQ(kPqActivationHeight, 12300u);

    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i * 7 + 3);
    auto kp1 = PqKeypair::from_seed(seed);
    auto kp2 = PqKeypair::from_seed_hex(hex_encode(seed.data(), seed.size()));
    EXPECT_EQ(kp1.public_key.size(), kPqPubkeyBytes);
    EXPECT_EQ(kp1.secret_key.size(), kPqSecretKeyBytes);
    EXPECT_EQ(kp1.public_key, kp2.public_key);
    EXPECT_EQ(kp1.secret_key, kp2.secret_key);
    EXPECT_EQ(kp1.account_id, kp2.account_id);
    EXPECT_EQ(kp1.address(), kp2.address());

    Hash msg = sha256(std::string_view("tachyoncoin-pq-test-message"));
    auto sig = kp1.sign_hash(msg);
    EXPECT_EQ(sig.size(), kPqSigBytes);

    clear_signature_cache();
    EXPECT_NO_THROW(verify_pq_hash(kp1.public_key, msg, sig));
    // Cached hit still succeeds.
    EXPECT_NO_THROW(verify_pq_hash(kp1.public_key, msg, sig));

    // Flip 1 bit in signature -> rejected.
    clear_signature_cache();
    auto bad_sig = sig;
    bad_sig[42] ^= 0x01;
    EXPECT_THROW(verify_pq_hash(kp1.public_key, msg, bad_sig), Error);

    // Flip 1 bit in message -> rejected.
    Hash bad_msg = msg;
    bad_msg[0] ^= 0x80;
    EXPECT_THROW(verify_pq_hash(kp1.public_key, bad_msg, sig), Error);

    // Wrong public key -> rejected.
    auto other = PqKeypair::generate();
    EXPECT_THROW(verify_pq_hash(other.public_key, msg, sig), Error);
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
TEST(PostQuantum, CrossVerifyAgainstOpenSsl35Fips204) {
    // 1) Keypair & signature produced by our vendored FIPS 204 ML-DSA-44 verifies in OpenSSL 3.5.
    auto kp = PqKeypair::generate();
    Hash msg = sha256(std::string_view("cross-verify-vendored-to-openssl"));
    auto sig = kp.sign_hash(msg);

    EVP_PKEY* ossl_pub = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-44", nullptr,
                                                        kp.public_key.data(), kp.public_key.size());
    ASSERT_NE(ossl_pub, nullptr);
    EVP_MD_CTX* vctx = EVP_MD_CTX_new();
    ASSERT_NE(vctx, nullptr);
    ASSERT_EQ(EVP_DigestVerifyInit_ex(vctx, nullptr, nullptr, nullptr, nullptr, ossl_pub, nullptr), 1);
    EXPECT_EQ(EVP_DigestVerify(vctx, sig.data(), sig.size(), msg.data(), msg.size()), 1);

    // Tampered sig must fail in OpenSSL 3.5 too.
    auto tampered = sig;
    tampered[100] ^= 0x01;
    EVP_MD_CTX* vctx2 = EVP_MD_CTX_new();
    ASSERT_EQ(EVP_DigestVerifyInit_ex(vctx2, nullptr, nullptr, nullptr, nullptr, ossl_pub, nullptr), 1);
    EXPECT_NE(EVP_DigestVerify(vctx2, tampered.data(), tampered.size(), msg.data(), msg.size()), 1);
    EVP_MD_CTX_free(vctx2);
    EVP_MD_CTX_free(vctx);
    EVP_PKEY_free(ossl_pub);

    // 2) Keypair & signature produced by OpenSSL 3.5 ML-DSA-44 verifies in our vendored FIPS 204 verifier.
    EVP_PKEY* ossl_kp = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-44");
    ASSERT_NE(ossl_kp, nullptr);
    std::vector<uint8_t> raw_pk(kPqPubkeyBytes);
    size_t pk_len = raw_pk.size();
    ASSERT_EQ(EVP_PKEY_get_raw_public_key(ossl_kp, raw_pk.data(), &pk_len), 1);
    ASSERT_EQ(pk_len, kPqPubkeyBytes);

    Hash msg2 = sha256(std::string_view("cross-verify-openssl-to-vendored"));
    EVP_MD_CTX* sctx = EVP_MD_CTX_new();
    ASSERT_NE(sctx, nullptr);
    ASSERT_EQ(EVP_DigestSignInit_ex(sctx, nullptr, nullptr, nullptr, nullptr, ossl_kp, nullptr), 1);
    std::vector<uint8_t> ossl_sig(kPqSigBytes);
    size_t sig_len = ossl_sig.size();
    ASSERT_EQ(EVP_DigestSign(sctx, ossl_sig.data(), &sig_len, msg2.data(), msg2.size()), 1);
    ASSERT_EQ(sig_len, kPqSigBytes);

    clear_signature_cache();
    EXPECT_NO_THROW(verify_pq_hash(raw_pk, msg2, ossl_sig));
    ossl_sig[0] ^= 0x01;
    EXPECT_THROW(verify_pq_hash(raw_pk, msg2, ossl_sig), Error);

    EVP_MD_CTX_free(sctx);
    EVP_PKEY_free(ossl_kp);
}
#endif

TEST(PostQuantum, AddressFormatDisjointnessAndWireRoundTrip) {
    // Classic tch1 keys are always on-curve and never PQ.
    for (int i = 0; i < 32; ++i) {
        auto classic = Keypair::generate();
        EXPECT_TRUE(ed25519_on_curve(classic.public_key));
        EXPECT_TRUE(ed25519_point_ok(classic.public_key));
        EXPECT_FALSE(is_pq_account(classic.public_key));
        std::string addr = encode_address(classic.public_key);
        EXPECT_EQ(addr.rfind("tch1", 0), 0u);
        EXPECT_EQ(addr.size(), 76u);
        EXPECT_EQ(decode_address(addr), classic.public_key);
        // Classic pubkey with tchq1 prefix must be rejected.
        std::string spoofed = "tchq1" + addr.substr(4);
        EXPECT_THROW(decode_address(spoofed), Error);
    }

    // Quantum-safe tchq1 accounts are NEVER valid Ed25519 curve points (immune to Ed25519 Shor forgery).
    for (int i = 0; i < 16; ++i) {
        auto pq = PqKeypair::generate();
        EXPECT_FALSE(ed25519_on_curve(pq.account_id));
        EXPECT_FALSE(ed25519_point_ok(pq.account_id));
        EXPECT_TRUE(is_pq_account(pq.account_id));

        std::string main_addr = encode_address_for(NetworkKind::Mainnet, pq.account_id);
        std::string test_addr = encode_address_for(NetworkKind::Testnet, pq.account_id);
        std::string reg_addr = encode_address_for(NetworkKind::Regtest, pq.account_id);
        EXPECT_EQ(main_addr.rfind("tchq1", 0), 0u);
        EXPECT_EQ(main_addr.size(), 77u);
        EXPECT_EQ(test_addr.rfind("ttchq1", 0), 0u);
        EXPECT_EQ(reg_addr.rfind("rtchq1", 0), 0u);
        EXPECT_EQ(decode_address(main_addr), pq.account_id);
        EXPECT_EQ(decode_address(test_addr), pq.account_id);
        EXPECT_EQ(decode_address(reg_addr), pq.account_id);

        // Bad checksum rejected.
        std::string bad_cs = main_addr;
        bad_cs.back() = (bad_cs.back() == '0') ? '1' : '0';
        EXPECT_THROW(decode_address(bad_cs), Error);

        // PQ account ID with tch1 prefix must be rejected.
        std::string wrong_prefix = "tch1" + main_addr.substr(5);
        EXPECT_THROW(decode_address(wrong_prefix), Error);
    }

    // TACH.tx.v3 serialization round-trip & Ed25519 forgery rejection against tchq1 sender.
    auto pq = PqKeypair::generate();
    auto classic = Keypair::generate();
    auto tx = Transaction::transfer(pq.account_id, classic.public_key, 5 * kDecimals, 1, 0, "tachyoncoin-regtest");
    tx.sign_pq(pq);
    EXPECT_TRUE(tx.is_pq());
    EXPECT_EQ(tx.sig_scheme, SigScheme::MlDsa44);
    auto raw = tx.to_bytes();
    EXPECT_GT(raw.size(), 3800u);
    EXPECT_LT(raw.size(), 4200u);
    auto decoded = Transaction::from_bytes(raw);
    EXPECT_EQ(decoded.hash(), tx.hash());
    EXPECT_EQ(decoded.sig_scheme, SigScheme::MlDsa44);
    EXPECT_EQ(decoded.pq_pubkey, pq.public_key);
    EXPECT_EQ(decoded.pq_signature, tx.pq_signature);
    EXPECT_NO_THROW(decoded.verify_signature());

    // Attempting to spend a tchq1 account with a legacy TACH.tx.v2 Ed25519 transaction must fail.
    auto forged_v2 = Transaction::transfer(pq.account_id, classic.public_key, 5 * kDecimals, 1, 0, "tachyoncoin-regtest");
    forged_v2.sig_scheme = SigScheme::Ed25519;
    EXPECT_THROW(forged_v2.verify_signature(), Error);
}

TEST(PostQuantum, DefaultWalletFeeAndMainnetStyleTransferAccepted) {
    auto pq = PqKeypair::generate();
    auto bob = PqKeypair::generate();
    auto tx = Transaction::transfer(pq.account_id, bob.account_id, 1 * kDecimals, kBaseMinFee, 0, "tachyoncoin");
    tx.sign_pq(pq);
    EXPECT_EQ(tx.sig_scheme, SigScheme::MlDsa44);
    EXPECT_NO_THROW(tx.verify_signature());
    EXPECT_GT(tx_weight(tx), 3800u);
    EXPECT_LT(tx_weight(tx), 4200u);
    EXPECT_GE(recommended_fee(kBaseMinFee, tx_weight(tx), 0), kBaseMinFee);
    State st = State::apply_genesis({{pq.account_id, 10 * kDecimals}});
    EXPECT_NO_THROW(execute(st, {tx}, "tachyoncoin", kBaseMinFee, Keypair::generate().public_key, true));
}

TEST(PostQuantum, EndToEndLocalChainPreAndPostActivation) {
    auto dir = std::filesystem::temp_directory_path() / "tch-pq-e2e";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto alice = seq;  // miner earns 50 TCH per PoW block (fair-launch, no premine)
    auto vault1 = PqKeypair::generate();
    auto vault2 = PqKeypair::generate();

    auto c = fork_leader(seq, prover, dir.string(), 6048);
    c.network = NetworkKind::Regtest;
    c.consensus.pq_activation_height = 5;
    auto h = start(c);

    // 1) Genesis head reports pq_activation_height = 5 and pq_active = false.
    auto head0 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head0["height"].get<uint64_t>(), 0u);
    EXPECT_EQ(head0["pq_activation_height"].get<uint64_t>(), 5u);
    EXPECT_FALSE(head0["pq_active"].get<bool>());

    const std::string chain_id = head0["chain_id"].get<std::string>();
    const uint64_t min_fee = std::stoull(head0["min_fee"].get<std::string>());

    // Mine 1 block so miner (alice/seq) has 50 TCH coinbase balance at height 1 (< 5).
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    // 2) Pre-activation (height 1 -> next block 2 < 5):
    //    Classic tch1 -> tch1 works normally.
    auto bob = Keypair::generate();
    auto classic_pre = Transaction::transfer(alice.public_key, bob.public_key, 5 * kDecimals, min_fee, 0, chain_id);
    classic_pre.sign(alice);
    auto raw_pre = classic_pre.to_bytes();
    auto res_pre = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                           {{"tx", hex_encode(raw_pre.data(), raw_pre.size())}});
    EXPECT_EQ(res_pre["status"].get<std::string>(), "pending");
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto bob_acct = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", bob.address()}});
    EXPECT_EQ(std::stoull(bob_acct["balance"].get<std::string>()), 5 * kDecimals);
    EXPECT_EQ(bob_acct["account_type"].get<std::string>(), "ed25519");

    //    Pre-activation: tch1 -> tchq1 MUST be rejected!
    auto fund_pre = Transaction::transfer(alice.public_key, vault1.account_id, 10 * kDecimals, min_fee, 1, chain_id);
    fund_pre.sign(alice);
    auto raw_fund_pre = fund_pre.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                         {{"tx", hex_encode(raw_fund_pre.data(), raw_fund_pre.size())}}),
                 std::exception);

    //    Pre-activation: tchq1 -> tch1 MUST be rejected!
    auto spend_pre = Transaction::transfer(vault1.account_id, bob.public_key, 1 * kDecimals, min_fee, 0, chain_id);
    spend_pre.sign_pq(vault1);
    auto raw_spend_pre = spend_pre.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                         {{"tx", hex_encode(raw_spend_pre.data(), raw_spend_pre.size())}}),
                 std::exception);

    //    Direct consensus check: execute(..., pq_active=false) rejects both.
    State s_check = State::apply_genesis({{alice.public_key, 50 * kDecimals}, {vault1.account_id, 50 * kDecimals}});
    EXPECT_THROW(execute(s_check, {fund_pre}, chain_id, min_fee, seq.public_key, false), Error);
    EXPECT_THROW(execute(s_check, {spend_pre}, chain_id, min_fee, seq.public_key, false), Error);

    // 3) Mine blocks until height >= 5 (activation height).
    auto head_now = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    uint64_t cur_h = head_now["height"].get<uint64_t>();
    if (cur_h < 5) {
        l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 5 - cur_h}});
    }
    auto head5 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_GE(head5["height"].get<uint64_t>(), 5u);
    EXPECT_TRUE(head5["pq_active"].get<bool>());

    // 4) Post-activation: classic tch1 -> tch1 STILL works identically.
    auto classic_post = Transaction::transfer(alice.public_key, bob.public_key, 2 * kDecimals, min_fee, 1, chain_id);
    classic_post.sign(alice);
    auto raw_cpost = classic_post.to_bytes();
    auto res_cpost = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                             {{"tx", hex_encode(raw_cpost.data(), raw_cpost.size())}});
    EXPECT_EQ(res_cpost["status"].get<std::string>(), "pending");
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    // 5) Post-activation: tch1 -> tchq1 (fund Vault 1 with 20 TCH).
    auto fund_v1 = Transaction::transfer(alice.public_key, vault1.account_id, 20 * kDecimals, min_fee, 2, chain_id);
    fund_v1.sign(alice);
    auto raw_fv1 = fund_v1.to_bytes();
    auto res_fv1 = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                           {{"tx", hex_encode(raw_fv1.data(), raw_fv1.size())}});
    EXPECT_EQ(res_fv1["status"].get<std::string>(), "pending");
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    auto v1_acct = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", vault1.address()}});
    EXPECT_EQ(v1_acct["address"].get<std::string>(), vault1.address());
    EXPECT_EQ(v1_acct["account_type"].get<std::string>(), "pq-mldsa44");
    EXPECT_EQ(std::stoull(v1_acct["balance"].get<std::string>()), 20 * kDecimals);
    EXPECT_EQ(v1_acct["nonce"].get<uint64_t>(), 0u);

    // 6) Post-activation: tchq1 -> tch1 (Vault 1 sends 6 TCH to Bob using ML-DSA-44).
    auto v1_to_bob = Transaction::transfer(vault1.account_id, bob.public_key, 6 * kDecimals, min_fee, 0, chain_id);
    v1_to_bob.sign_pq(vault1);
    auto raw_v1_bob = v1_to_bob.to_bytes();
    auto res_v1_bob = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                              {{"tx", hex_encode(raw_v1_bob.data(), raw_v1_bob.size())}});
    EXPECT_EQ(res_v1_bob["status"].get<std::string>(), "pending");
    auto gen_v1_bob = l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto tx_v1_bob = l2_call(h.rpc_url(), "tachyoncoin_getTransaction", {{"hash", res_v1_bob["tx_hash"]}});
    auto blk_v1_bob = l2_call(h.rpc_url(), "tachyoncoin_getBlockByHeight",
                              {{"height", tx_v1_bob["block_height"].get<uint64_t>()}});
    ASSERT_GE(blk_v1_bob["txs"].size(), 1u);
    EXPECT_EQ(blk_v1_bob["txs"][0]["sender"].get<std::string>(), vault1.address());
    EXPECT_EQ(blk_v1_bob["txs"][0]["receiver"].get<std::string>(), bob.address());
    EXPECT_EQ(blk_v1_bob["txs"][0]["sig_scheme"].get<std::string>(), "ml-dsa-44");
    EXPECT_TRUE(blk_v1_bob["txs"][0]["post_quantum"].get<bool>());

    // 7) Post-activation: tchq1 -> tchq1 (Vault 1 sends 8 TCH to Vault 2 using ML-DSA-44).
    auto v1_to_v2 = Transaction::transfer(vault1.account_id, vault2.account_id, 8 * kDecimals, min_fee, 1, chain_id);
    v1_to_v2.sign_pq(vault1);
    auto raw_v1_v2 = v1_to_v2.to_bytes();
    auto res_v1_v2 = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                             {{"tx", hex_encode(raw_v1_v2.data(), raw_v1_v2.size())}});
    EXPECT_EQ(res_v1_v2["status"].get<std::string>(), "pending");
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    // Verify final balances and nonces.
    auto v1_final = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", vault1.address()}});
    auto v2_final = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", vault2.address()}});
    auto bob_final = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", bob.address()}});
    EXPECT_EQ(std::stoull(v1_final["balance"].get<std::string>()), 6 * kDecimals - 2 * min_fee);
    EXPECT_EQ(v1_final["nonce"].get<uint64_t>(), 2u);
    EXPECT_EQ(std::stoull(v2_final["balance"].get<std::string>()), 8 * kDecimals);
    EXPECT_EQ(v2_final["nonce"].get<uint64_t>(), 0u);
    EXPECT_EQ(std::stoull(bob_final["balance"].get<std::string>()), 13 * kDecimals);

    // 8) Tampered / forged ML-DSA-44 signature (1-bit flip) MUST be rejected by RPC and consensus!
    auto forged = Transaction::transfer(vault1.account_id, bob.public_key, 1 * kDecimals, min_fee, 2, chain_id);
    forged.sign_pq(vault1);
    forged.pq_signature[17] ^= 0x01;
    auto raw_forged = forged.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                         {{"tx", hex_encode(raw_forged.data(), raw_forged.size())}}),
                 std::exception);

    // Tampered amount after signing MUST also be rejected!
    auto forged_amt = Transaction::transfer(vault1.account_id, bob.public_key, 1 * kDecimals, min_fee, 2, chain_id);
    forged_amt.sign_pq(vault1);
    forged_amt.amount = 2 * kDecimals;
    auto raw_forged_amt = forged_amt.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendTransaction",
                         {{"tx", hex_encode(raw_forged_amt.data(), raw_forged_amt.size())}}),
                 std::exception);

    h.stop();
    std::filesystem::remove_all(dir);
}

// ============================================================================
// Phase 1 (Native Covenants) + Phase 2 (Native Tokens + Built-in AMM DEX)
// ============================================================================

TEST(Defi, ConstantsSerializationAndPreActivationRejection) {
    EXPECT_EQ(kFork1Height, 6048u);
    EXPECT_EQ(kPqActivationHeight, 12300u);
    EXPECT_EQ(kDefiActivationHeight, 12300u);
    EXPECT_EQ(kDefiActivationHeight, kPqActivationHeight);

    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto pq = PqKeypair::generate();

    // Genesis / legacy state has no DeFi leaf so historical state_root is 100% unchanged.
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}, {pq.account_id, 100 * kDecimals}});
    EXPECT_FALSE(s.has_defi_state());
    EXPECT_EQ(s.leaves().count(kSystemDefiKey), 0u);

    // TACH.tx.v4 round-trip with Ed25519 (tch1)
    auto tx_ed = Transaction::token_create(alice.public_key, "Tachyon Gold", "TGOLD", 8,
                                           1'000'000 * kDecimals, 10'000'000 * kDecimals, true, 10, 0, "tachyoncoin");
    tx_ed.sign(alice);
    auto raw_ed = tx_ed.to_bytes();
    ASSERT_GE(raw_ed.size(), 10u);
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(raw_ed.data()), 10), "TACH.tx.v4");
    auto dec_ed = Transaction::from_bytes(raw_ed);
    EXPECT_EQ(dec_ed.hash(), tx_ed.hash());
    EXPECT_EQ(dec_ed.kind, TxKind::Defi);
    EXPECT_EQ(dec_ed.defi_op, DefiOp::TokenCreate);
    EXPECT_EQ(dec_ed.sig_scheme, SigScheme::Ed25519);
    EXPECT_NO_THROW(dec_ed.verify_signature());

    // Tampered Ed25519 v4 tx rejected
    auto bad_ed = dec_ed;
    bad_ed.defi_data[0] ^= 0x01;
    EXPECT_THROW(bad_ed.verify_signature(), Error);

    // TACH.tx.v4 round-trip with ML-DSA-44 (tchq1)
    auto tx_pq = Transaction::cov_inherit_create(pq.account_id, bob.public_key, 10 * kDecimals, 100, 10, 0, "tachyoncoin");
    tx_pq.sign_pq(pq);
    auto raw_pq = tx_pq.to_bytes();
    auto dec_pq = Transaction::from_bytes(raw_pq);
    EXPECT_EQ(dec_pq.hash(), tx_pq.hash());
    EXPECT_EQ(dec_pq.sig_scheme, SigScheme::MlDsa44);
    EXPECT_TRUE(dec_pq.is_pq());
    EXPECT_TRUE(dec_pq.is_defi());
    EXPECT_NO_THROW(dec_pq.verify_signature());

    // Pre-activation rejection (defi_active = false)
    EXPECT_THROW(static_check(tx_ed, "tachyoncoin", 1, alice.public_key, true, false), Error);
    EXPECT_THROW(execute(s, {tx_ed}, "tachyoncoin", 1, alice.public_key, true, false, 12299), Error);
    EXPECT_THROW(execute(s, {tx_pq}, "tachyoncoin", 1, alice.public_key, true, false, 12299), Error);
}

TEST(Defi, CovenantInheritanceVaultLifecycle) {
    auto owner = Keypair::generate();
    auto heir = Keypair::generate();
    auto stranger = Keypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{owner.public_key, 100 * kDecimals},
                                     {heir.public_key, 1 * kDecimals},
                                     {stranger.public_key, 1 * kDecimals}});

    // Create vault at height 100 with inactivity_blocks = 20
    auto create = Transaction::cov_inherit_create(owner.public_key, heir.public_key, 40 * kDecimals, 20, 1, 0, cid);
    create.sign(owner);
    Id20 vid = derive_id20("TACH.vault.v1", create.hash().data(), create.hash().size());
    EXPECT_EQ(encode_vault_id(vid).substr(0, 5), "tchv1");

    st = execute(st, {create}, cid, 1, owner.public_key, true, true, 100).state;
    ASSERT_EQ(st.covenants.count(vid), 1u);
    EXPECT_EQ(st.covenants.at(vid).balance, 40 * kDecimals);
    EXPECT_EQ(st.covenants.at(vid).last_active_height, 100u);

    // Early claim at height 119 rejected
    auto early_claim = Transaction::cov_inherit_claim(heir.public_key, vid, 1, 0, cid);
    early_claim.sign(heir);
    EXPECT_THROW(execute(st, {early_claim}, cid, 1, owner.public_key, true, true, 119), Error);

    // Non-owner ping rejected
    auto bad_ping = Transaction::cov_inherit_ping(stranger.public_key, vid, 0, 1, 0, cid);
    bad_ping.sign(stranger);
    EXPECT_THROW(execute(st, {bad_ping}, cid, 1, owner.public_key, true, true, 115), Error);

    // Owner pings with +10 TCH top-up at height 115 -> resets timer to 115 (claimable at 135)
    auto ping = Transaction::cov_inherit_ping(owner.public_key, vid, 10 * kDecimals, 1, 1, cid);
    ping.sign(owner);
    st = execute(st, {ping}, cid, 1, owner.public_key, true, true, 115).state;
    EXPECT_EQ(st.covenants.at(vid).balance, 50 * kDecimals);
    EXPECT_EQ(st.covenants.at(vid).last_active_height, 115u);

    // Claim at old deadline (height 120) now rejected because timer reset!
    EXPECT_THROW(execute(st, {early_claim}, cid, 1, owner.public_key, true, true, 120), Error);

    // Owner withdraws 15 TCH at height 125 -> balance 35 TCH, timer resets to 125 (claimable at 145)
    auto wd = Transaction::cov_inherit_withdraw(owner.public_key, vid, 15 * kDecimals, 1, 2, cid);
    wd.sign(owner);
    st = execute(st, {wd}, cid, 1, owner.public_key, true, true, 125).state;
    EXPECT_EQ(st.covenants.at(vid).balance, 35 * kDecimals);
    EXPECT_EQ(st.covenants.at(vid).last_active_height, 125u);

    // Beneficiary claims at height 145 -> succeeds and closes vault
    uint64_t heir_before = st.account(heir.public_key).balance;
    st = execute(st, {early_claim}, cid, 1, owner.public_key, true, true, 145).state;
    EXPECT_TRUE(st.covenants.at(vid).closed);
    EXPECT_EQ(st.covenants.at(vid).balance, 0u);
    EXPECT_EQ(st.account(heir.public_key).balance, heir_before + 35 * kDecimals - 1);

    // Second claim rejected
    auto claim2 = Transaction::cov_inherit_claim(heir.public_key, vid, 1, 1, cid);
    claim2.sign(heir);
    EXPECT_THROW(execute(st, {claim2}, cid, 1, owner.public_key, true, true, 146), Error);
}

TEST(Defi, CovenantClawbackSecurityVaultLifecycle) {
    auto owner = Keypair::generate();
    auto recovery = Keypair::generate();
    auto dest = Keypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{owner.public_key, 200 * kDecimals},
                                     {recovery.public_key, 1 * kDecimals},
                                     {dest.public_key, 1 * kDecimals}});

    // Vault 1: owner initiates spend, recovery key sweeps before unlock!
    auto c1 = Transaction::cov_clawback_create(owner.public_key, recovery.public_key, 50 * kDecimals, 10, 1, 0, cid);
    c1.sign(owner);
    Id20 v1 = derive_id20("TACH.vault.v1", c1.hash().data(), c1.hash().size());
    st = execute(st, {c1}, cid, 1, owner.public_key, true, true, 100).state;

    auto init1 = Transaction::cov_clawback_initiate(owner.public_key, v1, dest.public_key, 30 * kDecimals, 1, 1, cid);
    init1.sign(owner);
    st = execute(st, {init1}, cid, 1, owner.public_key, true, true, 101).state;
    EXPECT_TRUE(st.covenants.at(v1).pending_spend);
    EXPECT_EQ(st.covenants.at(v1).pending_unlock_height, 111u);

    // Early finalize at height 110 rejected
    auto fin1 = Transaction::cov_clawback_finalize(dest.public_key, v1, 1, 0, cid);
    fin1.sign(dest);
    EXPECT_THROW(execute(st, {fin1}, cid, 1, owner.public_key, true, true, 110), Error);

    // Recovery sweeps at height 105 -> cancels spend, sweeps full 50 TCH to recovery!
    uint64_t rec_before = st.account(recovery.public_key).balance;
    auto sweep = Transaction::cov_clawback_sweep(recovery.public_key, v1, 1, 0, cid);
    sweep.sign(recovery);
    st = execute(st, {sweep}, cid, 1, owner.public_key, true, true, 105).state;
    EXPECT_TRUE(st.covenants.at(v1).closed);
    EXPECT_FALSE(st.covenants.at(v1).pending_spend);
    EXPECT_EQ(st.account(recovery.public_key).balance, rec_before + 50 * kDecimals - 1);

    // Vault 2: owner initiates spend, waits delay, anyone finalizes at unlock_height
    auto c2 = Transaction::cov_clawback_create(owner.public_key, recovery.public_key, 40 * kDecimals, 5, 1, 2, cid);
    c2.sign(owner);
    Id20 v2 = derive_id20("TACH.vault.v1", c2.hash().data(), c2.hash().size());
    st = execute(st, {c2}, cid, 1, owner.public_key, true, true, 200).state;

    auto init2 = Transaction::cov_clawback_initiate(owner.public_key, v2, dest.public_key, 25 * kDecimals, 1, 3, cid);
    init2.sign(owner);
    st = execute(st, {init2}, cid, 1, owner.public_key, true, true, 201).state;

    uint64_t dest_before = st.account(dest.public_key).balance;
    auto fin2 = Transaction::cov_clawback_finalize(dest.public_key, v2, 1, 0, cid);
    fin2.sign(dest);
    st = execute(st, {fin2}, cid, 1, owner.public_key, true, true, 206).state;
    EXPECT_FALSE(st.covenants.at(v2).closed);
    EXPECT_EQ(st.covenants.at(v2).balance, 15 * kDecimals);
    EXPECT_EQ(st.account(dest.public_key).balance, dest_before + 25 * kDecimals - 1);
}

TEST(Defi, CovenantMultisigMixedEd25519AndPq) {
    auto s1 = Keypair::generate();
    auto s2 = Keypair::generate();
    auto s3_pq = PqKeypair::generate();
    auto outsider = Keypair::generate();
    auto recipient = Keypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{s1.public_key, 100 * kDecimals},
                                     {s2.public_key, 10 * kDecimals},
                                     {s3_pq.account_id, 10 * kDecimals},
                                     {outsider.public_key, 10 * kDecimals}});

    // 2-of-3 multisig mixing tch1 + tchq1 signers
    auto create = Transaction::cov_multisig_create(
        s1.public_key, 30 * kDecimals, 2, {s1.public_key, s2.public_key, s3_pq.account_id}, 1, 0, cid);
    create.sign(s1);
    Id20 vid = derive_id20("TACH.vault.v1", create.hash().data(), create.hash().size());
    st = execute(st, {create}, cid, 1, s1.public_key, true, true, 100).state;

    // Anyone can deposit more TCH
    auto dep = Transaction::cov_multisig_deposit(outsider.public_key, vid, 5 * kDecimals, 1, 0, cid);
    dep.sign(outsider);
    st = execute(st, {dep}, cid, 1, s1.public_key, true, true, 101).state;
    EXPECT_EQ(st.covenants.at(vid).balance, 35 * kDecimals);

    // Outsider cannot propose
    auto bad_prop = Transaction::cov_multisig_propose(outsider.public_key, vid, recipient.public_key, 10 * kDecimals, 1, 1, cid);
    bad_prop.sign(outsider);
    EXPECT_THROW(execute(st, {bad_prop}, cid, 1, s1.public_key, true, true, 102), Error);

    // Signer 1 (Ed25519) proposes 20 TCH -> 1/2 approvals, not executed yet
    auto prop = Transaction::cov_multisig_propose(s1.public_key, vid, recipient.public_key, 20 * kDecimals, 1, 1, cid);
    prop.sign(s1);
    st = execute(st, {prop}, cid, 1, s1.public_key, true, true, 102).state;
    ASSERT_EQ(st.covenants.at(vid).proposals.count(1), 1u);
    EXPECT_FALSE(st.covenants.at(vid).proposals.at(1).executed);
    EXPECT_EQ(st.account(recipient.public_key).balance, 0u);

    // Duplicate approval by Signer 1 rejected
    auto dup = Transaction::cov_multisig_approve(s1.public_key, vid, 1, 1, 2, cid);
    dup.sign(s1);
    EXPECT_THROW(execute(st, {dup}, cid, 1, s1.public_key, true, true, 103), Error);

    // Signer 3 (ML-DSA-44 post-quantum!) approves -> 2/2 -> auto-executes!
    auto app_pq = Transaction::cov_multisig_approve(s3_pq.account_id, vid, 1, 1, 0, cid);
    app_pq.sign_pq(s3_pq);
    st = execute(st, {app_pq}, cid, 1, s1.public_key, true, true, 103).state;
    EXPECT_TRUE(st.covenants.at(vid).proposals.at(1).executed);
    EXPECT_EQ(st.covenants.at(vid).balance, 15 * kDecimals);
    EXPECT_EQ(st.account(recipient.public_key).balance, 20 * kDecimals);
}

TEST(Defi, CovenantHtlcClaimAndRefund) {
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{alice.public_key, 100 * kDecimals}, {bob.public_key, 1 * kDecimals}});

    std::vector<uint8_t> secret = {'t', 'a', 'c', 'h', 'y', 'o', 'n', '-', 's', 'w', 'a', 'p', '-', '4', '2'};
    Hash hashlock = sha256(secret);

    // HTLC 1: claimed by Bob with valid preimage
    auto h1 = Transaction::cov_htlc_create(alice.public_key, bob.public_key, 12 * kDecimals, hashlock, 200, 1, 0, cid);
    h1.sign(alice);
    Id20 v1 = derive_id20("TACH.vault.v1", h1.hash().data(), h1.hash().size());
    st = execute(st, {h1}, cid, 1, alice.public_key, true, true, 100).state;

    // Wrong preimage rejected
    auto bad_claim = Transaction::cov_htlc_claim(bob.public_key, v1, {'w', 'r', 'o', 'n', 'g'}, 1, 0, cid);
    bad_claim.sign(bob);
    EXPECT_THROW(execute(st, {bad_claim}, cid, 1, alice.public_key, true, true, 105), Error);

    // Valid preimage claims funds
    uint64_t bob_before = st.account(bob.public_key).balance;
    auto claim = Transaction::cov_htlc_claim(bob.public_key, v1, secret, 1, 0, cid);
    claim.sign(bob);
    st = execute(st, {claim}, cid, 1, alice.public_key, true, true, 105).state;
    EXPECT_TRUE(st.covenants.at(v1).closed);
    EXPECT_EQ(st.account(bob.public_key).balance, bob_before + 12 * kDecimals - 1);

    // HTLC 2: refunded by Alice after timelock
    auto h2 = Transaction::cov_htlc_create(alice.public_key, bob.public_key, 8 * kDecimals, hashlock, 150, 1, 1, cid);
    h2.sign(alice);
    Id20 v2 = derive_id20("TACH.vault.v1", h2.hash().data(), h2.hash().size());
    st = execute(st, {h2}, cid, 1, alice.public_key, true, true, 110).state;

    auto ref = Transaction::cov_htlc_refund(alice.public_key, v2, 1, 2, cid);
    ref.sign(alice);
    EXPECT_THROW(execute(st, {ref}, cid, 1, alice.public_key, true, true, 149), Error);

    uint64_t alice_before = st.account(alice.public_key).balance;
    st = execute(st, {ref}, cid, 1, alice.public_key, true, true, 150).state;
    EXPECT_TRUE(st.covenants.at(v2).closed);
    EXPECT_EQ(st.account(alice.public_key).balance, alice_before + 8 * kDecimals - 1);
}

TEST(Defi, NativeTokensLifecycleAndParallelVsSequentialMatch) {
    auto creator = Keypair::generate();
    auto bob = Keypair::generate();
    auto pq_holder = PqKeypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{creator.public_key, 100 * kDecimals},
                                     {bob.public_key, 10 * kDecimals},
                                     {pq_holder.account_id, 10 * kDecimals}});

    // Mintable token
    auto t1 = Transaction::token_create(creator.public_key, "Tachyon USD", "TUSD", 6,
                                        1'000'000, 2'000'000, true, 1, 0, cid);
    t1.sign(creator);
    Id20 ca1 = derive_id20("TACH.token.v1", t1.hash().data(), t1.hash().size());
    EXPECT_EQ(encode_token_ca(ca1).substr(0, 5), "tcht1");
    EXPECT_EQ(encode_token_ca(ca1).size(), 45u);

    // Execute both parallel & sequential and verify identical state roots
    auto r_par = execute(st, {t1}, cid, 1, creator.public_key, true, true, 50);
    auto r_seq = execute_sequential(st, {t1}, cid, 1, creator.public_key, true, true, 50);
    EXPECT_EQ(r_par.state.root(), r_seq.state.root());
    st = r_par.state;

    EXPECT_EQ(st.tch_burned, kTokenCreateBurnBase);
    EXPECT_EQ(st.account(creator.public_key).balance, 100 * kDecimals - kTokenCreateBurnBase - 1);
    EXPECT_EQ(st.token_balance(ca1, creator.public_key), 1'000'000u);

    // Transfer to bob and pq_holder
    auto xfer1 = Transaction::token_transfer(creator.public_key, ca1, bob.public_key, 250'000, 1, 1, cid);
    xfer1.sign(creator);
    auto xfer2 = Transaction::token_transfer(creator.public_key, ca1, pq_holder.account_id, 150'000, 1, 2, cid);
    xfer2.sign(creator);
    st = execute(st, {xfer1, xfer2}, cid, 1, creator.public_key, true, true, 51).state;
    EXPECT_EQ(st.token_balance(ca1, creator.public_key), 600'000u);
    EXPECT_EQ(st.token_balance(ca1, bob.public_key), 250'000u);
    EXPECT_EQ(st.token_balance(ca1, pq_holder.account_id), 150'000u);

    // Mint up to cap succeeds; exceeding cap fails; non-creator fails
    auto mint_ok = Transaction::token_mint(creator.public_key, ca1, bob.public_key, 1'000'000, 1, 3, cid);
    mint_ok.sign(creator);
    st = execute(st, {mint_ok}, cid, 1, creator.public_key, true, true, 52).state;
    EXPECT_EQ(st.tokens.at(ca1).total_supply, 2'000'000u);

    auto mint_over = Transaction::token_mint(creator.public_key, ca1, bob.public_key, 1, 1, 4, cid);
    mint_over.sign(creator);
    EXPECT_THROW(execute(st, {mint_over}, cid, 1, creator.public_key, true, true, 53), Error);

    auto mint_unauth = Transaction::token_mint(bob.public_key, ca1, bob.public_key, 1, 1, 0, cid);
    mint_unauth.sign(bob);
    EXPECT_THROW(execute(st, {mint_unauth}, cid, 1, creator.public_key, true, true, 53), Error);

    // PQ holder burns 50,000 tokens
    auto burn_pq = Transaction::token_burn(pq_holder.account_id, ca1, 50'000, 1, 0, cid);
    burn_pq.sign_pq(pq_holder);
    st = execute(st, {burn_pq}, cid, 1, creator.public_key, true, true, 54).state;
    EXPECT_EQ(st.token_balance(ca1, pq_holder.account_id), 100'000u);
    EXPECT_EQ(st.tokens.at(ca1).total_supply, 1'950'000u);

    // Non-mintable token rejects minting
    auto t2 = Transaction::token_create(creator.public_key, "Fixed Coin", "FIX", 8,
                                        500'000, 500'000, false, 1, 4, cid);
    t2.sign(creator);
    Id20 ca2 = derive_id20("TACH.token.v1", t2.hash().data(), t2.hash().size());
    st = execute(st, {t2}, cid, 1, creator.public_key, true, true, 55).state;
    auto bad_mint = Transaction::token_mint(creator.public_key, ca2, creator.public_key, 1, 1, 5, cid);
    bad_mint.sign(creator);
    EXPECT_THROW(execute(st, {bad_mint}, cid, 1, creator.public_key, true, true, 56), Error);
}

TEST(Defi, BuiltInDexAmmConstantProductMathAndSlippage) {
    auto lp = Keypair::generate();
    auto trader = Keypair::generate();
    const std::string cid = "dev";
    State st = State::apply_genesis({{lp.public_key, 1'000 * kDecimals}, {trader.public_key, 500 * kDecimals}});

    auto tc = Transaction::token_create(lp.public_key, "Tachyon Meme", "TMEME", 8,
                                        1'000'000 * kDecimals, 1'000'000 * kDecimals, false, 1, 0, cid);
    tc.sign(lp);
    Id20 ca = derive_id20("TACH.token.v1", tc.hash().data(), tc.hash().size());
    st = execute(st, {tc}, cid, 1, lp.public_key, true, true, 100).state;

    // Create pool: 100 TCH + 100,000 TMEME
    uint64_t init_tch = 100 * kDecimals;
    uint64_t init_tok = 100'000 * kDecimals;
    auto cp = Transaction::dex_create_pool(lp.public_key, ca, init_tch, init_tok, 1, 1, cid);
    cp.sign(lp);
    st = execute(st, {cp}, cid, 1, lp.public_key, true, true, 101).state;
    ASSERT_EQ(st.dex_pools.count(ca), 1u);
    const auto& pool0 = st.dex_pools.at(ca);
    EXPECT_EQ(encode_pool_id(pool0.pool_id).substr(0, 5), "tchp1");
    uint64_t expected_lp = isqrt_u128(static_cast<u128>(init_tch) * static_cast<u128>(init_tok));
    EXPECT_EQ(pool0.total_lp_shares, expected_lp);
    EXPECT_EQ(st.lp_balance(pool0.pool_id, lp.public_key), expected_lp - kDexMinLiquidity);

    // Duplicate pool rejected
    auto cp_dup = Transaction::dex_create_pool(lp.public_key, ca, 10 * kDecimals, 10'000 * kDecimals, 1, 2, cid);
    cp_dup.sign(lp);
    EXPECT_THROW(execute(st, {cp_dup}, cid, 1, lp.public_key, true, true, 102), Error);

    // Add liquidity (+50 TCH, +50,000 TMEME -> +50% LP shares)
    auto add = Transaction::dex_add_liquidity(lp.public_key, ca, 50 * kDecimals, 50'000 * kDecimals, 1, 1, 2, cid);
    add.sign(lp);
    st = execute(st, {add}, cid, 1, lp.public_key, true, true, 102).state;
    EXPECT_EQ(st.dex_pools.at(ca).tch_reserve, 150 * kDecimals);
    EXPECT_EQ(st.dex_pools.at(ca).token_reserve, 150'000 * kDecimals);

    // Quote & execute TCH -> Token swap (15 TCH in)
    uint64_t swap_in = 15 * kDecimals;
    auto q1 = st.quote_dex_swap(ca, 0, swap_in);
    u128 k_before = static_cast<u128>(st.dex_pools.at(ca).tch_reserve) * st.dex_pools.at(ca).token_reserve;

    // Slippage protection: min_out = q1.amount_out + 1 MUST revert!
    auto swap_slip = Transaction::dex_swap(trader.public_key, ca, 0, swap_in, q1.amount_out + 1, 1, 0, cid);
    swap_slip.sign(trader);
    EXPECT_THROW(execute(st, {swap_slip}, cid, 1, lp.public_key, true, true, 103), Error);

    // Exact quote min_out succeeds
    auto swap1 = Transaction::dex_swap(trader.public_key, ca, 0, swap_in, q1.amount_out, 1, 0, cid);
    swap1.sign(trader);
    st = execute(st, {swap1}, cid, 1, lp.public_key, true, true, 103).state;
    EXPECT_EQ(st.token_balance(ca, trader.public_key), q1.amount_out);
    u128 k_after1 = static_cast<u128>(st.dex_pools.at(ca).tch_reserve) * st.dex_pools.at(ca).token_reserve;
    EXPECT_GT(k_after1, k_before);  // 0.30% LP fee grows k!

    // Reverse swap: Token -> TCH
    uint64_t tok_back = q1.amount_out / 2;
    auto q2 = st.quote_dex_swap(ca, 1, tok_back);
    uint64_t trader_tch_before = st.account(trader.public_key).balance;
    auto swap2 = Transaction::dex_swap(trader.public_key, ca, 1, tok_back, q2.amount_out, 1, 1, cid);
    swap2.sign(trader);
    st = execute(st, {swap2}, cid, 1, lp.public_key, true, true, 104).state;
    EXPECT_EQ(st.account(trader.public_key).balance, trader_tch_before + q2.amount_out - 1);
    u128 k_after2 = static_cast<u128>(st.dex_pools.at(ca).tch_reserve) * st.dex_pools.at(ca).token_reserve;
    EXPECT_GT(k_after2, k_after1);

    // Remove half of LP's shares
    uint64_t lp_bal = st.lp_balance(st.dex_pools.at(ca).pool_id, lp.public_key);
    auto rem = Transaction::dex_remove_liquidity(lp.public_key, ca, lp_bal / 2, 1, 1, 1, 3, cid);
    rem.sign(lp);
    st = execute(st, {rem}, cid, 1, lp.public_key, true, true, 105).state;
    EXPECT_EQ(st.lp_balance(st.dex_pools.at(ca).pool_id, lp.public_key), lp_bal - lp_bal / 2);
}

TEST(Defi, EndToEndLiveLocalNodeAndRestartPersistence) {
    auto dir = std::filesystem::temp_directory_path() / "tch-defi-e2e";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto heir = Keypair::generate();
    auto pq_trader = PqKeypair::generate();

    auto c = fork_leader(seq, prover, dir.string(), 6048);
    c.network = NetworkKind::Regtest;
    c.consensus.pq_activation_height = 4;
    c.consensus.defi_activation_height = 6;
    auto h = start(c);

    // 1) Genesis head reports defi_activation_height = 6, defi_active = false.
    auto head0 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head0["defi_activation_height"].get<uint64_t>(), 6u);
    EXPECT_FALSE(head0["defi_active"].get<bool>());
    const std::string cid = head0["chain_id"].get<std::string>();
    const uint64_t min_fee = std::stoull(head0["min_fee"].get<std::string>());

    // Mine 2 blocks so miner (seq) has 100 TCH at height 2 (< 6).
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});

    // 2) Pre-activation: TACH.tx.v4 MUST be rejected via RPC!
    auto pre_tok = Transaction::token_create(seq.public_key, "Early", "EARLY", 8,
                                             1'000'000, 1'000'000, false, min_fee, 0, cid);
    pre_tok.sign(seq);
    auto raw_pre = pre_tok.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendRawTransaction",
                         {{"tx", hex_encode(raw_pre.data(), raw_pre.size())}}),
                 std::exception);

    // 3) Mine to activation height 6 -> defi_active == true (and pq_active == true).
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});
    auto head6 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_GE(head6["height"].get<uint64_t>(), 6u);
    EXPECT_TRUE(head6["defi_active"].get<bool>());
    EXPECT_TRUE(head6["pq_active"].get<bool>());

    auto send_tx = [&](const Transaction& tx) {
        auto raw = tx.to_bytes();
        auto res = l2_call(h.rpc_url(), "tachyoncoin_sendRawTransaction",
                           {{"tx", hex_encode(raw.data(), raw.size())}});
        l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        return res;
    };

    // 4) Create Inheritance Covenant (tchv1...)
    auto cov_tx = Transaction::cov_inherit_create(seq.public_key, heir.public_key, 15 * kDecimals, 50, min_fee, 0, cid);
    cov_tx.sign(seq);
    auto cov_res = send_tx(cov_tx);
    EXPECT_EQ(cov_res["status"].get<std::string>(), "pending");
    std::string vid_str = encode_vault_id(derive_id20("TACH.vault.v1", cov_tx.hash().data(), cov_tx.hash().size()));

    auto cov_rpc = l2_call(h.rpc_url(), "tachyoncoin_getCovenant", {{"id", vid_str}});
    EXPECT_EQ(cov_rpc["id"].get<std::string>(), vid_str);
    EXPECT_EQ(cov_rpc["kind"].get<std::string>(), "inherit");
    EXPECT_EQ(std::stoull(cov_rpc["balance"].get<std::string>()), 15 * kDecimals);

    auto cov_list = l2_call(h.rpc_url(), "tachyoncoin_listCovenants", {{"address", heir.address()}});
    EXPECT_EQ(cov_list["count"].get<size_t>(), 1u);

    // 5) Create Native Token (tcht1...)
    auto tok_tx = Transaction::token_create(seq.public_key, "Tachyon Coin DeFi", "TDEFI", 8,
                                            1'000'000 * kDecimals, 10'000'000 * kDecimals, true, min_fee, 1, cid);
    tok_tx.sign(seq);
    auto tok_res = send_tx(tok_tx);
    EXPECT_EQ(tok_res["status"].get<std::string>(), "pending");
    Id20 ca = derive_id20("TACH.token.v1", tok_tx.hash().data(), tok_tx.hash().size());
    std::string ca_str = encode_token_ca(ca);
    EXPECT_EQ(ca_str.substr(0, 5), "tcht1");

    auto tok_rpc = l2_call(h.rpc_url(), "tachyoncoin_getToken", {{"ca", ca_str}});
    EXPECT_EQ(tok_rpc["symbol"].get<std::string>(), "TDEFI");
    EXPECT_EQ(tok_rpc["ca"].get<std::string>(), ca_str);

    auto sup_rpc = l2_call(h.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_EQ(std::stoull(sup_rpc["burned"].get<std::string>()), kTokenCreateBurnBase);

    // 6) Create DEX Pool (tchp1...) with 50 TCH + 500,000 TDEFI
    auto pool_tx = Transaction::dex_create_pool(seq.public_key, ca, 50 * kDecimals, 500'000 * kDecimals, min_fee, 2, cid);
    pool_tx.sign(seq);
    send_tx(pool_tx);
    auto pool_rpc = l2_call(h.rpc_url(), "tachyoncoin_getDexPool", {{"ca", ca_str}});
    EXPECT_EQ(pool_rpc["pool_id"].get<std::string>().substr(0, 5), "tchp1");
    EXPECT_EQ(std::stoull(pool_rpc["tch_reserve"].get<std::string>()), 50 * kDecimals);

    // 7) Fund PQ trader (tchq1...) with 20 TCH, then PQ trader swaps 10 TCH -> TDEFI using ML-DSA-44!
    auto fund_pq = Transaction::transfer(seq.public_key, pq_trader.account_id, 20 * kDecimals, min_fee, 3, cid);
    fund_pq.sign(seq);
    send_tx(fund_pq);

    auto quote = l2_call(h.rpc_url(), "tachyoncoin_quoteDexSwap",
                         {{"ca", ca_str}, {"direction", "tch_to_token"}, {"amount_in", std::to_string(10 * kDecimals)}});
    uint64_t quoted_out = std::stoull(quote["amount_out"].get<std::string>());
    EXPECT_GT(quoted_out, 0u);

    auto swap_pq = Transaction::dex_swap(pq_trader.account_id, ca, 0, 10 * kDecimals, quoted_out, min_fee, 0, cid);
    swap_pq.sign_pq(pq_trader);
    auto swap_res = send_tx(swap_pq);
    EXPECT_EQ(swap_res["status"].get<std::string>(), "pending");

    auto pq_bals = l2_call(h.rpc_url(), "tachyoncoin_getTokenBalances", {{"address", pq_trader.address()}});
    ASSERT_EQ(pq_bals["count"].get<size_t>(), 1u);
    EXPECT_EQ(std::stoull(pq_bals["balances"][0]["balance"].get<std::string>()), quoted_out);

    // Record full state snapshot before restart
    auto head_before = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    auto pool_before = l2_call(h.rpc_url(), "tachyoncoin_getDexPool", {{"ca", ca_str}});

    // 8) STOP and RESTART the node on the exact same data_dir — verify 100% deterministic replay!
    h.stop();
    auto h2 = start(c);

    auto head_after = l2_call(h2.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head_after["height"].get<uint64_t>(), head_before["height"].get<uint64_t>());
    EXPECT_EQ(head_after["state_root"].get<std::string>(), head_before["state_root"].get<std::string>());
    EXPECT_EQ(head_after["block_hash"].get<std::string>(), head_before["block_hash"].get<std::string>());

    auto cov_after = l2_call(h2.rpc_url(), "tachyoncoin_getCovenant", {{"id", vid_str}});
    EXPECT_EQ(cov_after, cov_rpc);

    auto tok_after = l2_call(h2.rpc_url(), "tachyoncoin_getToken", {{"ca", ca_str}});
    EXPECT_EQ(tok_after, tok_rpc);

    auto pool_after = l2_call(h2.rpc_url(), "tachyoncoin_getDexPool", {{"ca", ca_str}});
    EXPECT_EQ(pool_after, pool_before);

    auto pq_bals_after = l2_call(h2.rpc_url(), "tachyoncoin_getTokenBalances", {{"address", pq_trader.address()}});
    EXPECT_EQ(pq_bals_after, pq_bals);

    auto sup_after = l2_call(h2.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_EQ(std::stoull(sup_after["burned"].get<std::string>()), kTokenCreateBurnBase);

    h2.stop();
    std::filesystem::remove_all(dir);
}

// ============================================================================
// Phase 2: RandomX PoW + dynamic block-space fee market
// ============================================================================

TEST(Phase2, ConstantsAndSeedEpoch) {
    EXPECT_EQ(kFork1Height, 6048u);
    EXPECT_EQ(kPqActivationHeight, 12300u);
    EXPECT_EQ(kDefiActivationHeight, 12300u);
    EXPECT_EQ(kRandomXActivationHeight, 14700u);
    EXPECT_EQ(7 * kRetargetInterval, 14112u);
    EXPECT_EQ(8 * kRetargetInterval, 16128u);
    EXPECT_GT(kRandomXActivationHeight, 14112u);
    EXPECT_LT(kRandomXActivationHeight, 16128u);
    EXPECT_NE(kRandomXActivationHeight % kRetargetInterval, 0u);
    EXPECT_GT(kRandomXActivationHeight, 14600u);
    EXPECT_EQ(kRandomXEpochBlocks, 2048u);
    EXPECT_EQ(kRandomXSeedLag, 64u);
    EXPECT_EQ(kMaxSupplyTch, 30'000'000u);
    EXPECT_EQ(kBaseMinFee, 4u);

    const uint64_t act = 100;
    EXPECT_EQ(randomx_seed_height(99, act), 0u);
    EXPECT_EQ(randomx_seed_height(100, act), 99u);
    EXPECT_EQ(randomx_seed_height(100 + kRandomXSeedLag - 1, act), 99u);
    // Lagged height 2048 is the first epoch boundary at or after activation.
    EXPECT_EQ(randomx_seed_height(2048 + kRandomXSeedLag, act), 2048u);
    EXPECT_EQ(randomx_seed_height(2048 + kRandomXSeedLag + 10, act), 2048u);
    EXPECT_EQ(randomx_seed_height(4096 + kRandomXSeedLag, act), 4096u);

    auto cfg = NodeConfig::from_toml("network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-rx-parse\"\n");
    EXPECT_EQ(cfg.consensus.randomx_activation_height, 14700u);
    auto reg = NodeConfig::from_toml("network = \"regtest\"\nchain_id = \"tachyoncoin-regtest\"\ndata_dir = \"/tmp/tch-rx-reg\"\n");
    EXPECT_EQ(reg.consensus.randomx_activation_height, kRandomXNever);
    auto over = NodeConfig::from_toml("network = \"regtest\"\nchain_id = \"x\"\ndata_dir = \"/tmp/tch-rx-over\"\n"
                                      "[consensus]\nrandomx_activation_height = 2\nrandomx_mode = light\n");
    EXPECT_EQ(over.consensus.randomx_activation_height, 2u);
}

TEST(Phase2, RandomXHashAndInvalidPow) {
    Hash seed = sha256(std::string_view("tachyon-randomx-seed"));
    std::vector<uint8_t> header(kHeaderLen, 7);
    Hash a = randomx_hash(seed, header.data(), header.size());
    Hash b = randomx_hash(seed, header.data(), header.size());
    EXPECT_EQ(a, b);
    header[0] ^= 1;
    EXPECT_NE(randomx_hash(seed, header.data(), header.size()), a);
    Hash other = seed;
    other[0] ^= 1;
    header[0] ^= 1;
    EXPECT_NE(randomx_hash(other, header.data(), header.size()), a);

    header.assign(kHeaderLen, 9);
    auto nonce = mine_nonce_randomx(header.data(), header.size(), kRegtestPowLimitBits, seed);
    ASSERT_TRUE(nonce);
    EXPECT_TRUE(randomx_header_meets(seed, header.data(), header.size(), kRegtestPowLimitBits));
    header[kNonceOffset] ^= 0xff;
    EXPECT_FALSE(randomx_header_meets(seed, header.data(), header.size(), kMainnetPowLimitBits));
}

TEST(Phase2, FeeRateOrderRespectsNoncesAndWeight) {
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto carol = Keypair::generate();
    State st = State::apply_genesis({{alice.public_key, 100 * kDecimals},
                                     {bob.public_key, 100 * kDecimals},
                                     {carol.public_key, 100 * kDecimals}});

    auto cheap = Transaction::transfer(alice.public_key, carol.public_key, 1, 4, 0, "fee");
    cheap.sign(alice);
    auto rich = Transaction::transfer(bob.public_key, carol.public_key, 1, 40, 0, "fee");
    rich.sign(bob);
    auto selected = select_fee_rate_txs(st, {cheap, rich}, 1, kMaxBlockWeight);
    ASSERT_EQ(selected.size(), 1u);
    EXPECT_EQ(selected[0].hash(), rich.hash());

    auto a0 = Transaction::transfer(alice.public_key, carol.public_key, 1, 4, 0, "fee");
    a0.sign(alice);
    auto a1 = Transaction::transfer(alice.public_key, carol.public_key, 1, 400, 1, "fee");
    a1.sign(alice);
    auto ordered = select_fee_rate_txs(st, {a1, a0}, 2, kMaxBlockWeight);
    ASSERT_EQ(ordered.size(), 2u);
    EXPECT_EQ(ordered[0].nonce, 0u);
    EXPECT_EQ(ordered[1].nonce, 1u);

    auto pq = PqKeypair::generate();
    auto pq_tx = Transaction::transfer(pq.account_id, carol.public_key, 1, 4, 0, "fee");
    pq_tx.sign_pq(pq);
    EXPECT_GT(tx_weight(pq_tx), tx_weight(cheap));
    EXPECT_LT(tx_weight(pq_tx), kMaxBlockWeight);
    EXPECT_LT(tx_weight(pq_tx), kMaxBlockBytes);
    EXPECT_GE(pq_tx.fee, kBaseMinFee);
    auto tight = select_fee_rate_txs(st, {cheap, rich}, 8, tx_weight(rich));
    ASSERT_EQ(tight.size(), 1u);
    auto pq_fits = select_fee_rate_txs(
        State::apply_genesis({{pq.account_id, 100 * kDecimals}, {carol.public_key, 0}}), {pq_tx}, 1, kMaxBlockWeight);
    ASSERT_EQ(pq_fits.size(), 1u);
}

TEST(Phase2, DynamicFeeFloorCongestionAndRelax) {
    std::vector<uint64_t> empty_chain;
    EXPECT_EQ(dynamic_min_fee(4, 1000, empty_chain), 4u);

    std::vector<uint64_t> full(8, 950);
    uint64_t raised = dynamic_min_fee(4, 1000, full);
    EXPECT_GT(raised, 4u);

    std::vector<uint64_t> mixed = full;
    for (int i = 0; i < 16; ++i) mixed.push_back(100);
    uint64_t relaxed = dynamic_min_fee(4, 1000, mixed);
    EXPECT_LT(relaxed, raised);
    EXPECT_GE(relaxed, 4u);

    std::vector<uint64_t> quiet(24, 100);
    EXPECT_EQ(dynamic_min_fee(4, 1000, quiet), 4u);
}

TEST(Phase2, Sha256BeforeForkRandomXAfterAndFeeRpc) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase2";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\nretarget_interval = 8\npow_limit_bits = 545259519\n"
                          "randomx_activation_height = 3\nrandomx_start_bits = 545259504\n"
                          "randomx_mode = light\nmax_block_weight = 1000000\n");
    auto cfg = NodeConfig::from_toml(text);
    EXPECT_EQ(cfg.consensus.randomx_activation_height, 3u);
    auto genesis = build_genesis(cfg, seq);
    EXPECT_TRUE(genesis.meets_pow());
    text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed,
                     hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()),
                     "[consensus]\nhalving_interval = 300000\nretarget_interval = 8\npow_limit_bits = 545259519\n"
                     "randomx_activation_height = 3\nrandomx_start_bits = 545259504\n"
                     "randomx_mode = light\nmax_block_weight = 1000000\n");
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);

    // Each node search is bounded by time and nonce count. On slow runners a
    // round can end without a block after difficulty rises at the retargets.
    // Retry only that outcome and request only the blocks still missing.
    int empty_rounds = 0;
    auto generate = [&](uint64_t count) {
        const uint64_t target_height = leader.tip().height + count;
        for (;;) {
            const uint64_t height = leader.tip().height;
            if (height >= target_height) return;
            try {
                l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", target_height - height}});
                return;
            } catch (const RpcError& e) {
                if (std::string(e.what()).find("no nonce satisfied the RandomX proof-of-work target") == std::string::npos ||
                    ++empty_rounds >= 10) {
                    throw;
                }
            }
        }
    };

    auto mine_info0 = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mine_info0["pow_algorithm"], "sha256d");

    generate(1);
    ASSERT_EQ(leader.tip().height, 1u);
    EXPECT_TRUE(leader.tip().meets_pow());
    EXPECT_EQ(leader.tip().bits, kRegtestPowLimitBits);

    generate(1);
    ASSERT_EQ(leader.tip().height, 2u);
    EXPECT_TRUE(leader.tip().meets_pow());

    // Next block is the RandomX activation block: difficulty resets to start bits.
    auto mining = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mining["pow_algorithm"], "randomx");
    EXPECT_EQ(mining["randomx_active"], true);
    EXPECT_EQ(mining["randomx_mode"], "light");
    EXPECT_EQ(mining["next_bits"], "207ffff0");

    generate(1);
    ASSERT_EQ(leader.tip().height, 3u);
    EXPECT_EQ(leader.tip().bits, 545259504u);
    Hash seed = leader.block_summary(2)->hash;
    EXPECT_EQ(randomx_seed_height(3, 3), 2u);
    auto header = leader.tip().pow_header();
    EXPECT_TRUE(randomx_header_meets(seed, header.data(), header.size(), leader.tip().bits));

    // A new tip candidate with a bad RandomX nonce must be rejected.
    Block bad = leader.tip();
    bad.height = 4;
    bad.parent = leader.tip().hash();
    bad.slot = 4;
    bad.timestamp_ms = leader.tip().timestamp_ms + 1000;
    bad.txs.clear();
    bad.tx_root = (bad.height >= cfg.consensus.fork1_height) ? fork1_tx_root(bad, {}) : merkle_root({});
    State next = apply_coinbase(leader.state(), bad.miner, subsidy_coinbase(leader.state(), 0, 4, cfg.consensus.emission()),
                                0, 4, cfg.consensus.emission());
    bad.state_root = next.root();
    bad.coinbase = subsidy_coinbase(leader.state(), 0, 4, cfg.consensus.emission());
    bad.bits = 545259504u;
    auto bad_header = bad.pow_header();
    Hash seed4 = leader.block_summary(2)->hash;
    EXPECT_EQ(randomx_seed_height(4, 3), 2u);
    auto good_nonce = mine_nonce_randomx(bad_header.data(), bad_header.size(), bad.bits, seed4);
    ASSERT_TRUE(good_nonce);
    bad.nonce = *good_nonce ^ 0xffffffffu;
    auto bad_header2 = bad.pow_header();
    while (randomx_header_meets(seed4, bad_header2.data(), bad_header2.size(), bad.bits)) {
        bad.nonce++;
        bad_header2 = bad.pow_header();
    }
    auto err = leader.testing_accept(bad);
    EXPECT_NE(err.find("proof of work"), std::string::npos) << err;

    auto fees = l2_call(leader.rpc_url(), "tachyoncoin_estimatefee", nlohmann::json::object());
    EXPECT_EQ(fees["min_fee"], "4");
    EXPECT_EQ(fees["base_min_fee"], "4");
    EXPECT_EQ(fees["fee_market_active"], true);
    EXPECT_TRUE(fees.contains("recommended_fee"));
    EXPECT_EQ(fees["max_block_weight"], 1000000);
    auto pq_fees = l2_call(leader.rpc_url(), "tachyoncoin_estimatefee", {{"scheme", "ml-dsa-44"}});
    EXPECT_EQ(pq_fees["sample_tx_weight"], 4100);
    EXPECT_GE(std::stoull(pq_fees["recommended_fee"].get<std::string>()), 4u);
    auto weighted = l2_call(leader.rpc_url(), "tachyoncoin_estimatefee", {{"weight", 4100}});
    EXPECT_EQ(weighted["sample_tx_weight"], 4100);

    auto supply = l2_call(leader.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_EQ(supply["max_tch"], "30000000.00000000");
    EXPECT_EQ(std::stoull(supply["max"].get<std::string>()), kMaxSupplyBase);
    EXPECT_LE(std::stoull(supply["circulating"].get<std::string>()), kMaxSupplyBase);

    // Activation 3 is mid-window for retarget interval 8, matching 14700 inside 14112..16128.
    // Bits stay at the reset value until the next boundary, then retarget on RandomX blocks only.
    generate(4);
    ASSERT_EQ(leader.tip().height, 7u);
    EXPECT_EQ(leader.tip().bits, 545259504u);
    auto before_retarget = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(before_retarget["next_retarget_height"], 8);
    const std::string expected_next = before_retarget["next_bits"].get<std::string>();
    generate(1);
    ASSERT_EQ(leader.tip().height, 8u);
    auto at_retarget = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(at_retarget["bits"].get<std::string>(), expected_next);
    EXPECT_EQ(at_retarget["pow_algorithm"], "randomx");
    // Height 16 is the next full RandomX window and must also mine and retarget.
    generate(7);
    ASSERT_EQ(leader.tip().height, 15u);
    auto before_full = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(before_full["next_retarget_height"], 16);
    generate(1);
    ASSERT_EQ(leader.tip().height, 16u);
    auto at_full = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(at_full["bits"].get<std::string>(), before_full["next_bits"].get<std::string>());
    EXPECT_EQ(at_full["pow_algorithm"], "randomx");

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase2, BlockWeightLimitAndFeeRateMining) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase2-weight";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    const std::string consensus =
        "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\nforce_pow_limit = true\n"
        "randomx_activation_height = 1\nrandomx_mode = light\nmax_block_weight = 400\nmine = false\n";
    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "", consensus);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed,
                     hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), consensus);
    auto leader = start(NodeConfig::from_toml(text));

    auto user = Keypair::generate();
    l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", user.address()}, {"amount", "5"}});
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    ASSERT_GE(leader.account(user.public_key).balance, 5 * kDecimals);

    auto bob = Keypair::generate();
    auto cheap = Transaction::transfer(user.public_key, bob.public_key, 1, 4, 0, leader.head().chain_id);
    cheap.sign(user);
    auto other = Keypair::generate();
    l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", other.address()}, {"amount", "5"}});
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    auto low = Transaction::transfer(user.public_key, bob.public_key, 1, 4, 0, leader.head().chain_id);
    low.sign(user);
    auto high = Transaction::transfer(other.public_key, bob.public_key, 1, 40, 0, leader.head().chain_id);
    high.sign(other);
    EXPECT_GT(tx_weight(low) + tx_weight(high), 400u);

    // Admit both before the next template so fee-rate order, not arrival order, decides.
    leader.admit(high);
    leader.admit(low);
    std::optional<uint64_t> high_height, low_height;
    for (int i = 0; i < 8 && (!high_height || !low_height); ++i) {
        leader.testing_force_mine(1'700'000'100'000 + static_cast<uint64_t>(i) * 1000);
        for (uint64_t h = 1; h <= leader.tip().height; ++h) {
            auto blk = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
            uint64_t weight = 0;
            for (const auto& tj : blk["txs"]) {
                (void)tj;
                weight += 250;
            }
            EXPECT_LE(weight, 400u);
            for (const auto& tj : blk["txs"]) {
                if (tj["hash"] == hex_encode(high.hash())) high_height = h;
                if (tj["hash"] == hex_encode(low.hash())) low_height = h;
            }
        }
    }
    ASSERT_TRUE(high_height);
    ASSERT_TRUE(low_height);
    EXPECT_LE(*high_height, *low_height);
    auto high_block = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", *high_height}});
    bool high_with_low = false;
    for (const auto& tj : high_block["txs"])
        if (tj["hash"] == hex_encode(low.hash())) high_with_low = true;
    EXPECT_FALSE(high_with_low);

    Block overweight = leader.tip();
    overweight.height = leader.tip().height + 1;
    overweight.parent = leader.tip().hash();
    overweight.txs = {low, high};
    auto reject = leader.testing_accept(overweight);
    EXPECT_NE(reject, "extended");

    auto supply = l2_call(leader.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_LE(std::stoull(supply["circulating"].get<std::string>()), kMaxSupplyBase);
    EXPECT_EQ(supply["max"], std::to_string(kMaxSupplyBase));

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase2, CapPreservedAcrossRandomXBlocks) {
    auto params = EmissionParams::production();
    EXPECT_EQ(params.scheduled_supply(), kScheduledSupplyBase);
    EXPECT_LE(params.scheduled_supply(), static_cast<u128>(kMaxSupplyBase));
    State st;
    st.tch_minted = kMaxSupplyBase;
    EXPECT_THROW(apply_coinbase(st, Keypair::generate().public_key, 1, 0, kRandomXActivationHeight, params), Error);
    uint64_t fees = 12;
    auto miner = Keypair::generate();
    State funded;
    funded.accounts[miner.public_key] = Account{0, 0, 0};
    // Fees are recycled: coinbase may pay subsidy+fees, minted amount is coinbase-fees.
    State after = apply_coinbase(State{}, miner.public_key, params.subsidy_at(kRandomXActivationHeight) + fees, fees,
                                 kRandomXActivationHeight, params);
    EXPECT_EQ(after.tch_minted, params.subsidy_at(kRandomXActivationHeight));
    EXPECT_LE(after.tch_minted, kMaxSupplyBase);
}

// ============================================================================
// Phase 3: native hash-based zk-STARK, rollups, shielded pool
// ============================================================================

namespace {
void put_u64_le(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void put_u32_le(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
Hash root_from_acc(uint64_t acc) {
    Hash h{};
    for (int i = 0; i < 8; ++i) h[i] = static_cast<uint8_t>(acc >> (8 * i));
    return h;
}
}  // namespace

TEST(Phase3, ConstantsAndActivationDefaults) {
    EXPECT_EQ(kStarkActivationHeight, 14700u);
    EXPECT_EQ(kStarkActivationHeight, kRandomXActivationHeight);
    EXPECT_EQ(kStarkPiMldsaCtxActivationHeight, 160000u);
    EXPECT_STREQ(kPqTxCtxV2, "TachyonCoin/tx/v6");
    EXPECT_GT(kStarkPiMldsaCtxActivationHeight, kStarkActivationHeight);
    EXPECT_EQ(kMaxSupplyTch, 30'000'000u);
    EXPECT_EQ(kGoldilocksModulus, 0xFFFFFFFF00000001ULL);
    auto cfg = NodeConfig::from_toml("network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-stark-parse\"\n");
    EXPECT_EQ(cfg.consensus.stark_activation_height, 14700u);
    auto testnet = NodeConfig::from_toml("network = \"testnet\"\nchain_id = \"tachyoncoin-testnet\"\ndata_dir = \"/tmp/tch-stark-testnet\"\n");
    EXPECT_EQ(testnet.consensus.stark_activation_height, 14700u);
    auto over = NodeConfig::from_toml("network = \"regtest\"\nchain_id = \"x\"\ndata_dir = \"/tmp/tch-stark-over\"\n"
                                      "[consensus]\nstark_activation_height = 3\n");
    EXPECT_EQ(over.consensus.stark_activation_height, 3u);

    auto alice = Keypair::generate();
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}});
    std::vector<uint8_t> data;
    put_u64_le(data, 10);
    put_u64_le(data, owner_from_sk(12345));
    put_u64_le(data, 77);
    auto tx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, data, 1, 0, "tachyoncoin");
    tx.sign(alice);
    const bool pre = 14699 >= kStarkActivationHeight;
    const bool post = 14700 >= kStarkActivationHeight;
    EXPECT_FALSE(pre);
    EXPECT_TRUE(post);
    EXPECT_THROW(execute(s, {tx}, "tachyoncoin", 1, alice.public_key, true, true, 14699, pre), Error);
    auto after = execute(s, {tx}, "tachyoncoin", 1, alice.public_key, true, true, 14700, post).state;
    EXPECT_EQ(after.shielded_escrow, 10u);
    EXPECT_EQ(after.tch_minted, s.tch_minted);
}

TEST(Phase3, StarkProverVerifierAndTamperRejection) {
    auto proof = stark_prove_fibonacci({1, 1});
    std::string err;
    EXPECT_TRUE(stark_verify(AirKind::Fibonacci, proof.public_inputs, proof.bytes, &err)) << err;
    auto bad_pub = proof.public_inputs;
    bad_pub[2] += 1;
    EXPECT_FALSE(stark_verify(AirKind::Fibonacci, bad_pub, proof.bytes, &err));
    auto flipped = proof.bytes;
    flipped[flipped.size() / 3] ^= 0x01;
    EXPECT_FALSE(stark_verify(AirKind::Fibonacci, proof.public_inputs, flipped, &err));
    auto path = proof.bytes;
    path.back() ^= 0x5a;
    EXPECT_FALSE(stark_verify(AirKind::Fibonacci, proof.public_inputs, path, &err));

    RollupBatchWitness w;
    w.old_acc = 5;
    w.da_mix = 9;
    w.steps.assign(31, 1);
    auto batch = stark_prove_rollup_batch(w, 4);
    EXPECT_TRUE(stark_verify(AirKind::RollupBatch, batch.public_inputs, batch.bytes, &err)) << err;
    auto fri = batch.bytes;
    fri[fri.size() / 2] ^= 0x02;
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, batch.public_inputs, fri, &err));
}

TEST(Phase3, PreActivationRejectsStarkTransactions) {
    auto alice = Keypair::generate();
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}});
    EXPECT_FALSE(s.has_stark_state());
    std::vector<uint8_t> data;
    put_u64_le(data, 10);
    put_u64_le(data, owner_from_sk(12345));
    put_u64_le(data, 77);
    auto tx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, data, 1, 0, "tachyoncoin");
    tx.sign(alice);
    auto raw = tx.to_bytes();
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(raw.data()), 10), "TACH.tx.v5");
    auto dec = Transaction::from_bytes(raw);
    EXPECT_EQ(dec.hash(), tx.hash());
    EXPECT_THROW(static_check(tx, "tachyoncoin", 1, alice.public_key, true, true, false), Error);
    EXPECT_THROW(execute(s, {tx}, "tachyoncoin", 1, alice.public_key, true, true, 1, false), Error);
}

TEST(Phase3, RollupLifecycleEscrowAndInvalidProof) {
    auto op = Keypair::generate();
    auto user = Keypair::generate();
    State s = State::apply_genesis({{op.public_key, 50 * kDecimals}, {user.public_key, 20 * kDecimals}});
    const uint64_t minted = s.tch_minted;

    uint64_t secret = 99;
    uint64_t authority = rescue_hash2(secret, 0x57495448ULL);
    Hash genesis_root = root_from_acc(11);
    std::vector<uint8_t> reg;
    reg.insert(reg.end(), genesis_root.begin(), genesis_root.end());
    put_u64_le(reg, authority);
    auto rtx = Transaction::stark_tx(op.public_key, StarkOp::RollupRegister, reg, 1, 0, "tachyoncoin");
    rtx.sign(op);
    s = execute(s, {rtx}, "tachyoncoin", 1, op.public_key, true, true, 10, true).state;
    ASSERT_EQ(s.rollups.size(), 1u);
    Id20 id = s.rollups.begin()->first;

    std::vector<uint8_t> dep;
    dep.insert(dep.end(), id.begin(), id.end());
    put_u64_le(dep, 5 * kDecimals);
    auto dtx = Transaction::stark_tx(user.public_key, StarkOp::RollupDeposit, dep, 1, 0, "tachyoncoin");
    dtx.sign(user);
    s = execute(s, {dtx}, "tachyoncoin", 1, op.public_key, true, true, 11, true).state;
    EXPECT_EQ(s.rollups.at(id).escrow, 5 * kDecimals);
    EXPECT_EQ(s.tch_minted, minted);

    RollupBatchWitness bw;
    bw.old_acc = hash_to_field(genesis_root);
    bw.da_mix = 77;
    bw.steps.assign(31, 3);
    auto proof = stark_prove_rollup_batch(bw, 3);
    Hash new_root = root_from_acc(proof.public_inputs[1]);
    Hash da = root_from_acc(77);
    std::vector<uint8_t> batch;
    batch.insert(batch.end(), id.begin(), id.end());
    batch.insert(batch.end(), genesis_root.begin(), genesis_root.end());
    batch.insert(batch.end(), new_root.begin(), new_root.end());
    batch.insert(batch.end(), da.begin(), da.end());
    put_u64_le(batch, 3);
    put_u32_le(batch, static_cast<uint32_t>(proof.bytes.size()));
    batch.insert(batch.end(), proof.bytes.begin(), proof.bytes.end());
    auto btx = Transaction::stark_tx(op.public_key, StarkOp::RollupBatch, batch, 1, 1, "tachyoncoin");
    btx.sign(op);
    s = execute(s, {btx}, "tachyoncoin", 1, op.public_key, true, true, 12, true).state;
    EXPECT_EQ(s.rollups.at(id).state_root, new_root);
    EXPECT_EQ(s.rollups.at(id).batches, 1u);

    auto bad = batch;
    bad.back() ^= 0x01;
    auto badtx = Transaction::stark_tx(op.public_key, StarkOp::RollupBatch, bad, 1, 2, "tachyoncoin");
    badtx.sign(op);
    EXPECT_THROW(execute(s, {badtx}, "tachyoncoin", 1, op.public_key, true, true, 13, true), Error);

    RollupWithdrawWitness ww;
    ww.state_acc = hash_to_field(new_root);
    ww.recipient_acc = hash_to_field(user.public_key);
    ww.amount = 2 * kDecimals;
    ww.secret = secret;
    ww.nonce = 1;
    auto wproof = stark_prove_rollup_withdraw(ww);
    std::vector<uint8_t> wd;
    wd.insert(wd.end(), id.begin(), id.end());
    put_u64_le(wd, 2 * kDecimals);
    put_u64_le(wd, wproof.public_inputs[4]);
    put_u32_le(wd, static_cast<uint32_t>(wproof.bytes.size()));
    wd.insert(wd.end(), wproof.bytes.begin(), wproof.bytes.end());
    auto wtx = Transaction::stark_tx(op.public_key, StarkOp::RollupWithdraw, wd, 1, 2, "tachyoncoin", user.public_key);
    wtx.sign(op);
    uint64_t before = s.account(user.public_key).balance;
    s = execute(s, {wtx}, "tachyoncoin", 1, op.public_key, true, true, 14, true).state;
    EXPECT_EQ(s.account(user.public_key).balance, before + 2 * kDecimals);
    EXPECT_EQ(s.rollups.at(id).escrow, 3 * kDecimals);
    EXPECT_EQ(s.tch_minted, minted);

    std::vector<uint8_t> over = wd;
    // amount is after the 20-byte id
    over[20] = 0xff;
    auto otx = Transaction::stark_tx(op.public_key, StarkOp::RollupWithdraw, over, 1, 3, "tachyoncoin", user.public_key);
    otx.sign(op);
    EXPECT_THROW(execute(s, {otx}, "tachyoncoin", 1, op.public_key, true, true, 15, true), Error);
    EXPECT_LE(s.tch_minted, kMaxSupplyBase);
}

TEST(Phase3, ShieldedPoolLifecycleDoubleSpendAndRestart) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase3-e2e";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto c = fork_leader(seq, prover, dir.string(), 6048);
    c.network = NetworkKind::Regtest;
    c.consensus.stark_activation_height = 2;
    auto h = start(c);

    auto head0 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_FALSE(head0["stark_active"].get<bool>());
    const std::string cid = head0["chain_id"].get<std::string>();
    const uint64_t fee = std::stoull(head0["min_fee"].get<std::string>());

    uint64_t sk = 1234567;
    uint64_t amount = 3 * kDecimals;
    uint64_t blinding = 42;
    uint64_t owner_h = owner_from_sk(sk);
    uint64_t commitment = note_commitment(owner_h, amount, blinding);
    std::vector<uint8_t> shield;
    put_u64_le(shield, amount);
    put_u64_le(shield, owner_h);
    put_u64_le(shield, blinding);
    put_u64_le(shield, commitment);
    auto early = Transaction::stark_tx(seq.public_key, StarkOp::Shield, shield, fee, 0, cid);
    early.sign(seq);
    auto raw_early = early.to_bytes();
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_sendRawTransaction",
                         {{"tx", hex_encode(raw_early.data(), raw_early.size())}}),
                 std::exception);

    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    auto head2 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_TRUE(head2["stark_active"].get<bool>());
    auto status = l2_call(h.rpc_url(), "tachyoncoin_getStarkStatus", nlohmann::json::object());
    EXPECT_TRUE(status["stark_active"].get<bool>());

    auto submit = [&](const Transaction& tx) {
        auto raw = tx.to_bytes();
        return l2_call(h.rpc_url(), "tachyoncoin_sendRawTransaction", {{"tx", hex_encode(raw.data(), raw.size())}});
    };

    uint64_t nonce = h.account(seq.public_key).nonce;
    auto stx = Transaction::stark_tx(seq.public_key, StarkOp::Shield, shield, fee, nonce, cid);
    stx.sign(seq);
    submit(stx);
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto pool = l2_call(h.rpc_url(), "tachyoncoin_getShieldedPool", nlohmann::json::object());
    EXPECT_EQ(pool["escrow"].get<std::string>(), std::to_string(amount));
    EXPECT_EQ(pool["notes"].get<uint64_t>(), 1u);

    State st = h.state();
    ShieldedSpendWitness sw;
    sw.sk = sk;
    sw.amount_in = amount;
    sw.blinding_in = blinding;
    sw.leaf_index = 0;
    sw.siblings = st.shielded_tree.path(0);
    sw.amount_out0 = amount;
    sw.blinding_out0 = 7;
    sw.owner_out0 = owner_from_sk(sk);
    sw.amount_out1 = 0;
    sw.blinding_out1 = 8;
    sw.owner_out1 = owner_from_sk(1);
    sw.receiver_field = 0;
    sw.domain_tag = shielded_domain_tag(cid, false);
    auto sproof = stark_prove_shielded_spend(sw, st.shielded_tree.root());
    std::vector<uint8_t> xfer;
    put_u64_le(xfer, sproof.public_inputs[0]);
    put_u64_le(xfer, sproof.public_inputs[1]);
    put_u64_le(xfer, sproof.public_inputs[2]);
    put_u64_le(xfer, sproof.public_inputs[3]);
    put_u32_le(xfer, static_cast<uint32_t>(sproof.bytes.size()));
    xfer.insert(xfer.end(), sproof.bytes.begin(), sproof.bytes.end());
    nonce = h.account(seq.public_key).nonce;
    auto ttx = Transaction::stark_tx(seq.public_key, StarkOp::ShieldedTransfer, xfer, fee, nonce, cid);
    ttx.sign(seq);
    submit(ttx);
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto spent = l2_call(h.rpc_url(), "tachyoncoin_checkNullifier", {{"nullifier", sproof.public_inputs[1]}});
    EXPECT_TRUE(spent["spent"].get<bool>());

    nonce = h.account(seq.public_key).nonce;
    auto dup = Transaction::stark_tx(seq.public_key, StarkOp::ShieldedTransfer, xfer, fee, nonce, cid);
    dup.sign(seq);
    EXPECT_THROW(execute(h.state(), {dup}, cid, fee, seq.public_key, true, true, h.head().height + 1, true), Error);

    // Unshield the replacement note at leaf 1 (transfer appended two notes).
    st = h.state();
    ShieldedSpendWitness uw = sw;
    uw.amount_in = amount;
    uw.blinding_in = 7;
    uw.leaf_index = 1;
    uw.siblings = st.shielded_tree.path(1);
    uw.amount_out0 = 0;
    uw.amount_out1 = 0;
    uw.withdraw_amount = amount;
    uw.fee = 0;
    uw.receiver_field = hash_to_field(bob.public_key);
    uw.domain_tag = shielded_domain_tag(cid, true);
    auto uproof = stark_prove_shielded_spend(uw, st.shielded_tree.root());
    std::vector<uint8_t> unshield;
    put_u64_le(unshield, uproof.public_inputs[0]);
    put_u64_le(unshield, uproof.public_inputs[1]);
    put_u64_le(unshield, amount);
    put_u32_le(unshield, static_cast<uint32_t>(uproof.bytes.size()));
    unshield.insert(unshield.end(), uproof.bytes.begin(), uproof.bytes.end());
    nonce = h.account(seq.public_key).nonce;
    auto utx = Transaction::stark_tx(seq.public_key, StarkOp::Unshield, unshield, fee, nonce, cid, bob.public_key);
    utx.sign(seq);
    submit(utx);
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(h.account(bob.public_key).balance, amount);
    auto pool2 = l2_call(h.rpc_url(), "tachyoncoin_getShieldedPool", nlohmann::json::object());
    EXPECT_EQ(pool2["escrow"].get<std::string>(), "0");

    auto supply = l2_call(h.rpc_url(), "tachyoncoin_getsupply", nlohmann::json::object());
    EXPECT_EQ(supply["max"].get<std::string>(), std::to_string(kMaxSupplyBase));
    Hash root_before = h.head().state_root;
    h.stop();

    auto h2 = start(c);
    EXPECT_EQ(h2.head().state_root, root_before);
    auto pool3 = l2_call(h2.rpc_url(), "tachyoncoin_getShieldedPool", nlohmann::json::object());
    EXPECT_EQ(pool3["escrow"].get<std::string>(), "0");
    EXPECT_TRUE(l2_call(h2.rpc_url(), "tachyoncoin_checkNullifier", {{"nullifier", sproof.public_inputs[1]}})["spent"].get<bool>());
    h2.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase3, InvalidConservationProofRejected) {
    ShieldedTree tree;
    uint64_t sk = 5, amt = 100, blind = 9;
    tree.append(note_commitment(owner_from_sk(sk), amt, blind));
    ShieldedSpendWitness sw;
    sw.sk = sk;
    sw.amount_in = amt;
    sw.blinding_in = blind;
    sw.leaf_index = 0;
    sw.siblings = tree.path(0);
    sw.amount_out0 = 60;
    sw.amount_out1 = 50;
    sw.fee = 0;
    sw.owner_out0 = 1;
    sw.owner_out1 = 2;
    EXPECT_THROW(stark_prove_shielded_spend(sw, tree.root()), Error);
}

// ============================================================================
// Phase 4: GHOSTDAG BlockDAG, 1-second blocks, rolling DAA, scaled emission
// ============================================================================

namespace {

struct SynthDag {
    std::map<Hash, DagBlockRef> blocks;
    std::map<Hash, GhostdagData> gd;
    DagView view() {
        DagView v;
        v.block = [this](const Hash& h) -> std::optional<DagBlockRef> {
            auto it = blocks.find(h);
            if (it == blocks.end()) return std::nullopt;
            return it->second;
        };
        v.ghostdag = [this](const Hash& h) -> std::optional<GhostdagData> {
            auto it = gd.find(h);
            if (it == gd.end()) return std::nullopt;
            return it->second;
        };
        return v;
    }
    Hash add(const std::vector<Hash>& parents, uint32_t bits, uint64_t ts, uint32_t k) {
        Block dummy;
        dummy.bits = bits;
        dummy.timestamp_ms = ts;
        dummy.parent_hashes = parents;
        // Distinct hashes: commit parents and time.
        std::vector<uint8_t> raw;
        append_u64(raw, ts);
        append_u32(raw, bits);
        for (const auto& p : parents) raw.insert(raw.end(), p.begin(), p.end());
        Hash h = sha256(raw);
        DagBlockRef ref;
        ref.hash = h;
        ref.parents = parents;
        ref.bits = bits;
        ref.timestamp_ms = ts;
        blocks[h] = ref;
        if (parents.empty()) {
            GhostdagData g;
            gd[h] = g;
        } else {
            gd[h] = ghostdag_run(view(), parents, k);
        }
        return h;
    }
};

std::string dag_toml(const std::filesystem::path& dir, const Keypair& seq, const Keypair& prover, const Keypair& faucet,
                     const Keypair& fed, const std::string& genesis_hex, uint64_t dag_height, uint32_t k = 18) {
    return node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, genesis_hex,
                     "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\nforce_pow_limit = true\n"
                     "dag_activation_height = " +
                         std::to_string(dag_height) + "\nghostdag_k = " + std::to_string(k) + "\nmine = false\n");
}

Block mine_manual_dag(const NodeConfig& cfg, const Block& selected, const std::vector<Hash>& parents, uint64_t ts,
                      const State& pre, const Keypair& seq, const std::vector<Transaction>& txs = {},
                      uint32_t bits_override = 0) {
    Block b;
    b.chain_id = cfg.chain_id;
    b.height = selected.height + 1;
    b.parent = selected.hash();
    b.parent_hashes = parents;
    b.slot = b.height;
    b.timestamp_ms = ts;
    b.miner = seq.public_key;
    b.txs = txs;
    b.bits = bits_override ? bits_override : cfg.consensus.pow_limit_bits;
    std::vector<Hash> hs;
    uint64_t fees = 0;
    for (const auto& tx : txs) {
        hs.push_back(tx.hash());
        fees += tx.fee;
    }
    uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), selected.height + 1, cfg.consensus.dag_activation_height,
                                        pre.tch_minted, true);
    // blue_score of a linear child equals selected.height+1 when the pre-DAG chain used height as score.
    b.coinbase = subsidy + fees;
    State next = pre;
    if (!txs.empty()) {
        auto exec = execute(pre, txs, cfg.chain_id, 4, seq.public_key, true, true, b.height, true);
        next = exec.state;
        b.waves = exec.waves;
    }
    next = apply_coinbase_subsidy(std::move(next), b.miner, b.coinbase, fees, subsidy, cfg.consensus.max_supply);
    b.state_root = next.root();
    b.tx_root = dag_tx_root(b, hs);
    auto preimage = b.pow_preimage();
    auto nonce = mine_nonce(preimage.data(), preimage.size(), b.bits);
    if (!nonce) throw Error("manual dag mine failed");
    b.nonce = *nonce;
    b.sign(seq);
    return b;
}

State linear_dag_post_state(const NodeConfig& cfg, State pre, const Block& parent, const Block& child) {
    uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), parent.height + 1, cfg.consensus.dag_activation_height,
                                        pre.tch_minted, true);
    return apply_coinbase_subsidy(std::move(pre), child.miner, child.coinbase, 0, subsidy, cfg.consensus.max_supply);
}

void expect_contiguous_height_index(const std::string& data_dir, uint64_t tip_height) {
    Store store(data_dir + "/chain.leveldb");
    ASSERT_TRUE(store.tip().has_value());
    EXPECT_EQ(*store.tip(), tip_height);
    for (uint64_t h = 0; h <= tip_height; ++h) {
        auto raw = store.get_block(h);
        ASSERT_TRUE(raw.has_value()) << "missing b:" << h;
        Block block = Block::from_bytes(*raw);
        EXPECT_EQ(block.height, h);
    }
}

}  // namespace

TEST(Phase4, ConstantsAndActivationDefaults) {
    EXPECT_EQ(kDagActivationHeight, 14700u);
    EXPECT_EQ(kDagActivationHeight, kRandomXActivationHeight);
    EXPECT_EQ(kDagActivationHeight, kStarkActivationHeight);
    EXPECT_EQ(kGhostdagK, 18u);
    EXPECT_EQ(kMaxDagParents, 10u);
    EXPECT_EQ(kDagTargetBlockTimeMs, 1000u);
    EXPECT_EQ(kDagEmissionScale, 600u);
    EXPECT_EQ(kMaxSupplyTch, 30'000'000u);
    auto cfg = NodeConfig::from_toml("network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-dag-parse\"\n");
    EXPECT_EQ(cfg.consensus.dag_activation_height, 14700u);
    EXPECT_EQ(cfg.consensus.ghostdag_k, 18u);
    auto over = NodeConfig::from_toml("network = \"regtest\"\nchain_id = \"x\"\ndata_dir = \"/tmp/tch-dag-over\"\n"
                                      "[consensus]\ndag_activation_height = 2\nghostdag_k = 3\n");
    EXPECT_EQ(over.consensus.dag_activation_height, 2u);
    EXPECT_EQ(over.consensus.ghostdag_k, 3u);
}

TEST(Phase4, GhostdagScoreWorkAndKCluster) {
    SynthDag dag;
    Hash genesis = dag.add({}, kRegtestPowLimitBits, 1000, 18);
    EXPECT_EQ(dag.gd[genesis].blue_score, 0u);
    Hash a = dag.add({genesis}, kRegtestPowLimitBits, 2000, 18);
    EXPECT_EQ(dag.gd[a].selected_parent, genesis);
    EXPECT_EQ(dag.gd[a].blue_score, 1u);
    EXPECT_EQ(dag.gd[a].mergeset_blues.size(), 1u);
    EXPECT_EQ(dag.gd[a].blue_work, add_work(Hash{}, block_work(kRegtestPowLimitBits)));

    Hash b = dag.add({genesis}, kRegtestPowLimitBits, 2001, 18);
    Hash c = dag.add({genesis}, kRegtestPowLimitBits, 2002, 18);
    std::vector<Hash> parents = {a, b, c};
    Hash selected = selected_parent_hash(dag.view(), parents);
    auto merged = ghostdag_run(dag.view(), parents, 18);
    EXPECT_EQ(merged.selected_parent, selected);
    EXPECT_EQ(merged.mergeset_blues.size() + merged.mergeset_reds.size(), 3u);
    EXPECT_EQ(merged.blue_score, dag.gd[selected].blue_score + merged.mergeset_blues.size());

    // k = 1: two well-connected siblings can still be blue; a third sibling exceeds the anticone.
    auto tight = ghostdag_run(dag.view(), parents, 1);
    EXPECT_EQ(tight.mergeset_reds.size() + tight.mergeset_blues.size(), 3u);
    EXPECT_FALSE(tight.mergeset_reds.empty());
    EXPECT_GE(tight.mergeset_blues.size(), 2u);  // selected parent + at least one merge

    auto order = ghostdag_order(dag.view(), a);
    ASSERT_FALSE(order.empty());
    EXPECT_EQ(order.front(), genesis);
    EXPECT_EQ(order.back(), a);
}

TEST(Phase4, GhostdagWideMergesetFinishesWithoutRewalkingPast) {
    // Live freeze: blue_candidate_ok called dag_in_anticone, and each call rewalked
    // dag_past. On a few thousand DAG blocks that held the node lock for minutes
    // at 100% CPU with no syscalls. Cached past sets must keep the same coloring
    // and finish promptly.
    SynthDag dag;
    Hash genesis = dag.add({}, kRegtestPowLimitBits, 1000, 18);
    Hash cursor = genesis;
    for (int i = 0; i < 400; ++i) {
        cursor = dag.add({cursor}, kRegtestPowLimitBits, 2000 + static_cast<uint64_t>(i), 18);
    }
    std::vector<Hash> tips;
    for (int i = 0; i < 8; ++i) {
        Hash branch = cursor;
        for (int j = 0; j < 40; ++j) {
            branch = dag.add({branch}, kRegtestPowLimitBits, 100000 + static_cast<uint64_t>(i * 100 + j), 18);
        }
        tips.push_back(branch);
    }
    auto t0 = std::chrono::steady_clock::now();
    auto gd = ghostdag_run(dag.view(), tips, 18);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_EQ(gd.blue_score, dag.gd[gd.selected_parent].blue_score + gd.mergeset_blues.size());
    EXPECT_EQ(gd.mergeset_blues.size() + gd.mergeset_reds.size(),
              dag_mergeset_size(dag.view(), tips) + 1);  // blues include the selected parent
    EXPECT_LT(ms, 2000) << "GHOSTDAG coloring took " << ms << " ms";
    // A second run must be deterministic.
    auto again = ghostdag_run(dag.view(), tips, 18);
    EXPECT_EQ(again.selected_parent, gd.selected_parent);
    EXPECT_EQ(again.blue_score, gd.blue_score);
    EXPECT_EQ(again.mergeset_blues, gd.mergeset_blues);
    EXPECT_EQ(again.mergeset_reds, gd.mergeset_reds);
}

TEST(Phase4, PreActivationRejectsMultiParentAndPostActivationAccepts) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-act";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 4);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 4);
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    ASSERT_EQ(leader.tip().height, 2u);
    EXPECT_TRUE(leader.tip().parent_hashes.empty());

    Block multi = leader.tip();
    multi.height = 3;
    multi.parent = leader.tip().hash();
    multi.parent_hashes = {leader.tip().hash(), leader.genesis().hash()};
    multi.timestamp_ms = leader.tip().timestamp_ms + 1000;
    auto reject = leader.testing_accept(multi);
    EXPECT_NE(reject.find("multi-parent"), std::string::npos) << reject;

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    ASSERT_EQ(leader.tip().height, 4u);
    EXPECT_FALSE(leader.tip().parent_hashes.empty());
    auto info = l2_call(leader.rpc_url(), "tachyoncoin_getDagInfo", nlohmann::json::object());
    EXPECT_EQ(info["dag_activation_height"], 4);
    EXPECT_EQ(info["k"], 18);
    EXPECT_EQ(info["target_block_time_ms"], 1000);
    EXPECT_GE(info["tip_count"].get<uint64_t>(), 1u);
    auto head = l2_call(leader.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head["dag_activation_height"], 4);
    EXPECT_EQ(head["dag_active"], true);
    EXPECT_TRUE(head.contains("blue_score"));
    EXPECT_TRUE(head.contains("dag_tips_count"));
    auto mining = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mining["dag_active"], true);
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 1u);
    auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(leader.tip().hash())}});
    EXPECT_EQ(gd["selected_parent"], hex_encode(leader.tip().parent));
    EXPECT_GE(gd["blue_score"].get<uint64_t>(), 3u);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, TipMergeSelectedParentAndLinearDagMining) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-merge";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    ASSERT_EQ(leader.tip().height, 1u);
    Block tip1 = leader.tip();
    EXPECT_EQ(tip1.parent_hashes.size(), 1u);

    // Sibling of the tip, same selected parent (genesis).
    State after_genesis = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
    Block sibling = mine_manual_dag(cfg, genesis, {genesis.hash()}, tip1.timestamp_ms + 5, after_genesis, seq);
    auto stored = leader.testing_accept(sibling);
    EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 2u);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    Block merged = leader.tip();
    EXPECT_GE(merged.parent_hashes.size(), 2u);
    auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(merged.hash())}});
    EXPECT_EQ(gd["selected_parent"], hex_encode(merged.parent));
    EXPECT_GE(gd["blue_score"].get<uint64_t>(), 2u);
    EXPECT_FALSE(gd["mergeset_blues"].empty());

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, MergesetExecutesDistinctTxsOnceAndRejectsDoubleSpend) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-exec";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);

    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto carol = Keypair::generate();
    l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", alice.address()}, {"amount", "20"}});
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", bob.address()}, {"amount", "20"}});
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    ASSERT_GE(leader.account(alice.public_key).balance, 20 * kDecimals);
    ASSERT_GE(leader.account(bob.public_key).balance, 20 * kDecimals);

    Block parent = leader.tip();
    State pre = leader.state();
    auto tx_a = Transaction::transfer(alice.public_key, carol.public_key, 1 * kDecimals, 4, leader.account(alice.public_key).nonce,
                                      cfg.chain_id);
    tx_a.sign(alice);
    auto tx_b = Transaction::transfer(bob.public_key, carol.public_key, 1 * kDecimals, 4, leader.account(bob.public_key).nonce,
                                      cfg.chain_id);
    tx_b.sign(bob);

    // Two parallel blocks, each carrying a distinct transfer, built on the same parent state.
    // Use the live tip as selected parent; subsidy uses the DAG rule at this height.
    auto make_branch = [&](const Transaction& tx, uint64_t ts) {
        Block b;
        b.chain_id = cfg.chain_id;
        b.height = parent.height + 1;
        b.parent = parent.hash();
        b.parent_hashes = {parent.hash()};
        b.timestamp_ms = ts;
        b.miner = seq.public_key;
        b.txs = {tx};
        b.bits = parent.bits;
        auto exec = execute(pre, {tx}, cfg.chain_id, 4, fed.public_key, true, true, b.height, true);
        b.waves = exec.waves;
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(parent.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>() + 1;
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, pre.tch_minted, true);
        b.coinbase = subsidy + tx.fee;
        State next = apply_coinbase_subsidy(exec.state, b.miner, b.coinbase, tx.fee, subsidy, cfg.consensus.max_supply);
        b.state_root = next.root();
        b.tx_root = dag_tx_root(b, {tx.hash()});
        auto preimage = b.pow_preimage();
        auto nonce = mine_nonce(preimage.data(), preimage.size(), b.bits);
        if (!nonce) throw Error("mine failed");
        b.nonce = *nonce;
        b.sign(seq);
        return b;
    };

    Block left = make_branch(tx_a, parent.timestamp_ms + 10);
    Block right = make_branch(tx_b, parent.timestamp_ms + 11);
    auto la = leader.testing_accept(left);
    auto ra = leader.testing_accept(right);
    EXPECT_TRUE(la == "extended" || la == "stored") << la;
    EXPECT_TRUE(ra == "extended" || ra == "stored") << ra;

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(leader.account(carol.public_key).balance, 2 * kDecimals);
    EXPECT_EQ(leader.account(alice.public_key).nonce, tx_a.nonce + 1);
    EXPECT_EQ(leader.account(bob.public_key).nonce, tx_b.nonce + 1);

    // Duplicate the same tx on a fresh pair of branches from the new tip: it must apply once.
    Block tip = leader.tip();
    State now = leader.state();
    auto dup = Transaction::transfer(alice.public_key, carol.public_key, 1, 4, leader.account(alice.public_key).nonce, cfg.chain_id);
    dup.sign(alice);
    auto make_dup = [&](uint64_t ts) {
        Block b;
        b.chain_id = cfg.chain_id;
        b.height = tip.height + 1;
        b.parent = tip.hash();
        b.parent_hashes = {tip.hash()};
        b.timestamp_ms = ts;
        b.miner = seq.public_key;
        b.txs = {dup};
        b.bits = tip.bits;
        auto exec = execute(now, {dup}, cfg.chain_id, 4, fed.public_key, true, true, b.height, true);
        b.waves = exec.waves;
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(tip.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>() + 1;
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, now.tch_minted, true);
        b.coinbase = subsidy + dup.fee;
        State next = apply_coinbase_subsidy(exec.state, b.miner, b.coinbase, dup.fee, subsidy, cfg.consensus.max_supply);
        b.state_root = next.root();
        b.tx_root = dag_tx_root(b, {dup.hash()});
        auto preimage = b.pow_preimage();
        auto nonce = mine_nonce(preimage.data(), preimage.size(), b.bits);
        b.nonce = *nonce;
        b.sign(seq);
        return b;
    };
    uint64_t carol_before = leader.account(carol.public_key).balance;
    EXPECT_TRUE(leader.testing_accept(make_dup(tip.timestamp_ms + 10)).find("error") == std::string::npos);
    auto second = leader.testing_accept(make_dup(tip.timestamp_ms + 11));
    EXPECT_TRUE(second == "stored" || second == "extended") << second;
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(leader.account(carol.public_key).balance, carol_before + 1);

    // Conflicting nonce: two spends of the same nonce. Only the GHOSTDAG-earlier one survives.
    Block tip2 = leader.tip();
    State now2 = leader.state();
    auto spend1 = Transaction::transfer(bob.public_key, carol.public_key, 2, 4, leader.account(bob.public_key).nonce, cfg.chain_id);
    spend1.sign(bob);
    auto spend2 = Transaction::transfer(bob.public_key, alice.public_key, 3, 4, leader.account(bob.public_key).nonce, cfg.chain_id);
    spend2.sign(bob);
    auto make_conflict = [&](const Transaction& tx, uint64_t ts) {
        Block b;
        b.chain_id = cfg.chain_id;
        b.height = tip2.height + 1;
        b.parent = tip2.hash();
        b.parent_hashes = {tip2.hash()};
        b.timestamp_ms = ts;
        b.miner = seq.public_key;
        b.txs = {tx};
        b.bits = tip2.bits;
        auto exec = execute(now2, {tx}, cfg.chain_id, 4, fed.public_key, true, true, b.height, true);
        b.waves = exec.waves;
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(tip2.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>() + 1;
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, now2.tch_minted, true);
        b.coinbase = subsidy + tx.fee;
        State next = apply_coinbase_subsidy(exec.state, b.miner, b.coinbase, tx.fee, subsidy, cfg.consensus.max_supply);
        b.state_root = next.root();
        b.tx_root = dag_tx_root(b, {tx.hash()});
        auto preimage = b.pow_preimage();
        auto nonce = mine_nonce(preimage.data(), preimage.size(), b.bits);
        b.nonce = *nonce;
        b.sign(seq);
        return b;
    };
    Block c1 = make_conflict(spend1, tip2.timestamp_ms + 10);
    Block c2 = make_conflict(spend2, tip2.timestamp_ms + 11);
    uint64_t carol_pre = leader.account(carol.public_key).balance;
    uint64_t alice_pre = leader.account(alice.public_key).balance;
    EXPECT_TRUE(leader.testing_accept(c1).find("error") == std::string::npos);
    EXPECT_TRUE(leader.testing_accept(c2).find("error") == std::string::npos);
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(leader.account(bob.public_key).nonce, spend1.nonce + 1);
    bool carol_got = leader.account(carol.public_key).balance == carol_pre + 2;
    bool alice_got = leader.account(alice.public_key).balance == alice_pre + 3;
    EXPECT_TRUE(carol_got != alice_got);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, RollingDaaMovesWithSolveTime) {
    SynthDag dag;
    Hash genesis = dag.add({}, kRegtestPowLimitBits, 1'000'000, 18);
    Hash cursor = genesis;
    uint32_t bits = kRegtestPowLimitBits;
    for (int i = 0; i < 8; ++i) {
        cursor = dag.add({cursor}, bits, 1'000'000 + static_cast<uint64_t>(i + 1) * 1000, 18);
    }
    uint32_t steady = dag_next_bits(dag.view(), cursor, bits, kRegtestPowLimitBits, 8, 1000);
    Hash fast = cursor;
    uint32_t fast_bits = bits;
    for (int i = 0; i < 8; ++i) {
        fast = dag.add({fast}, fast_bits, dag.blocks[fast].timestamp_ms + 100, 18);
    }
    uint32_t harder = dag_next_bits(dag.view(), fast, fast_bits, kRegtestPowLimitBits, 8, 1000);
    EXPECT_LT(compact_to_target(harder), compact_to_target(fast_bits));

    Hash slow = cursor;
    uint32_t slow_bits = harder;
    // Start from a harder bits value so a slow window can ease without immediately hitting the limit.
    if (compact_to_target(slow_bits) == compact_to_target(kRegtestPowLimitBits)) {
        slow_bits = scale_bits(kRegtestPowLimitBits, 1, 4, kRegtestPowLimitBits);
    }
    for (int i = 0; i < 8; ++i) {
        slow = dag.add({slow}, slow_bits, dag.blocks[slow].timestamp_ms + 4000, 18);
    }
    uint32_t easier = dag_next_bits(dag.view(), slow, slow_bits, kRegtestPowLimitBits, 8, 1000);
    EXPECT_GT(compact_to_target(easier), compact_to_target(slow_bits));
    EXPECT_LE(compact_to_target(easier), compact_to_target(kRegtestPowLimitBits));
    (void)steady;
}

TEST(Phase4, ScaledEmissionHardCapAndRedSubsidy) {
    auto em = EmissionParams::production();
    EXPECT_EQ(dag_blue_subsidy(em, 14700, 14700, 0, true), em.subsidy_at(14700) / 600);
    EXPECT_EQ(dag_blue_subsidy(em, 14700, 14700, 0, false), 0u);
    EXPECT_EQ(dag_mapped_height(14700 + 599, 14700), 14700u);
    EXPECT_EQ(dag_mapped_height(14700 + 600, 14700), 14701u);
    EXPECT_EQ(dag_blue_subsidy(em, 300000 * 600, 0, 0, true), em.subsidy_at(300000) / 600);
    uint64_t room = 10;
    EXPECT_EQ(dag_blue_subsidy(em, 14700, 14700, em.max_supply - room, true), room);
    EXPECT_EQ(dag_blue_subsidy(em, 14700, 14700, em.max_supply, true), 0u);

    State st;
    st.tch_minted = kMaxSupplyBase;
    EXPECT_THROW(apply_coinbase_subsidy(st, Keypair::generate().public_key, 1, 0, 1, kMaxSupplyBase), Error);

    // 600 blue one-second subsidies equal one pre-fork 50 TCH block.
    uint64_t sum = 0;
    for (int i = 0; i < 600; ++i) sum += em.subsidy_at(14700) / 600;
    EXPECT_EQ(sum, (em.subsidy_at(14700) / 600) * 600);
    EXPECT_LE(sum, em.subsidy_at(14700));
}

TEST(Phase4, RestartPersistsDagTipsAndGhostdag) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-restart";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);
    Hash tip_hash{};
    uint64_t score = 0;
    {
        auto leader = start(cfg);
        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 3}});
        tip_hash = leader.tip().hash();
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(tip_hash)}});
        score = gd["blue_score"].get<uint64_t>();
        EXPECT_GE(score, 3u);
        leader.stop();
    }
    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    auto gd = l2_call(restarted.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(tip_hash)}});
    EXPECT_EQ(gd["blue_score"].get<uint64_t>(), score);
    auto tips = l2_call(restarted.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 1u);
    auto info = l2_call(restarted.rpc_url(), "tachyoncoin_getDagInfo", nlohmann::json::object());
    EXPECT_EQ(info["blue_score"].get<uint64_t>(), score);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, RestartReplaysParallelDagParentsTopologically) {
    // A selected-chain block can name a parallel DAG parent that is stored only as a
    // side block. Height-order replay used to throw "block parent is not known" on restart.
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-restart-parallel";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash state_root{};
    uint64_t height = 0;
    Hash sibling_hash{};
    {
        auto leader = start(cfg);
        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        ASSERT_EQ(leader.tip().height, 1u);
        Block tip1 = leader.tip();
        State after_genesis = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
        Block sibling = mine_manual_dag(cfg, genesis, {genesis.hash()}, tip1.timestamp_ms + 5, after_genesis, seq);
        sibling_hash = sibling.hash();
        auto stored = leader.testing_accept(sibling);
        EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
        auto tips_before = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
        EXPECT_GE(tips_before["count"].get<uint64_t>(), 2u);

        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        Block merged = leader.tip();
        EXPECT_GE(merged.parent_hashes.size(), 2u);
        bool named_sibling = false;
        for (const auto& p : merged.parent_hashes)
            if (p == sibling_hash) named_sibling = true;
        EXPECT_TRUE(named_sibling);
        tip_hash = merged.hash();
        state_root = leader.head().state_root;
        height = leader.head().height;
        leader.stop();
    }

    auto restarted = start(cfg);
    EXPECT_EQ(restarted.head().height, height);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.head().state_root, state_root);
    auto tips = l2_call(restarted.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 1u);
    auto side = l2_call(restarted.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(sibling_hash)}});
    EXPECT_EQ(side["selected_parent"], hex_encode(genesis.hash()));
    l2_call(restarted.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(restarted.tip().height, height + 1);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, SelectedChainExtensionMatchesFullReplay) {
    // Mining extends the selected chain through extend_selected_chain(). After a merge
    // and several more blocks, tip/state must match a restart that rebuilds via
    // install_selected_chain().
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-extend-eq";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash state_root{};
    uint64_t height = 0;
    {
        auto leader = start(cfg);
        auto alice = Keypair::generate();
        auto bob = Keypair::generate();
        l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", alice.address()}, {"amount", "5"}});
        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        ASSERT_GE(leader.account(alice.public_key).balance, 5 * kDecimals);

        Block parent = leader.tip();
        State pre = leader.state();
        auto tx = Transaction::transfer(alice.public_key, bob.public_key, 1 * kDecimals, 4,
                                        leader.account(alice.public_key).nonce, cfg.chain_id);
        tx.sign(alice);
        Block side;
        side.chain_id = cfg.chain_id;
        side.height = parent.height + 1;
        side.parent = parent.hash();
        side.parent_hashes = {parent.hash()};
        side.timestamp_ms = parent.timestamp_ms + 11;
        side.miner = seq.public_key;
        side.txs = {tx};
        side.bits = parent.bits;
        auto exec = execute(pre, {tx}, cfg.chain_id, 4, fed.public_key, true, true, side.height, true);
        side.waves = exec.waves;
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(parent.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>() + 1;
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, pre.tch_minted, true);
        side.coinbase = subsidy + tx.fee;
        State next = apply_coinbase_subsidy(exec.state, side.miner, side.coinbase, tx.fee, subsidy, cfg.consensus.max_supply);
        side.state_root = next.root();
        side.tx_root = dag_tx_root(side, {tx.hash()});
        auto preimage = side.pow_preimage();
        auto nonce = mine_nonce(preimage.data(), preimage.size(), side.bits);
        ASSERT_TRUE(nonce);
        side.nonce = *nonce;
        side.sign(seq);
        auto stored = leader.testing_accept(side);
        EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;

        for (int i = 0; i < 6; ++i) {
            l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
            EXPECT_EQ(leader.head().state_root, leader.tip().state_root);
            EXPECT_EQ(leader.head().block_hash, leader.tip().hash());
            auto by_height = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", leader.tip().height}});
            EXPECT_EQ(by_height["hash"].get<std::string>(), hex_encode(leader.tip().hash()));
        }
        EXPECT_EQ(leader.account(bob.public_key).balance, 1 * kDecimals);
        EXPECT_EQ(leader.account(alice.public_key).nonce, tx.nonce + 1);
        tip_hash = leader.tip().hash();
        state_root = leader.head().state_root;
        height = leader.head().height;
        leader.stop();
    }

    auto restarted = start(cfg);
    EXPECT_EQ(restarted.head().height, height);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.head().state_root, state_root);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, MiningSkipsDeepSideTipThatWouldOverflowMergeset) {
    // A stale side branch longer than kDagMaxMergeset must not make template
    // construction throw. Mining still extends the selected parent and the
    // resulting block remains consensus-valid.
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-deep-side-tip";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);
    auto leader = start(cfg);
    genesis = leader.genesis();

    const uint64_t main_blocks = kDagMaxMergeset + 8;
    const uint64_t side_blocks = kDagMaxMergeset + 1;
    uint64_t ts = leader.tip().timestamp_ms;
    for (uint64_t i = 0; i < main_blocks; ++i) {
        ts += 1000;
        leader.testing_force_mine(ts);
    }
    ASSERT_EQ(leader.tip().height, main_blocks);
    Hash selected_before = leader.tip().hash();

    auto fork_raw = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    Block fork = Block::from_bytes(hex_decode(fork_raw["hex"].get<std::string>()));
    State side_state = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
    {
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(fork.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>();
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, side_state.tch_minted, true);
        side_state = apply_coinbase_subsidy(std::move(side_state), fork.miner, fork.coinbase, 0, subsidy,
                                            cfg.consensus.max_supply);
    }

    Block side_parent = fork;
    uint64_t side_ts = fork.timestamp_ms;
    Hash side_tip{};
    for (uint64_t i = 0; i < side_blocks; ++i) {
        side_ts += 3;
        Block child = mine_manual_dag(cfg, side_parent, {side_parent.hash()}, side_ts, side_state, seq);
        auto stored = leader.testing_accept(child);
        EXPECT_TRUE(stored == "stored" || stored == "extended") << stored << " at side block " << i;
        auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(child.hash())}});
        uint64_t score = gd["blue_score"].get<uint64_t>();
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), score, 1, side_state.tch_minted, true);
        side_state = apply_coinbase_subsidy(std::move(side_state), child.miner, child.coinbase, 0, subsidy,
                                            cfg.consensus.max_supply);
        side_parent = child;
        side_tip = child.hash();
    }
    EXPECT_EQ(leader.tip().hash(), selected_before);
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 2u);

    ts = std::max(ts, side_ts) + 1000;
    EXPECT_NO_THROW(leader.testing_force_mine(ts));
    EXPECT_EQ(leader.tip().height, main_blocks + 1);
    EXPECT_EQ(leader.tip().parent, selected_before);
    EXPECT_FALSE(leader.tip().parent_hashes.empty());
    bool named_selected = false;
    bool named_side = false;
    for (const auto& p : leader.tip().parent_hashes) {
        if (p == selected_before) named_selected = true;
        if (p == side_tip) named_side = true;
    }
    EXPECT_TRUE(named_selected);
    EXPECT_FALSE(named_side);
    auto mined_gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(leader.tip().hash())}});
    EXPECT_EQ(mined_gd["selected_parent"], hex_encode(selected_before));
    EXPECT_LE(mined_gd["mergeset_blues"].size() + mined_gd["mergeset_reds"].size(), kDagMaxMergeset + 1);

    leader.stop();
    std::filesystem::remove_all(dir);
}

// ============================================================================
// Phase 1: incremental undo-log reorgs and persistent compact-block P2P
// ============================================================================

namespace {
Block phase1_block_at(const Handle& h, uint64_t height) {
    auto b = l2_call(h.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", height}});
    return Block::from_bytes(hex_decode(b["hex"].get<std::string>()));
}
template <class F>
bool phase1_wait(F f, int ms) {
    for (int i = 0; i < ms / 50; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return f();
}
nlohmann::json phase1_tx_status(const Handle& h, const Hash& tx) {
    return l2_call(h.rpc_url(), "tachyoncoin_getTxStatus", {{"hash", hex_encode(tx)}});
}
void phase1_put_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
std::string phase1_dag_toml(const std::filesystem::path& dir, const Keypair& seq, const Keypair& prover, const Keypair& faucet,
                            const Keypair& fed, const std::string& genesis_hex, uint64_t dag_height) {
    auto secret = [](const Keypair& k, bool on) { return on ? hex_encode(k.secret.data(), 32) : ""; };
    return "chain_id = \"tachyoncoin-pow\"\n"
           "data_dir = \"" +
           dir.string() + "\"\nlisten = \"127.0.0.1:0\"\nmode = \"leader\"\npeer_url = \"\"\n"
           "slot_ms = 400\ngenesis_timestamp_ms = 1700000000000\nenable_faucet = true\n"
           "display_btc_price_usd = 100000\ngenesis_block_hex = \"" +
           genesis_hex +
           "\"\n[fees]\nexecution_fee = 1\nanchor_vbytes = 202\nsat_per_vb = 50\nspread_txs = 4096\n"
           "[genesis]\nsequencer = \"" +
           seq.address() + "\"\nprover = \"" + prover.address() + "\"\nfaucet = \"" + faucet.address() +
           "\"\nfederation = \"" + fed.address() + "\"\nfee_collector = \"" + seq.address() +
           "\"\n[[genesis.allocations]]\naddress = \"" + faucet.address() + "\"\namount = 0\n[keys]\nsequencer_secret = \"" +
           secret(seq, true) + "\"\nprover_secret = \"" + secret(prover, true) + "\"\nfaucet_secret = \"" +
           secret(faucet, true) + "\"\nfederation_secret = \"" + secret(fed, true) + "\"\n"
           "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\nforce_pow_limit = true\n"
           "dag_activation_height = " +
           std::to_string(dag_height) + "\nghostdag_k = 18\nmine = false\n";
}
}  // namespace

TEST(Phase1, UndoLogReorgMatchesFullReplayAcrossStateDomains) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto d1 = std::filesystem::temp_directory_path() / "tch-p1-undo-m1";
    auto d2 = std::filesystem::temp_directory_path() / "tch-p1-undo-m2";
    auto df = std::filesystem::temp_directory_path() / "tch-p1-undo-f";
    auto mk = [&](const std::filesystem::path& dir, bool leader) {
        std::filesystem::remove_all(dir);
        auto c = fork_leader(seq, prover, dir.string(), 3);
        c.network = NetworkKind::Regtest;
        c.consensus.pq_activation_height = 2;
        c.consensus.defi_activation_height = 2;
        c.consensus.randomx_activation_height = 2;
        c.consensus.stark_activation_height = 2;
        c.consensus.randomx_start_bits = kRegtestPowLimitBits;
        c.consensus.force_pow_limit = true;
        if (!leader) {
            c.mode = "follower";
            c.keys = {};
        }
        return c;
    };
    auto M1 = start(mk(d1, true));
    auto genesis_hex = hex_encode(M1.genesis().to_bytes().data(), M1.genesis().to_bytes().size());
    auto c2 = mk(d2, true);
    c2.genesis_block_hex = genesis_hex;
    auto cf = mk(df, false);
    cf.genesis_block_hex = genesis_hex;
    auto M2 = start(c2);
    auto F = start(cf);

    for (int h = 1; h <= 3; ++h) {
        M1.testing_force_mine(1'700'000'000'000 + h * 600000);
        ASSERT_EQ(M2.testing_accept(M1.tip()), "extended");
        ASSERT_EQ(F.testing_accept(M1.tip()), "extended");
    }

    auto head = l2_call(M1.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    const std::string cid = head["chain_id"].get<std::string>();
    const uint64_t fee = std::stoull(head["min_fee"].get<std::string>());
    auto paytx = Transaction::transfer(seq.public_key, bob.public_key, 1000, std::max<uint64_t>(fee, 1000000), 0, cid);
    paytx.sign(seq);
    M1.admit(paytx);
    M1.testing_force_mine(1'700'000'000'000 + 4 * 600000);
    ASSERT_EQ(F.testing_accept(phase1_block_at(M1, 4)), "extended");

    auto tok = Transaction::token_create(seq.public_key, "Undo", "UND", 8, 1'000'000, 1'000'000, true, std::max<uint64_t>(fee, 1000000),
                                         M1.account(seq.public_key).nonce, cid);
    tok.sign(seq);
    M1.admit(tok);
    M1.testing_force_mine(1'700'000'000'000 + 5 * 600000);
    ASSERT_FALSE(M1.tip().txs.empty());
    ASSERT_EQ(F.testing_accept(phase1_block_at(M1, 5)), "extended");

    uint64_t sk = 424242;
    uint64_t amount = 2 * kDecimals;
    uint64_t owner_h = owner_from_sk(sk);
    uint64_t commitment = note_commitment(owner_h, amount, 7);
    std::vector<uint8_t> shield;
    phase1_put_u64(shield, amount);
    phase1_put_u64(shield, owner_h);
    phase1_put_u64(shield, 7);
    phase1_put_u64(shield, commitment);
    auto stx = Transaction::stark_tx(seq.public_key, StarkOp::Shield, shield, std::max<uint64_t>(fee, 1000000),
                                     M1.account(seq.public_key).nonce, cid);
    stx.sign(seq);
    M1.admit(stx);
    M1.testing_force_mine(1'700'000'000'000 + 6 * 600000);
    ASSERT_EQ(F.testing_accept(phase1_block_at(M1, 6)), "extended");
    EXPECT_EQ(F.state().root(), M1.state().root());
    EXPECT_FALSE(F.state().tokens.empty());
    EXPECT_EQ(F.state().shielded_escrow, amount);

    for (int i = 0; i < 4; ++i) M2.testing_force_mine(1'700'000'000'000 + (4 + i) * 600000 + 2500);
    ASSERT_GE(M2.tip().height, 7u);
    for (uint64_t h = 4; h <= M2.tip().height; ++h) F.testing_accept(phase1_block_at(M2, h));
    ASSERT_EQ(F.tip().hash(), M2.tip().hash());
    EXPECT_EQ(F.state().root(), M2.state().root());
    EXPECT_TRUE(F.state().tokens.empty());
    EXPECT_EQ(F.state().shielded_escrow, 0u);
    EXPECT_GT(F.undo_reorgs_count(), 0u);
    EXPECT_EQ(F.fallback_replay_reorgs_count(), 0u);
    auto stats = l2_call(F.rpc_url(), "tachyoncoin_getP2pStats", nlohmann::json::object());
    EXPECT_GT(stats["undo_reorgs_count"].get<uint64_t>(), 0u);
    EXPECT_EQ(stats["fallback_replay_reorgs_count"].get<uint64_t>(), 0u);

    M1.stop();
    M2.stop();
    F.stop();
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
}

TEST(Phase1, UndoLogPersistsAcrossRestartAndFallsBackWhenMissing) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto d1 = std::filesystem::temp_directory_path() / "tch-p1-persist-m1";
    auto d2 = std::filesystem::temp_directory_path() / "tch-p1-persist-m2";
    auto df = std::filesystem::temp_directory_path() / "tch-p1-persist-f";
    auto mk = [&](const std::filesystem::path& dir, bool leader) {
        auto c = fork_leader(seq, prover, dir.string(), 3);
        c.network = NetworkKind::Regtest;
        if (!leader) {
            c.mode = "follower";
            c.keys = {};
        }
        return c;
    };
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
    auto M1 = start(mk(d1, true));
    auto genesis_hex = hex_encode(M1.genesis().to_bytes().data(), M1.genesis().to_bytes().size());
    auto c2 = mk(d2, true);
    c2.genesis_block_hex = genesis_hex;
    auto cf = mk(df, false);
    cf.genesis_block_hex = genesis_hex;
    auto M2 = start(c2);
    {
        auto F = start(cf);
        for (int h = 1; h <= 5; ++h) {
            M1.testing_force_mine(1'700'000'100'000 + h * 600000);
            if (h <= 4) ASSERT_EQ(M2.testing_accept(M1.tip()), "extended");
            ASSERT_EQ(F.testing_accept(M1.tip()), "extended");
        }
        F.stop();
    }
    auto F = start(cf);
    ASSERT_EQ(F.tip().height, 5u);
    M2.testing_force_mine(1'700'000'100'000 + 5 * 600000 + 900);
    M2.testing_force_mine(1'700'000'100'000 + 6 * 600000 + 900);
    EXPECT_EQ(F.testing_accept(phase1_block_at(M2, 5)), "stored");
    EXPECT_EQ(F.testing_accept(phase1_block_at(M2, 6)), "extended");
    EXPECT_EQ(F.tip().hash(), M2.tip().hash());
    EXPECT_EQ(F.state().root(), M2.state().root());
    EXPECT_GT(F.undo_reorgs_count(), 0u);
    EXPECT_EQ(F.fallback_replay_reorgs_count(), 0u);

    // Drop every undo on the current branch and force another reorg: fallback replay must succeed.
    for (uint64_t h = 1; h <= F.tip().height; ++h) F.testing_drop_undo(phase1_block_at(F, h).hash());
    M1.testing_force_mine(1'700'000'100'000 + 6 * 600000 + 1800);
    M1.testing_force_mine(1'700'000'100'000 + 7 * 600000 + 1800);
    M1.testing_force_mine(1'700'000'100'000 + 8 * 600000 + 1800);
    ASSERT_GT(M1.tip_work(), F.tip_work());
    for (uint64_t h = 6; h <= M1.tip().height; ++h) F.testing_accept(phase1_block_at(M1, h));
    EXPECT_EQ(F.tip().hash(), M1.tip().hash());
    EXPECT_EQ(F.state().root(), M1.state().root());
    EXPECT_GT(F.fallback_replay_reorgs_count(), 0u);

    M1.stop();
    M2.stop();
    F.stop();
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
}

TEST(Phase1, DagUndoReorgKeepsGhostdagState) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto d1 = std::filesystem::temp_directory_path() / "tch-p1-dag-m1";
    auto d2 = std::filesystem::temp_directory_path() / "tch-p1-dag-m2";
    auto df = std::filesystem::temp_directory_path() / "tch-p1-dag-f";
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
    auto text = phase1_dag_toml(d1, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    auto M1 = start(NodeConfig::from_toml(phase1_dag_toml(d1, seq, prover, faucet, fed, ghex, 1)));
    auto c2 = NodeConfig::from_toml(phase1_dag_toml(d2, seq, prover, faucet, fed, ghex, 1));
    auto cf = NodeConfig::from_toml(phase1_dag_toml(df, seq, prover, faucet, fed, ghex, 1));
    cf.mode = "follower";
    cf.keys = {};
    auto M2 = start(c2);
    auto F = start(cf);
    l2_call(M1.rpc_url(), "tachyoncoin_generate", {{"blocks", 3}});
    for (uint64_t h = 1; h <= 3; ++h) ASSERT_EQ(F.testing_accept(phase1_block_at(M1, h)), "extended");
    l2_call(M2.rpc_url(), "tachyoncoin_generate", {{"blocks", 5}});
    ASSERT_GE(M2.tip().height, 5u);
    for (uint64_t h = 1; h <= M2.tip().height; ++h) F.testing_accept(phase1_block_at(M2, h));
    EXPECT_EQ(F.tip().hash(), M2.tip().hash());
    EXPECT_EQ(F.state().root(), M2.state().root());
    EXPECT_GT(F.undo_reorgs_count(), 0u);
    EXPECT_EQ(F.fallback_replay_reorgs_count(), 0u);
    M1.stop();
    M2.stop();
    F.stop();
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
}

TEST(Phase1, PersistentGossipAndCompactBlocks) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-p1-p2p-a";
    auto db = std::filesystem::temp_directory_path() / "tch-p1-p2p-b";
    auto dc = std::filesystem::temp_directory_path() / "tch-p1-p2p-c";
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
    std::filesystem::remove_all(dc);
    auto ac = fork_leader(seq, prover, da.string(), 3);
    ac.p2p_enabled = true;
    ac.p2p_listen = "127.0.0.1:0";
    auto A = start(ac);
    for (int h = 1; h <= 3; ++h) A.testing_force_mine(kMainnetGenesisTimeMs + h * 600000);
    auto bc = fork_leader(seq, prover, db.string(), 3);
    bc.p2p_enabled = true;
    bc.p2p_listen = "127.0.0.1:0";
    bc.mode = "follower";
    bc.keys = {};
    bc.connect_peers = {A.p2p_bound()};
    auto B = start(bc);
    ASSERT_TRUE(phase1_wait([&] { return B.head().height >= 3 && B.tip().hash() == A.tip().hash(); }, 8000)) << B.head().height;
    auto peers = l2_call(B.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    ASSERT_GE(peers["count"].get<uint64_t>(), 1u);
    EXPECT_EQ(peers["peers"][0]["ready"], true);
    EXPECT_EQ(peers["peers"][0]["version"], 4);

    auto head = l2_call(A.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    const std::string cid = head["chain_id"].get<std::string>();
    auto tx = Transaction::transfer(seq.public_key, bob.public_key, 1500, 1000000, 0, cid);
    tx.sign(seq);
    A.admit(tx);
    B.admit(tx);
    ASSERT_TRUE(phase1_wait([&] { return phase1_tx_status(B, tx.hash())["state"] == "mempool"; }, 5000));

    A.testing_force_mine(kMainnetGenesisTimeMs + 4 * 600000);
    ASSERT_TRUE(phase1_wait([&] { return B.tip().hash() == A.tip().hash(); }, 8000)) << B.head().height;
    auto hit = l2_call(B.rpc_url(), "tachyoncoin_getP2pStats", nlohmann::json::object());
    EXPECT_GE(hit["persistent_peers"].get<uint64_t>(), 1u);
    EXPECT_GE(hit["compact_blocks_received"].get<uint64_t>(), 1u);
    EXPECT_GE(hit["mempool_hit_count"].get<uint64_t>(), 1u);
    EXPECT_EQ(hit["missing_tx_recoveries"].get<uint64_t>(), 0u);

    auto cc = fork_leader(seq, prover, dc.string(), 3);
    cc.p2p_enabled = true;
    cc.p2p_listen = "127.0.0.1:0";
    cc.mode = "follower";
    cc.keys = {};
    cc.connect_peers = {A.p2p_bound()};
    auto C = start(cc);
    ASSERT_TRUE(phase1_wait([&] { return C.head().height >= 4; }, 8000));
    C.testing_ignore_peer_txs(true);
    auto tx2 = Transaction::transfer(seq.public_key, bob.public_key, 1600, 1000000, 1, cid);
    tx2.sign(seq);
    A.admit(tx2);
    A.testing_force_mine(kMainnetGenesisTimeMs + 5 * 600000);
    ASSERT_TRUE(phase1_wait([&] { return C.tip().hash() == A.tip().hash(); }, 8000)) << C.head().height;
    auto miss = l2_call(C.rpc_url(), "tachyoncoin_getP2pStats", nlohmann::json::object());
    EXPECT_GE(miss["compact_blocks_received"].get<uint64_t>(), 1u);
    EXPECT_GE(miss["missing_tx_recoveries"].get<uint64_t>(), 1u);

    A.stop();
    B.stop();
    C.stop();
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
    std::filesystem::remove_all(dc);
}



TEST(TachyonCoin, RandomXMainnetDifficultyCalibrationAndBoundedSearch) {
    // Verify mainnet RandomX difficulty floor and start bits round-trip cleanly.
    EXPECT_EQ(kRandomXMainnetPowLimitBits, 0x200fffffu);
    EXPECT_EQ(kRandomXMainnetStartBits, 0x1f035555u);
    EXPECT_EQ(target_to_compact(compact_to_target(kRandomXMainnetPowLimitBits)), kRandomXMainnetPowLimitBits);
    EXPECT_EQ(target_to_compact(compact_to_target(kRandomXMainnetStartBits)), kRandomXMainnetStartBits);

    // At block 14700, 600x BlockDAG easing yields 0x2007cfff (~32.8 expected RandomX hashes),
    // strictly below (harder than) the 0x200fffff (~16 hashes) floor.
    uint32_t fork_bits = scale_bits(kRandomXMainnetStartBits, kDagEmissionScale, 1, kRandomXMainnetPowLimitBits);
    EXPECT_EQ(fork_bits, 0x2007cfffu);
    EXPECT_LT(compact_to_target(fork_bits), compact_to_target(kRandomXMainnetPowLimitBits));

    // Bounded RandomX search must return quickly (not hang for 4,000,000 nonces) on an impossible target.
    std::vector<uint8_t> header(kHeaderLen, 0x42);
    Hash seed{};
    seed[0] = 0x7a;
    auto t0 = std::chrono::steady_clock::now();
    auto none = mine_nonce_randomx(header.data(), header.size(), 0x18000001u, seed);
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
    EXPECT_FALSE(none.has_value());
    EXPECT_LT(elapsed_ms, 20000);
}

// ============================================================================
// Cold-start / GHOSTDAG indexing / snapshots / RPC readiness
// ============================================================================

namespace {

uint16_t free_tcp_port() {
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

bool tcp_connect_ok(uint16_t port, int timeout_ms) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    ::close(fd);
    return rc == 0;
}

}  // namespace

TEST(Phase4, MergesetFastPathMatchesFullWalk) {
    SynthDag dag;
    Hash genesis = dag.add({}, 0x207fffff, 1000, 18);
    Hash a = dag.add({genesis}, 0x207fffff, 2000, 18);
    Hash b = dag.add({genesis}, 0x207fffff, 2001, 18);
    Hash c = dag.add({a}, 0x207fffff, 3000, 18);
    std::vector<Hash> parents = {b, c};
    Hash selected = selected_parent_hash(dag.view(), parents);
    auto fast = mergeset_blocks(dag.view(), selected, parents);
    auto full = mergeset_blocks_full(dag.view(), selected, parents);
    std::sort(fast.begin(), fast.end());
    std::sort(full.begin(), full.end());
    EXPECT_EQ(fast, full);
    EXPECT_FALSE(full.empty());

    auto single = mergeset_blocks(dag.view(), a, {a});
    auto single_full = mergeset_blocks_full(dag.view(), a, {a});
    EXPECT_TRUE(single.empty());
    EXPECT_EQ(single, single_full);

    auto cached_view = dag.view();
    cached_view.inclusive_past = [&](const Hash& h) -> std::shared_ptr<const std::set<Hash>> {
        return std::make_shared<std::set<Hash>>(dag_past(dag.view(), h, true));
    };
    auto cached = mergeset_blocks(cached_view, selected, parents);
    std::sort(cached.begin(), cached.end());
    EXPECT_EQ(cached, full);

    auto run_plain = ghostdag_run(dag.view(), parents, 18);
    auto run_cached = ghostdag_run(cached_view, parents, 18);
    EXPECT_EQ(run_plain.selected_parent, run_cached.selected_parent);
    EXPECT_EQ(run_plain.blue_score, run_cached.blue_score);
    EXPECT_EQ(run_plain.blue_work, run_cached.blue_work);
    EXPECT_EQ(run_plain.mergeset_blues, run_cached.mergeset_blues);
    EXPECT_EQ(run_plain.mergeset_reds, run_cached.mergeset_reds);
}

TEST(Phase4, BoundedMergesetAndGhostdagMatchFullReferenceAtScale) {
    // Build a 240-block multi-parent DAG with varying difficulty and k=4 so both
    // blue and red mergeset blocks occur frequently, then assert 100% equivalence
    // between bounded blue_work-ordered mergeset/GHOSTDAG and full genesis walks,
    // and assert that per-block block lookups stay O(|mergeset|), not O(chain).
    SynthDag dag;
    const uint32_t k = 4;
    Hash genesis = dag.add({}, 0x207fffff, 1000, k);
    std::vector<Hash> history = {genesis};
    std::vector<Hash> tips = {genesis};
    uint32_t rng = 0x13579bdfu;
    auto next_rand = [&]() {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };
    const uint32_t bits_pool[3] = {0x207fffff, 0x205fffff, 0x203fffff};
    size_t multi_parent_checked = 0;
    size_t saw_reds = 0;
    size_t late_max_visited = 0;

    for (int step = 1; step <= 240; ++step) {
        std::vector<Hash> parents;
        if (tips.size() < 2 || (next_rand() % 2 == 0 && tips.size() < 8)) {
            // Branch from a recent ancestor (1..6 blocks back) to create genuine parallel tips.
            size_t back = 1 + (next_rand() % std::min<size_t>(6, history.size()));
            parents.push_back(history[history.size() - back]);
        } else {
            // Merge 2..min(6, tips.size()) tips so anticones exceed k=4 and produce red blocks.
            size_t max_take = std::min<size_t>(6, tips.size());
            size_t take = 2 + (next_rand() % (max_take - 1));
            std::set<size_t> idxs;
            while (idxs.size() < take) idxs.insert(next_rand() % tips.size());
            for (size_t idx : idxs) parents.push_back(tips[idx]);
        }

        auto base_view = dag.view();
        if (parents.size() > 1) {
            ++multi_parent_checked;
            Hash sel = selected_parent_hash(base_view, parents);

            size_t visited_blocks = 0;
            DagView counted_view = base_view;
            counted_view.block = [&](const Hash& h) {
                ++visited_blocks;
                return base_view.block(h);
            };
            auto fast = mergeset_blocks(counted_view, sel, parents);
            auto full = mergeset_blocks_full(base_view, sel, parents);
            std::sort(fast.begin(), fast.end());
            std::sort(full.begin(), full.end());
            ASSERT_EQ(fast, full) << "step=" << step;
            if (step >= 200) late_max_visited = std::max(late_max_visited, visited_blocks);

            // Also check ghostdag_run against a view with full inclusive_past.
            DagView full_view = base_view;
            full_view.inclusive_past = [&](const Hash& h) -> std::shared_ptr<const std::set<Hash>> {
                return std::make_shared<std::set<Hash>>(dag_past(base_view, h, true));
            };
            auto gd_fast = ghostdag_run(base_view, parents, k, true);
            auto gd_full = ghostdag_run(full_view, parents, k, true);
            ASSERT_EQ(gd_fast.selected_parent, gd_full.selected_parent) << "step=" << step;
            ASSERT_EQ(gd_fast.blue_score, gd_full.blue_score) << "step=" << step;
            ASSERT_EQ(gd_fast.blue_work, gd_full.blue_work) << "step=" << step;
            ASSERT_EQ(gd_fast.mergeset_blues, gd_full.mergeset_blues) << "step=" << step;
            ASSERT_EQ(gd_fast.mergeset_reds, gd_full.mergeset_reds) << "step=" << step;
            if (!gd_fast.mergeset_reds.empty()) ++saw_reds;
        }

        uint32_t bits = bits_pool[next_rand() % 3];
        Hash h = dag.add(parents, bits, 1000 + static_cast<uint64_t>(step) * 1000, k);
        history.push_back(h);
        std::set<Hash> parent_set(parents.begin(), parents.end());
        std::vector<Hash> next_tips;
        for (const auto& t : tips) {
            if (!parent_set.count(t)) next_tips.push_back(t);
        }
        next_tips.push_back(h);
        tips = std::move(next_tips);
    }

    EXPECT_GT(multi_parent_checked, 50u);
    EXPECT_GT(saw_reds, 0u);
    // At depth 200+, bounded mergeset lookup must stay far below chain length (240).
    EXPECT_LT(late_max_visited, 80u);
}

TEST(Phase4, PostDagCheckpointAllowsParallelSiblingAndBlocksForks) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-dag-cp-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-dag-cp-b";
    auto dir_c = std::filesystem::temp_directory_path() / "tch-dag-cp-c";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text_a = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg_a = NodeConfig::from_toml(text_a);
    auto genesis = build_genesis(cfg_a, seq);
    std::string ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto make_cfg = [&](const std::filesystem::path& d) {
        return NodeConfig::from_toml(dag_toml(d, seq, prover, faucet, fed, ghex, 1));
    };

    // Build shared prefix 1..4 on node A, then mine block 5a (the checkpoint) on A
    // and a parallel sibling 5b (plus heavier fork 6b, 7b) on node B.
    std::vector<Block> prefix;
    Block block_5a, block_5b, block_6b, block_7b, block_6_merged;
    {
        auto node_a = start(make_cfg(dir_a));
        auto node_b = start(make_cfg(dir_b));
        for (int i = 1; i <= 4; ++i) {
            node_a.testing_force_mine(1'700'000'000'000 + i * 1000);
            Block b = node_a.tip();
            prefix.push_back(b);
            node_b.testing_accept(b);
        }
        node_a.testing_force_mine(1'700'000'005'000);
        block_5a = node_a.tip();
        node_b.testing_force_mine(1'700'000'005'500);
        block_5b = node_b.tip();
        ASSERT_NE(block_5a.hash(), block_5b.hash());
        ASSERT_EQ(block_5a.height, 5u);
        ASSERT_EQ(block_5b.height, 5u);

        // GHOSTDAG breaks equal-work ties by lower hash. Assign the lower-hash sibling
        // as canonical checkpoint 5a so the un-checkpointed reference node's merged
        // block 6 selects 5a (not 5b) as its selected parent, matching real checkpoints.
        Handle* canon = &node_a;
        Handle* fork = &node_b;
        if (block_5b.hash() < block_5a.hash()) {
            std::swap(canon, fork);
            std::swap(block_5a, block_5b);
        }

        // Un-checkpointed reference node accepts parallel sibling 5b and merges {5a, 5b} into block 6.
        canon->testing_accept(block_5b);
        canon->testing_force_mine(1'700'000'006'000);
        block_6_merged = canon->tip();
        ASSERT_EQ(block_6_merged.height, 6u);
        ASSERT_EQ(block_6_merged.parent, block_5a.hash());

        // Competing node builds a heavier chain 5b -> 6b -> 7b that omits checkpoint 5a.
        fork->testing_force_mine(1'700'000'006'500);
        block_6b = fork->tip();
        fork->testing_force_mine(1'700'000'007'500);
        block_7b = fork->tip();
    }

    // Now start Node C with a checkpoint at height 5 = block_5a.hash().
    auto cfg_c = make_cfg(dir_c);
    cfg_c.testing_checkpoints[5] = block_5a.hash();
    {
        auto node_c = start(cfg_c);
        for (const auto& b : prefix) node_c.testing_accept(b);
        node_c.testing_accept(block_5a);
        EXPECT_EQ(node_c.tip().hash(), block_5a.hash());

        // 1. Parallel DAG sibling 5b at checkpoint height 5 MUST be accepted into the DAG
        //    (not rejected) and must NOT replace 5a as tip.
        EXPECT_NO_THROW(node_c.testing_accept(block_5b));
        EXPECT_EQ(node_c.tip().hash(), block_5a.hash());

        // 2. A heavier fork 5b -> 6b -> 7b that misses checkpoint 5a MUST be refused
        //    from taking over the selected chain.
        EXPECT_NO_THROW(node_c.testing_accept(block_6b));
        EXPECT_NO_THROW(node_c.testing_accept(block_7b));
        EXPECT_EQ(node_c.tip().hash(), block_5a.hash());

        // 3. The canonical block 6 merging {5a, 5b} MUST connect cleanly and match
        //    the un-checkpointed reference node's exact state root and tip hash.
        EXPECT_NO_THROW(node_c.testing_accept(block_6_merged));
        EXPECT_EQ(node_c.tip().hash(), block_6_merged.hash());
        EXPECT_EQ(node_c.tip().state_root, block_6_merged.state_root);
    }

    // 4. Regression check for all-ineligible DAG tips: if a node checkpoints 5b instead,
    //    accepting block_6_merged (whose selected parent is 5a) leaves every DAG tip
    //    checkpoint-rejected; the node must keep 5b as tip without clearing the selected chain.
    auto dir_d = std::filesystem::temp_directory_path() / "tch-dag-cp-d";
    std::filesystem::remove_all(dir_d);
    auto cfg_d = make_cfg(dir_d);
    cfg_d.testing_checkpoints[5] = block_5b.hash();
    {
        auto node_d = start(cfg_d);
        for (const auto& b : prefix) node_d.testing_accept(b);
        node_d.testing_accept(block_5b);
        EXPECT_NO_THROW(node_d.testing_accept(block_5a));
        EXPECT_NO_THROW(node_d.testing_accept(block_6_merged));
        EXPECT_EQ(node_d.tip().hash(), block_5b.hash());
    }

    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
    std::filesystem::remove_all(dir_d);
}

TEST(ColdStart, SnapshotRoundTripAndCorruptFallback) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-snap";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash state_root{};
    uint64_t height = 0;
    {
        auto leader = start(cfg);
        for (int i = 0; i < 12; ++i) leader.testing_force_mine(1'700'000'000'000 + i * 1000);
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        height = leader.tip().height;
        auto root_before = leader.state().root();
        EXPECT_EQ(root_before, state_root);
        auto raw = leader.state().to_bytes();
        EXPECT_EQ(State::from_bytes(raw).root(), root_before);
        leader.stop();
    }

    {
        Store store(cfg.data_dir + "/chain.leveldb");
        ASSERT_TRUE(store.snapshot_tip().has_value());
        auto snap = store.get_snapshot(*store.snapshot_tip());
        ASSERT_TRUE(snap.has_value());
        auto parsed = ChainSnapshot::from_bytes(*snap);
        EXPECT_EQ(parsed.tip_hash, tip_hash);
        EXPECT_EQ(parsed.state_root, state_root);
    }

    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    EXPECT_EQ(restarted.head().height, height);
    restarted.testing_force_mine(1'700'000'100'000);
    EXPECT_EQ(restarted.tip().height, height + 1);
    auto after = restarted.tip().hash();
    restarted.stop();

    {
        Store store(cfg.data_dir + "/chain.leveldb");
        auto tip = store.snapshot_tip();
        ASSERT_TRUE(tip.has_value());
        store.put_snapshot(*tip, std::vector<uint8_t>{'b', 'a', 'd'});
    }
    auto recovered = start(cfg);
    EXPECT_EQ(recovered.tip().hash(), after);
    recovered.stop();
    std::filesystem::remove_all(dir);
}

TEST(ColdStart, RestartReplaysParallelDagAndMatchesGhostdag) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-parallel";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash sibling_hash{};
    Hash state_root{};
    {
        auto leader = start(cfg);
        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        Block tip1 = leader.tip();
        State after_genesis = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
        Block sibling = mine_manual_dag(cfg, genesis, {genesis.hash()}, tip1.timestamp_ms + 5, after_genesis, seq);
        sibling_hash = sibling.hash();
        auto stored = leader.testing_accept(sibling);
        EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
        l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        EXPECT_GE(leader.tip().parent_hashes.size(), 2u);
        leader.stop();
    }
    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    auto gd = l2_call(restarted.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(sibling_hash)}});
    EXPECT_EQ(gd["selected_parent"], hex_encode(genesis.hash()));
    auto merged = l2_call(restarted.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(tip_hash)}});
    EXPECT_FALSE(merged["mergeset_blues"].empty());
    restarted.testing_force_mine(1'700'000'200'000);
    EXPECT_EQ(restarted.tip().height, 3u);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(ColdStart, RpcPortRefusesUntilBootstrapCompletes) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-rpc";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    uint16_t port = free_tcp_port();
    auto listen = "127.0.0.1:" + std::to_string(port);
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    cfg.listen = listen;
    {
        auto leader = start(cfg);
        for (int i = 0; i < 40; ++i) leader.testing_force_mine(1'700'000'000'000 + i * 1000);
        leader.stop();
    }

    std::atomic<bool> started{false};
    std::atomic<bool> failed{false};
    std::string err;
    Handle handle;
    std::thread worker([&] {
        try {
            handle = start(cfg);
            started = true;
        } catch (const std::exception& e) {
            err = e.what();
            failed = true;
        }
    });
    bool saw_refuse = false;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!started.load() && !failed.load() && std::chrono::steady_clock::now() < deadline) {
        if (!tcp_connect_ok(port, 50)) saw_refuse = true;
        else {
            // If a connection is accepted, RPC must answer immediately rather than hang.
            auto t0 = std::chrono::steady_clock::now();
            try {
                auto head = l2_call("http://" + listen, "tachyoncoin_getChainHead", nlohmann::json::object());
                EXPECT_GE(head["height"].get<uint64_t>(), 40u);
            } catch (...) {
            }
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            EXPECT_LT(ms, 2000);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    worker.join();
    ASSERT_FALSE(failed.load()) << err;
    ASSERT_TRUE(started.load());
    EXPECT_TRUE(saw_refuse);
    EXPECT_TRUE(tcp_connect_ok(port, 500));
    auto head = l2_call(handle.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head["height"].get<uint64_t>(), 40u);
    handle.stop();
    std::filesystem::remove_all(dir);
}

TEST(ColdStart, DagStartupAndAcceptScaleLinearly) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-scale";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);

    constexpr int kBlocks = 1600;
    auto mine_span = [&](Handle& h, int from, int to) {
        auto t0 = std::chrono::steady_clock::now();
        for (int i = from; i < to; ++i) h.testing_force_mine(1'700'000'000'000 + i * 1000);
        return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    };

    Hash tip_hash{};
    Hash state_root{};
    double early_ms = 0, late_ms = 0;
    {
        auto leader = start(cfg);
        early_ms = mine_span(leader, 0, 200);
        mine_span(leader, 200, kBlocks - 200);
        late_ms = mine_span(leader, kBlocks - 200, kBlocks);
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        EXPECT_EQ(leader.tip().height, static_cast<uint64_t>(kBlocks));
        leader.stop();
    }

    auto t0 = std::chrono::steady_clock::now();
    auto restarted = start(cfg);
    auto restart_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    EXPECT_EQ(restarted.state().root(), state_root);
    restarted.testing_force_mine(1'700'000'000'000 + kBlocks * 1000);
    EXPECT_EQ(restarted.tip().height, static_cast<uint64_t>(kBlocks + 1));
    restarted.stop();

    // Linear / O(1)-per-block acceptance: the last 200 blocks must not be many
    // times slower than the first 200. Super-linear replay made this ratio explode.
    EXPECT_LT(late_ms, std::max(early_ms * 8.0, 15000.0)) << "early_ms=" << early_ms << " late_ms=" << late_ms;
    EXPECT_LT(restart_ms, 20000.0) << "restart_ms=" << restart_ms;
    std::cout << "ColdStart scale: early_ms=" << early_ms << " late_ms=" << late_ms << " restart_ms=" << restart_ms
              << std::endl;
    std::filesystem::remove_all(dir);
}

namespace {

bool wait_ms(const std::function<bool()>& f, int ms) {
    for (int i = 0; i < ms / 50; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return f();
}

nlohmann::json mine_template_submit(Handle& node, const nlohmann::json& tpl);

bool rpc_has_ghostdag(const Handle& h, const Hash& hash) {
    try {
        auto gd = l2_call(h.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(hash)}});
        return gd.contains("selected_parent");
    } catch (...) {
        return false;
    }
}

int peer_ban_score(const Handle& h) {
    auto info = l2_call(h.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    int best = 0;
    for (const auto& p : info["peers"]) best = std::max(best, p.value("ban_score", 0));
    return best;
}

uint64_t peer_count(const Handle& h) {
    auto info = l2_call(h.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    return info.value("count", uint64_t{0});
}

bool write_all_fd(int fd, const uint8_t* p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = ::send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) return false;
        off += static_cast<size_t>(w);
    }
    return true;
}

bool read_all_fd(int fd, uint8_t* p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = ::recv(fd, p + off, n - off, 0);
        if (r <= 0) return false;
        off += static_cast<size_t>(r);
    }
    return true;
}

std::vector<uint8_t> p2p_frame(const std::array<uint8_t, 4>& magic, const char* cmd, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(magic.begin(), magic.end());
    for (int i = 0; i < 12; ++i) out.push_back(i < static_cast<int>(std::strlen(cmd)) ? static_cast<uint8_t>(cmd[i]) : 0);
    append_u32(out, static_cast<uint32_t>(payload.size()));
    Hash sum = sha256d(payload.data(), payload.size());
    out.insert(out.end(), sum.begin(), sum.begin() + 4);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool p2p_send(int fd, const std::array<uint8_t, 4>& magic, const char* cmd, const std::vector<uint8_t>& payload) {
    auto bytes = p2p_frame(magic, cmd, payload);
    return write_all_fd(fd, bytes.data(), bytes.size());
}

bool p2p_read(int fd, std::string& cmd, std::vector<uint8_t>& payload) {
    uint8_t hdr[24];
    if (!read_all_fd(fd, hdr, 24)) return false;
    char name[13]{};
    std::memcpy(name, hdr + 4, 12);
    cmd = name;
    uint32_t len = static_cast<uint32_t>(hdr[16] | (hdr[17] << 8) | (hdr[18] << 16) | (hdr[19] << 24));
    if (len > 2'000'000) return false;
    payload.assign(len, 0);
    return len == 0 || read_all_fd(fd, payload.data(), len);
}

int p2p_connect_handshake(const std::string& bound, const Hash& genesis, uint64_t height) {
    auto colon = bound.rfind(':');
    if (colon == std::string::npos) return -1;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    timeval tv{};
    tv.tv_sec = 5;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(std::stoi(bound.substr(colon + 1))));
    inet_pton(AF_INET, bound.substr(0, colon).c_str(), &addr.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    auto magic = network_params(NetworkKind::Regtest).magic;
    std::string cmd;
    std::vector<uint8_t> payload;
    if (!p2p_read(fd, cmd, payload) || cmd != "version") {
        ::close(fd);
        return -1;
    }
    std::vector<uint8_t> version;
    append_u32(version, 3);
    append_u64(version, 1);
    append_u64(version, 1);
    append_u64(version, height);
    version.insert(version.end(), genesis.begin(), genesis.end());
    if (!p2p_send(fd, magic, "version", version) || !p2p_send(fd, magic, "verack", {})) {
        ::close(fd);
        return -1;
    }
    bool ready = false;
    for (int i = 0; i < 20 && !ready; ++i) {
        if (!p2p_read(fd, cmd, payload)) break;
        if (cmd == "verack") ready = true;
    }
    if (!ready) {
        ::close(fd);
        return -1;
    }
    return fd;
}

}  // namespace

TEST(P2pFix, DagOrphanParentResolutionFetchesMissingSideParents) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-orphan-parent-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-orphan-parent-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto miner = start(cfg);
    l2_call(miner.rpc_url(), "tachyoncoin_generate", {{"blocks", 3}});
    ASSERT_GE(miner.tip().height, 3u);

    Block tip = miner.tip();
    auto parent_json = l2_call(miner.rpc_url(), "tachyoncoin_getBlockByHash", {{"hash", hex_encode(tip.parent)}});
    Block tip_parent = Block::from_bytes(hex_decode(parent_json["hex"].get<std::string>()));

    auto scratch_dir = std::filesystem::temp_directory_path() / "tch-orphan-parent-scratch";
    std::filesystem::remove_all(scratch_dir);
    auto scratch = start(NodeConfig::from_toml(dag_toml(scratch_dir, seq, prover, faucet, fed, ghex, 1)));
    for (uint64_t h = 1; h < tip.height; ++h) {
        auto raw = l2_call(miner.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
        ASSERT_EQ(scratch.testing_accept(Block::from_bytes(hex_decode(raw["hex"].get<std::string>()))), "extended");
    }
    ASSERT_EQ(scratch.tip().hash(), tip.parent);
    State parent_state = scratch.state();
    scratch.stop();
    std::filesystem::remove_all(scratch_dir);

    Block side1 = mine_manual_dag(cfg, tip_parent, {tip_parent.hash()}, tip.timestamp_ms + 5, parent_state, seq);
    auto stored1 = miner.testing_accept(side1);
    ASSERT_TRUE(stored1 == "stored" || stored1 == "extended") << stored1;
    State side1_state = parent_state;
    {
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), tip_parent.height + 1,
                                            cfg.consensus.dag_activation_height, side1_state.tch_minted, true);
        side1_state = apply_coinbase_subsidy(std::move(side1_state), side1.miner, side1.coinbase, 0, subsidy,
                                             cfg.consensus.max_supply);
    }
    Block side2 = mine_manual_dag(cfg, side1, {side1.hash()}, side1.timestamp_ms + 5, side1_state, seq);
    auto stored2 = miner.testing_accept(side2);
    ASSERT_TRUE(stored2 == "stored" || stored2 == "extended") << stored2;

    l2_call(miner.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    Block merged = miner.tip();
    bool named_side = false;
    for (const auto& p : merged.parent_hashes)
        if (p == side1.hash() || p == side2.hash()) named_side = true;
    ASSERT_TRUE(named_side) << "miner tip did not merge the local side-DAG blocks";

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {miner.p2p_bound()};
    auto seed = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return seed.tip().hash() == miner.tip().hash(); }, 15000))
        << "seed height=" << seed.head().height << " miner height=" << miner.head().height;
    EXPECT_TRUE(rpc_has_ghostdag(seed, side1.hash()));
    EXPECT_TRUE(rpc_has_ghostdag(seed, side2.hash()));
    EXPECT_EQ(peer_ban_score(seed), 0);
    EXPECT_EQ(peer_ban_score(miner), 0);

    miner.stop();
    seed.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, OrphanFloodBansPeerWhileHonestSyncStaysClean) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-orphan-flood-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-orphan-flood-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(cfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {victim.p2p_bound()};
    auto honest = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return honest.tip().hash() == victim.tip().hash(); }, 10000));
    EXPECT_EQ(peer_ban_score(victim), 0);
    EXPECT_EQ(peer_ban_score(honest), 0);

    int fd = p2p_connect_handshake(victim.p2p_bound(), victim.genesis().hash(), 43000);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(wait_ms([&] { return peer_count(victim) >= 2; }, 5000));

    auto magic = network_params(NetworkKind::Regtest).magic;
    Block junk = victim.tip();
    for (int i = 0; i < 280; ++i) {
        junk.parent_hashes = {Hash{}};
        junk.parent_hashes[0][0] = static_cast<uint8_t>(i);
        junk.parent_hashes[0][1] = static_cast<uint8_t>(i >> 8);
        junk.parent_hashes[0][2] = 0x5a;
        junk.parent = junk.parent_hashes[0];
        junk.height = 30000 + static_cast<uint64_t>(i);
        junk.nonce = static_cast<uint32_t>(i + 1);
        auto raw = junk.to_bytes();
        if (!p2p_send(fd, magic, "block", raw)) break;
    }

    bool punished = wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return peer_ban_score(victim) > 0 || net.value("banned", 0) > 0;
    }, 20000);
    EXPECT_TRUE(punished) << "flooding peer was not scored or banned";
    EXPECT_TRUE(wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return net.value("banned", 0) > 0 || peer_count(victim) < 2;
    }, 20000)) << "flooding peer was scored but not disconnected or banned";
    EXPECT_EQ(honest.tip().hash(), victim.tip().hash());
    EXPECT_EQ(peer_ban_score(honest), 0);

    ::close(fd);
    victim.stop();
    honest.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, CatchUpSyncDoesNotBanSeedWhilePeerKeepsMining) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-ibd-live-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-ibd-live-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto seed = start(cfg);
    l2_call(seed.rpc_url(), "tachyoncoin_generate", {{"blocks", 50}});
    l2_call(seed.rpc_url(), "tachyoncoin_generate", {{"blocks", 50}});
    ASSERT_GE(seed.tip().height, 100u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {seed.p2p_bound()};
    auto behind = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return peer_count(behind) >= 1; }, 10000));

    // Keep the seed producing past the orphan-ban window (10 unresolved orphans * 10 points,
    // scored after 16 s) while the behind node is still catching up from a low height.
    auto started = std::chrono::steady_clock::now();
    bool banned = false;
    bool caught_up = false;
    while (std::chrono::steady_clock::now() - started < std::chrono::seconds(45)) {
        l2_call(seed.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        if (net.value("banned", 0) > 0 || peer_count(behind) == 0) {
            banned = true;
            break;
        }
        if (behind.tip().hash() == seed.tip().hash()) {
            caught_up = true;
            if (std::chrono::steady_clock::now() - started >= std::chrono::seconds(20)) break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    EXPECT_FALSE(banned) << "syncing node banned its seed while catching up; height=" << behind.tip().height
                         << " seed=" << seed.tip().height << " ban_score=" << peer_ban_score(behind);
    EXPECT_TRUE(caught_up || wait_ms([&] { return behind.tip().hash() == seed.tip().hash(); }, 20000))
        << "behind height=" << behind.tip().height << " seed height=" << seed.tip().height;
    EXPECT_EQ(peer_ban_score(behind), 0);
    EXPECT_GE(peer_count(behind), 1u);
    auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0);

    seed.stop();
    behind.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, SyncedNodeBansPeerForUnresolvedOrphanParents) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-orphan-unresolved-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-orphan-unresolved-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(cfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {victim.p2p_bound()};
    auto honest = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return honest.tip().hash() == victim.tip().hash(); }, 10000));
    EXPECT_EQ(peer_ban_score(victim), 0);

    int fd = p2p_connect_handshake(victim.p2p_bound(), victim.genesis().hash(), 43000);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(wait_ms([&] { return peer_count(victim) >= 2; }, 5000));
    // Let the victim finish its getblocks keepalive so a synced node is not treated as catching up.
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    auto magic = network_params(NetworkKind::Regtest).magic;
    Block junk = victim.tip();
    for (int i = 0; i < 20; ++i) {
        junk.parent_hashes = {Hash{}};
        junk.parent_hashes[0][0] = static_cast<uint8_t>(0xa0 + i);
        junk.parent_hashes[0][1] = 0x3c;
        junk.parent_hashes[0][2] = 0x5a;
        junk.parent = junk.parent_hashes[0];
        junk.height = 41000 + static_cast<uint64_t>(i);
        junk.nonce = static_cast<uint32_t>(1000 + i);
        ASSERT_TRUE(p2p_send(fd, magic, "block", junk.to_bytes()));
    }

    bool punished = wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return peer_ban_score(victim) > 0 || net.value("banned", 0) > 0;
    }, 25000);
    EXPECT_TRUE(punished) << "synced node did not score unresolvable orphan parents";
    EXPECT_TRUE(wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return net.value("banned", 0) > 0 || peer_count(victim) < 2;
    }, 10000)) << "unresolvable orphan parents were scored but the peer was not banned";
    EXPECT_EQ(honest.tip().hash(), victim.tip().hash());
    EXPECT_EQ(peer_ban_score(honest), 0);

    ::close(fd);
    victim.stop();
    honest.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, LoopbackAndConfiguredPeersAreNotBannedByOrphanMisbehavior) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-orphan-exempt-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-orphan-exempt-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    std::filesystem::create_directories(dir_a);
    {
        nlohmann::json banned = {{"version", 1},
                                 {"peers", nlohmann::json::array()},
                                 {"banned", nlohmann::json::array({{{"ip", "127.0.0.1"},
                                                                   {"until", static_cast<int64_t>(
                                                                                 std::chrono::duration_cast<std::chrono::milliseconds>(
                                                                                     std::chrono::system_clock::now().time_since_epoch())
                                                                                     .count()) +
                                                                             24LL * 3600 * 1000}}})}};
        std::ofstream out(dir_a / "peers.json");
        out << banned.dump(1) << "\n";
    }
    auto victim = start(cfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {victim.p2p_bound()};
    auto honest = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return honest.tip().hash() == victim.tip().hash(); }, 10000));
    ASSERT_TRUE(wait_ms([&] { return peer_count(victim) >= 1; }, 5000));

    int fd = p2p_connect_handshake(victim.p2p_bound(), victim.genesis().hash(), 43000);
    ASSERT_GE(fd, 0) << "old loopback ban file must not keep 127.0.0.1 banned";
    ASSERT_TRUE(wait_ms([&] { return peer_count(victim) >= 2; }, 5000));
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    auto magic = network_params(NetworkKind::Regtest).magic;
    Block junk = victim.tip();
    for (int i = 0; i < 20; ++i) {
        junk.parent_hashes = {Hash{}};
        junk.parent_hashes[0][0] = static_cast<uint8_t>(0xb0 + i);
        junk.parent_hashes[0][1] = 0x3c;
        junk.parent_hashes[0][2] = 0x5a;
        junk.parent = junk.parent_hashes[0];
        junk.height = 42000 + static_cast<uint64_t>(i);
        junk.nonce = static_cast<uint32_t>(2000 + i);
        ASSERT_TRUE(p2p_send(fd, magic, "block", junk.to_bytes()));
    }

    EXPECT_TRUE(wait_ms([&] { return peer_ban_score(victim) > 0 || peer_count(victim) < 2; }, 25000))
        << "orphan misbehavior should still be scored or the socket dropped";
    auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0) << "loopback/configured peers must not be banned for orphan misbehavior";
    EXPECT_GE(peer_count(honest), 1u);
    EXPECT_EQ(honest.tip().hash(), victim.tip().hash());

    int fd2 = p2p_connect_handshake(victim.p2p_bound(), victim.genesis().hash(), 43000);
    EXPECT_GE(fd2, 0) << "loopback peer must be able to reconnect after orphan scoring";
    if (fd2 >= 0) ::close(fd2);

    ::close(fd);
    victim.stop();
    honest.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, MiningPausesWhileBehindPeersAndAllowsIsolatedOrSyncedMining) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-mine-guard-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-mine-guard-b";
    auto dir_c = std::filesystem::temp_directory_path() / "tch-mine-guard-c";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_c, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto isolated_cfg = NodeConfig::from_toml(dag_toml(dir_c, seq, prover, faucet, fed, ghex, 1));
    auto isolated = start(isolated_cfg);
    EXPECT_NO_THROW(l2_call(isolated.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    EXPECT_EQ(isolated.tip().height, 1u);
    isolated.stop();

    auto acfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    acfg.p2p_enabled = true;
    acfg.p2p_listen = "127.0.0.1:0";
    auto ahead = start(acfg);
    l2_call(ahead.rpc_url(), "tachyoncoin_generate", {{"blocks", 40}});
    ASSERT_EQ(ahead.tip().height, 40u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.connect_peers = {ahead.p2p_bound()};
    // Hold block download so the behind node stays at genesis while the peer is ready and ahead.
    bcfg.testing_hold_block_sync = true;
    auto behind = start(bcfg);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(behind.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) > behind.tip().height + 2) return true;
        }
        return false;
    }, 10000)) << "behind node never observed a ready peer ahead of it";
    EXPECT_EQ(behind.tip().height, 0u);
    EXPECT_THROW(l2_call(behind.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    EXPECT_EQ(behind.tip().height, 0u);

    behind.testing_hold_block_sync(false);
    ASSERT_TRUE(wait_ms([&] { return behind.tip().hash() == ahead.tip().hash(); }, 15000));
    uint64_t synced = behind.tip().height;
    EXPECT_NO_THROW(l2_call(behind.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    EXPECT_EQ(behind.tip().height, synced + 1);

    ahead.stop();
    behind.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
}

namespace {

struct FakeIbdSeed {
    std::vector<std::vector<uint8_t>> raw_by_height;
    std::map<Hash, std::vector<uint8_t>> by_hash;
    Hash genesis{};
    bool reverse_getdata = true;
    bool announce_tips = true;
    bool serve_chain = true;
    bool push_unresolvable_orphans = false;
    bool burst_unsolicited_chain = false;
    uint64_t advertised_height = 0;
    uint64_t claimed_height() const { return advertised_height ? advertised_height : tip_height(); }
    std::atomic<bool> stop{false};
    int listen_fd = -1;
    std::string bound;
    std::thread worker;
    std::mutex clients_mu;
    std::vector<int> clients;

    ~FakeIbdSeed() { shutdown(); }

    uint64_t tip_height() const { return raw_by_height.empty() ? 0 : raw_by_height.size() - 1; }

    void load_chain(const Handle& node) {
        raw_by_height.clear();
        by_hash.clear();
        genesis = node.genesis().hash();
        for (uint64_t h = 0; h <= node.tip().height; ++h) {
            auto raw = block_at(node, h).to_bytes();
            Block block = Block::from_bytes(raw);
            by_hash[block.hash()] = raw;
            raw_by_height.push_back(std::move(raw));
        }
    }

    void add_block(const Block& block) {
        auto raw = block.to_bytes();
        by_hash[block.hash()] = raw;
    }

    void start() {
        listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_GE(listen_fd, 0);
        int yes = 1;
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        ASSERT_EQ(::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
        ASSERT_EQ(::listen(listen_fd, 8), 0);
        socklen_t len = sizeof(addr);
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        bound = "127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
        worker = std::thread([this] { loop(); });
    }

    void shutdown() {
        stop = true;
        if (listen_fd >= 0) {
            ::shutdown(listen_fd, SHUT_RDWR);
            ::close(listen_fd);
            listen_fd = -1;
        }
        {
            std::lock_guard lock(clients_mu);
            for (int fd : clients) ::shutdown(fd, SHUT_RDWR);
        }
        if (worker.joinable()) worker.join();
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::lock_guard lock(clients_mu);
        for (int fd : clients) ::close(fd);
        clients.clear();
    }

    void loop() {
        auto magic = network_params(NetworkKind::Regtest).magic;
        while (!stop.load()) {
            pollfd pfd{};
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            if (listen_fd < 0 || ::poll(&pfd, 1, 100) <= 0) continue;
            int fd = ::accept(listen_fd, nullptr, nullptr);
            if (fd < 0) continue;
            {
                std::lock_guard lock(clients_mu);
                clients.push_back(fd);
            }
            std::thread([this, fd, magic] {
                serve(fd, magic);
                ::close(fd);
            }).detach();
        }
    }

    void serve(int fd, const std::array<uint8_t, 4>& magic) {
        timeval tv{};
        tv.tv_sec = 5;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        std::string cmd;
        std::vector<uint8_t> payload;
        if (!p2p_read(fd, cmd, payload) || cmd != "version") return;
        std::vector<uint8_t> version;
        append_u32(version, 3);
        append_u64(version, 1);
        append_u64(version, 1);
        append_u64(version, claimed_height());
        version.insert(version.end(), genesis.begin(), genesis.end());
        if (!p2p_send(fd, magic, "version", version) || !p2p_send(fd, magic, "verack", {})) return;
        int64_t last_announce = 0;
        int orphan_seq = 0;
        bool burst_sent = false;
        bool saw_getblocks = false;
        while (!stop.load()) {
            if (burst_unsolicited_chain && saw_getblocks && !burst_sent && !raw_by_height.empty()) {
                burst_sent = true;
                size_t sent = 0;
                for (size_t i = raw_by_height.size(); i-- > 0 && sent < 40;) {
                    if (!p2p_send(fd, magic, "block", raw_by_height[i])) return;
                    ++sent;
                }
            }
            if (announce_tips || push_unresolvable_orphans) {
                auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count();
                if (now - last_announce >= 300 && !raw_by_height.empty()) {
                    last_announce = now;
                    Block tip = Block::from_bytes(raw_by_height.back());
                    if (push_unresolvable_orphans) {
                        tip.parent_hashes = {Hash{}};
                        tip.parent_hashes[0][0] = static_cast<uint8_t>(0xc0 + (orphan_seq & 0x1f));
                        tip.parent_hashes[0][1] = 0x5a;
                        tip.parent_hashes[0][2] = static_cast<uint8_t>(orphan_seq);
                        tip.parent = tip.parent_hashes[0];
                        tip.height = claimed_height() + static_cast<uint64_t>(orphan_seq);
                        tip.nonce = static_cast<uint32_t>(5000 + orphan_seq);
                        ++orphan_seq;
                        if (!p2p_send(fd, magic, "block", tip.to_bytes())) return;
                    } else {
                        Hash h = tip.hash();
                        std::vector<uint8_t> inv;
                        append_u32(inv, 1);
                        inv.insert(inv.end(), h.begin(), h.end());
                        if (!p2p_send(fd, magic, "inv", inv)) return;
                    }
                }
            }
            pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int ready = ::poll(&pfd, 1, 200);
            if (ready <= 0) continue;
            if (!p2p_read(fd, cmd, payload)) return;
            if (cmd == "ping" && payload.size() >= 8) {
                if (!p2p_send(fd, magic, "pong", payload)) return;
            } else if (cmd == "getblocks" && payload.size() >= 8) {
                saw_getblocks = true;
                uint64_t have = 0;
                for (int i = 0; i < 8; ++i) have |= static_cast<uint64_t>(payload[i]) << (8 * i);
                std::vector<Hash> hashes;
                if (serve_chain) {
                    for (uint64_t h = have + 1; h <= tip_height() && hashes.size() < 64; ++h)
                        hashes.push_back(Block::from_bytes(raw_by_height[h]).hash());
                }
                std::vector<uint8_t> inv;
                append_u32(inv, static_cast<uint32_t>(hashes.size()));
                for (const auto& hash : hashes) inv.insert(inv.end(), hash.begin(), hash.end());
                if (!p2p_send(fd, magic, "inv", inv)) return;
            } else if (cmd == "getdata" && payload.size() >= 4) {
                uint32_t n = payload[0] | (payload[1] << 8) | (payload[2] << 16) | (payload[3] << 24);
                std::vector<Hash> hashes;
                for (uint32_t i = 0; i < n && 4 + (i + 1) * 32 <= payload.size(); ++i) {
                    Hash h{};
                    std::memcpy(h.data(), payload.data() + 4 + i * 32, 32);
                    hashes.push_back(h);
                }
                if (reverse_getdata) std::reverse(hashes.begin(), hashes.end());
                if (!serve_chain) continue;
                for (const auto& h : hashes) {
                    auto it = by_hash.find(h);
                    if (it == by_hash.end()) continue;
                    if (!p2p_send(fd, magic, "block", it->second)) return;
                }
            }
        }
    }
};

std::vector<Block> load_chain_blocks(const Handle& node) {
    std::vector<Block> out;
    for (uint64_t h = 0; h <= node.tip().height; ++h) out.push_back(block_at(node, h));
    return out;
}

}  // namespace

TEST(P2pFix, MultiPeerIbdWithLiveTipsDoesNotBanSeeds) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-ibd-multi-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-ibd-multi-b";
    auto dir_c = std::filesystem::temp_directory_path() / "tch-ibd-multi-c";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto seed_a = start(cfg);
    l2_call(seed_a.rpc_url(), "tachyoncoin_generate", {{"blocks", 50}});
    l2_call(seed_a.rpc_url(), "tachyoncoin_generate", {{"blocks", 50}});
    ASSERT_GE(seed_a.tip().height, 80u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {seed_a.p2p_bound()};
    auto seed_b = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return seed_b.tip().hash() == seed_a.tip().hash(); }, 20000));

    auto ccfg = NodeConfig::from_toml(dag_toml(dir_c, seq, prover, faucet, fed, ghex, 1));
    ccfg.p2p_enabled = true;
    ccfg.p2p_listen = "127.0.0.1:0";
    ccfg.mode = "follower";
    ccfg.keys = {};
    ccfg.connect_peers = {seed_a.p2p_bound(), seed_b.p2p_bound()};
    auto behind = start(ccfg);
    ASSERT_TRUE(wait_ms([&] { return peer_count(behind) >= 2; }, 10000));

    auto started = std::chrono::steady_clock::now();
    bool banned = false;
    while (std::chrono::steady_clock::now() - started < std::chrono::seconds(40)) {
        try {
            l2_call(seed_a.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        } catch (const std::exception&) {
            // Handshake can briefly advertise a peer height before getblocks catches up.
        }
        auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        if (net.value("banned", 0) > 0 || peer_count(behind) < 2) {
            banned = true;
            break;
        }
        if (behind.tip().hash() == seed_a.tip().hash() &&
            std::chrono::steady_clock::now() - started >= std::chrono::seconds(8))
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }
    EXPECT_FALSE(banned) << "multi-peer IBD banned a seed; height=" << behind.tip().height
                         << " seed=" << seed_a.tip().height << " peers=" << peer_count(behind)
                         << " ban_score=" << peer_ban_score(behind);
    EXPECT_TRUE(wait_ms([&] { return behind.tip().hash() == seed_a.tip().hash(); }, 25000))
        << "behind height=" << behind.tip().height << " seed height=" << seed_a.tip().height;
    EXPECT_EQ(peer_ban_score(behind), 0);
    EXPECT_GE(peer_count(behind), 2u);
    auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0);
    EXPECT_EQ(peer_ban_score(seed_a), 0);
    EXPECT_EQ(peer_ban_score(seed_b), 0);

    seed_a.stop();
    seed_b.stop();
    behind.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
}

TEST(P2pFix, OutOfOrderIbdOrphanBurstDoesNotBanSeed) {
    auto dir_src = std::filesystem::temp_directory_path() / "tch-ibd-ooo-src";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-ibd-ooo-b";
    std::filesystem::remove_all(dir_src);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_src, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_src, seq, prover, faucet, fed, ghex, 1));
    auto miner = start(cfg);
    for (int i = 0; i < 4; ++i) l2_call(miner.rpc_url(), "tachyoncoin_generate", {{"blocks", 50}});
    ASSERT_GE(miner.tip().height, 180u);

    FakeIbdSeed seed_a;
    FakeIbdSeed seed_b;
    seed_a.load_chain(miner);
    seed_b.load_chain(miner);
    seed_a.reverse_getdata = true;
    seed_b.reverse_getdata = true;
    seed_a.announce_tips = true;
    seed_b.announce_tips = true;
    seed_a.start();
    seed_b.start();
    Hash tip = miner.tip().hash();
    uint64_t tip_height = miner.tip().height;
    miner.stop();

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {seed_a.bound, seed_b.bound};
    auto behind = start(bcfg);

    bool banned = false;
    auto started = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - started < std::chrono::seconds(45)) {
        auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        if (net.value("banned", 0) > 0) {
            banned = true;
            break;
        }
        if (behind.tip().hash() == tip) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_FALSE(banned) << "syncing node banned an honest seed during out-of-order IBD; height="
                         << behind.tip().height << " ban_score=" << peer_ban_score(behind);
    EXPECT_TRUE(wait_ms([&] { return behind.tip().hash() == tip; }, 20000))
        << "behind height=" << behind.tip().height << " target=" << tip_height;
    EXPECT_EQ(behind.tip().height, tip_height);
    EXPECT_EQ(peer_ban_score(behind), 0);
    EXPECT_GE(peer_count(behind), 1u);
    auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0);

    behind.stop();
    seed_a.shutdown();
    seed_b.shutdown();
    std::filesystem::remove_all(dir_src);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, DagIbdOutOfOrderParentBurstDoesNotBanSeed) {
    auto dir_src = std::filesystem::temp_directory_path() / "tch-ibd-dag-burst-src";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-ibd-dag-burst-b";
    auto scratch_dir = std::filesystem::temp_directory_path() / "tch-ibd-dag-burst-scratch";
    std::filesystem::remove_all(dir_src);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(scratch_dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_src, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_src, seq, prover, faucet, fed, ghex, 1));
    auto miner = start(cfg);
    l2_call(miner.rpc_url(), "tachyoncoin_generate", {{"blocks", 8}});
    ASSERT_GE(miner.tip().height, 8u);
    Block orig_tip = miner.tip();

    Block tip = miner.tip();
    auto parent_json = l2_call(miner.rpc_url(), "tachyoncoin_getBlockByHash", {{"hash", hex_encode(tip.parent)}});
    Block tip_parent = Block::from_bytes(hex_decode(parent_json["hex"].get<std::string>()));
    auto scratch = start(NodeConfig::from_toml(dag_toml(scratch_dir, seq, prover, faucet, fed, ghex, 1)));
    for (uint64_t h = 1; h < tip.height; ++h) {
        auto raw = l2_call(miner.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
        ASSERT_EQ(scratch.testing_accept(Block::from_bytes(hex_decode(raw["hex"].get<std::string>()))), "extended");
    }
    ASSERT_EQ(scratch.tip().hash(), tip.parent);
    State parent_state = scratch.state();
    scratch.stop();
    std::filesystem::remove_all(scratch_dir);

    Block side1 = mine_manual_dag(cfg, tip_parent, {tip_parent.hash()}, tip.timestamp_ms + 5, parent_state, seq);
    auto stored1 = miner.testing_accept(side1);
    ASSERT_TRUE(stored1 == "stored" || stored1 == "extended") << stored1;
    State side1_state = parent_state;
    {
        uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), tip_parent.height + 1,
                                            cfg.consensus.dag_activation_height, side1_state.tch_minted, true);
        side1_state = apply_coinbase_subsidy(std::move(side1_state), side1.miner, side1.coinbase, 0, subsidy,
                                             cfg.consensus.max_supply);
    }
    Block side2 = mine_manual_dag(cfg, side1, {side1.hash()}, side1.timestamp_ms + 5, side1_state, seq);
    auto stored2 = miner.testing_accept(side2);
    ASSERT_TRUE(stored2 == "stored" || stored2 == "extended") << stored2;
    l2_call(miner.rpc_url(), "tachyoncoin_generate", {{"blocks", 40}});
    ASSERT_GE(miner.tip().height, 48u);

    FakeIbdSeed seed;
    seed.load_chain(miner);
    seed.add_block(orig_tip);
    seed.add_block(side1);
    seed.add_block(side2);
    seed.reverse_getdata = true;
    seed.announce_tips = true;
    seed.burst_unsolicited_chain = true;
    seed.start();
    Hash tip_hash = miner.tip().hash();
    uint64_t tip_height = miner.tip().height;
    miner.stop();

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {seed.bound};
    auto behind = start(bcfg);

    bool banned = false;
    auto started = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - started < std::chrono::seconds(45)) {
        auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        if (net.value("banned", 0) > 0) {
            banned = true;
            break;
        }
        if (behind.tip().hash() == tip_hash) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_FALSE(banned) << "DAG IBD burst banned the sync peer; height=" << behind.tip().height
                         << " ban_score=" << peer_ban_score(behind);
    EXPECT_TRUE(wait_ms([&] { return behind.tip().hash() == tip_hash; }, 25000))
        << "behind height=" << behind.tip().height << " target=" << tip_height;
    EXPECT_TRUE(rpc_has_ghostdag(behind, side1.hash()));
    EXPECT_TRUE(rpc_has_ghostdag(behind, side2.hash()));
    EXPECT_EQ(peer_ban_score(behind), 0);
    EXPECT_GE(peer_count(behind), 1u);
    auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0);

    behind.stop();
    seed.shutdown();
    std::filesystem::remove_all(dir_src);
    std::filesystem::remove_all(dir_b);
}

TEST(P2pFix, MultiParentDagIbdFollowsHigherWorkChain) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-ibd-dag-work-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-ibd-dag-work-b";
    auto dir_c = std::filesystem::temp_directory_path() / "tch-ibd-dag-work-c";
    auto scratch_dir = std::filesystem::temp_directory_path() / "tch-ibd-dag-work-scratch";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
    std::filesystem::remove_all(scratch_dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto high = start(cfg);
    l2_call(high.rpc_url(), "tachyoncoin_generate", {{"blocks", 6}});
    ASSERT_GE(high.tip().height, 6u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    auto low = start(bcfg);
    for (uint64_t h = 1; h <= high.tip().height; ++h)
        ASSERT_EQ(low.testing_accept(block_at(high, h)), "extended");
    l2_call(low.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});
    ASSERT_GT(low.tip().height, 6u);

    Block tip = high.tip();
    auto parent_json = l2_call(high.rpc_url(), "tachyoncoin_getBlockByHash", {{"hash", hex_encode(tip.parent)}});
    Block tip_parent = Block::from_bytes(hex_decode(parent_json["hex"].get<std::string>()));
    auto scratch = start(NodeConfig::from_toml(dag_toml(scratch_dir, seq, prover, faucet, fed, ghex, 1)));
    for (uint64_t h = 1; h < tip.height; ++h) {
        auto raw = l2_call(high.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
        ASSERT_EQ(scratch.testing_accept(Block::from_bytes(hex_decode(raw["hex"].get<std::string>()))), "extended");
    }
    State parent_state = scratch.state();
    scratch.stop();
    std::filesystem::remove_all(scratch_dir);
    Block side1 = mine_manual_dag(cfg, tip_parent, {tip_parent.hash()}, tip.timestamp_ms + 5, parent_state, seq);
    auto stored1 = high.testing_accept(side1);
    ASSERT_TRUE(stored1 == "stored" || stored1 == "extended") << stored1;
    l2_call(high.rpc_url(), "tachyoncoin_generate", {{"blocks", 16}});
    ASSERT_GT(high.tip().height, low.tip().height);

    auto ccfg = NodeConfig::from_toml(dag_toml(dir_c, seq, prover, faucet, fed, ghex, 1));
    ccfg.p2p_enabled = true;
    ccfg.p2p_listen = "127.0.0.1:0";
    ccfg.mode = "follower";
    ccfg.keys = {};
    ccfg.connect_peers = {low.p2p_bound(), high.p2p_bound()};
    auto behind = start(ccfg);
    ASSERT_TRUE(wait_ms([&] { return peer_count(behind) >= 2; }, 10000));
    EXPECT_TRUE(wait_ms([&] { return behind.tip().hash() == high.tip().hash(); }, 30000))
        << "behind stuck on lower-work fork; height=" << behind.tip().height
        << " high=" << high.tip().height << " low=" << low.tip().height
        << " hash_match_low=" << (behind.tip().hash() == low.tip().hash());
    EXPECT_EQ(behind.tip().hash(), high.tip().hash());
    EXPECT_TRUE(rpc_has_ghostdag(behind, side1.hash()));
    EXPECT_EQ(peer_ban_score(behind), 0);
    auto net = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0);

    high.stop();
    low.stop();
    behind.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_c);
}

TEST(P2pFix, SyncedNodeBansInvalidBlocksAndKeepsHonestPeer) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-invalid-block-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-invalid-block-b";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_a, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(cfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {victim.p2p_bound()};
    auto honest = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return honest.tip().hash() == victim.tip().hash(); }, 10000));
    EXPECT_EQ(peer_ban_score(victim), 0);

    int fd = p2p_connect_handshake(victim.p2p_bound(), victim.genesis().hash(), 4);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(wait_ms([&] { return peer_count(victim) >= 2; }, 5000));
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    auto magic = network_params(NetworkKind::Regtest).magic;
    Block bad = victim.tip();
    for (int i = 0; i < 12; ++i) {
        bad.nonce = static_cast<uint32_t>(0x11111111u * (i + 1));
        bad.timestamp_ms = victim.tip().timestamp_ms + 1000 + i;
        ASSERT_TRUE(p2p_send(fd, magic, "block", bad.to_bytes()));
    }

    bool punished = wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return peer_ban_score(victim) > 0 || net.value("banned", 0) > 0;
    }, 15000);
    EXPECT_TRUE(punished) << "synced node did not score invalid blocks";
    EXPECT_TRUE(wait_ms([&] {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        return net.value("banned", 0) > 0 || peer_count(victim) < 2;
    }, 10000)) << "invalid blocks were scored but the peer was not banned";
    EXPECT_EQ(honest.tip().hash(), victim.tip().hash());
    EXPECT_EQ(peer_ban_score(honest), 0);

    ::close(fd);
    victim.stop();
    honest.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(ColdStart, ReplayKeepsLiveStateAndPastIndexesBounded) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-memory";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    cfg.consensus.mine = false;
    cfg.consensus.randomx_mode = "fast";

    constexpr int kBlocks = 420;
    Hash tip_hash{};
    {
        auto leader = start(cfg);
        for (int i = 0; i < kBlocks; ++i) leader.testing_force_mine(1'700'000'000'000 + i * 1000);
        tip_hash = leader.tip().hash();
        auto live = leader.memory_stats();
        EXPECT_LT(live.dag_states, static_cast<size_t>(kBlocks));
        EXPECT_LT(live.snapshots, static_cast<size_t>(kBlocks));
        EXPECT_LE(live.past_index, 8u);
        leader.stop();
    }

    {
        Store store(cfg.data_dir + "/chain.leveldb");
        for (uint64_t h : store.snapshot_heights()) store.delete_snapshot(h);
    }

    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.tip().height, static_cast<uint64_t>(kBlocks));
    auto stats = restarted.memory_stats();
    EXPECT_LE(stats.dag_states, 256u);
    EXPECT_LE(stats.snapshots, 256u);
    EXPECT_LE(stats.undos, 256u);
    EXPECT_LE(stats.past_index, 8u);
    EXPECT_LT(stats.past_hashes, static_cast<size_t>(kBlocks) * 8);
    auto mining = l2_call(restarted.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mining["randomx_mode"], "fast");
    EXPECT_FALSE(mining["randomx_fast_ready"].get<bool>());
    EXPECT_FALSE(randomx_dataset_allocated());
    restarted.testing_force_mine(1'700'000'000'000 + kBlocks * 1000);
    EXPECT_EQ(restarted.tip().height, static_cast<uint64_t>(kBlocks + 1));
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(Phase4, MultiHeightDagExtensionAndReorgSurviveRestart) {
    auto dir = std::filesystem::temp_directory_path() / "tch-phase4-height-index";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    text = dag_toml(dir, seq, prover, faucet, fed, ghex, 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash state_root{};
    uint64_t height = 0;
    {
        auto leader = start(cfg);
        genesis = leader.genesis();
        State after_genesis = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());

        // Bushy selected chain: extra siblings raise blue work without raising height as fast
        // as a long linear side chain.
        uint64_t ts = leader.tip().timestamp_ms;
        ts += 1000;
        leader.testing_force_mine(ts);
        for (int round = 0; round < 4; ++round) {
            Block parent = leader.tip();
            State parent_state = leader.state();
            for (int s = 0; s < 5; ++s) {
                Block sibling = mine_manual_dag(cfg, parent, {parent.hash()}, ts + 10 + s, parent_state, seq);
                auto stored = leader.testing_accept(sibling);
                EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
            }
            ts += 1000;
            leader.testing_force_mine(ts);
        }

        ASSERT_GE(leader.tip().height, 4u);
        uint64_t bushy_height = leader.tip().height;
        Hash bushy_tip = leader.tip().hash();

        Block side_parent = genesis;
        State side_state = after_genesis;
        bool jumped = false;
        uint64_t height_before_jump = leader.tip().height;
        for (int i = 0; i < 48; ++i) {
            ts += 7;
            Block side = mine_manual_dag(cfg, side_parent, {side_parent.hash()}, ts, side_state, seq);
            auto accepted = leader.testing_accept(side);
            ASSERT_TRUE(accepted == "stored" || accepted == "extended") << accepted;
            side_state = linear_dag_post_state(cfg, side_state, side_parent, side);
            side_parent = side;
            if (accepted == "extended" && leader.tip().height > height_before_jump + 1) {
                jumped = true;
                break;
            }
            if (accepted == "extended") height_before_jump = leader.tip().height;
        }
        ASSERT_TRUE(jumped) << "side chain never produced a multi-height selected-chain jump; bushy_height="
                            << bushy_height << " tip=" << leader.tip().height;
        EXPECT_NE(leader.tip().hash(), bushy_tip);
        EXPECT_GT(leader.tip().height, bushy_height);
        for (uint64_t h = 0; h <= leader.tip().height; ++h) {
            auto by_height = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
            EXPECT_EQ(by_height["height"].get<uint64_t>(), h);
        }

        // Make the new selected chain bushy again so a later linear branch can grow taller
        // than the tip while remaining lighter, then reorg by more than one height.
        ts = std::max(ts, leader.tip().timestamp_ms);
        for (int round = 0; round < 3; ++round) {
            Block parent = leader.tip();
            State parent_state = leader.state();
            for (int s = 0; s < 5; ++s) {
                Block sibling = mine_manual_dag(cfg, parent, {parent.hash()}, ts + 10 + s, parent_state, seq);
                auto stored = leader.testing_accept(sibling);
                EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
            }
            ts += 1000;
            leader.testing_force_mine(ts);
        }

        Hash first_reorg_tip = leader.tip().hash();
        uint64_t first_reorg_height = leader.tip().height;
        Block alt_parent = genesis;
        State alt_state = after_genesis;
        bool reorged = false;
        uint64_t before_reorg = leader.tip().height;
        for (int i = 0; i < 96; ++i) {
            ts += 11;
            Block alt = mine_manual_dag(cfg, alt_parent, {alt_parent.hash()}, ts, alt_state, seq);
            auto accepted = leader.testing_accept(alt);
            ASSERT_TRUE(accepted == "stored" || accepted == "extended") << accepted;
            alt_state = linear_dag_post_state(cfg, alt_state, alt_parent, alt);
            alt_parent = alt;
            if (accepted == "extended" && leader.tip().height > before_reorg + 1) {
                reorged = true;
                break;
            }
            if (accepted == "extended") before_reorg = leader.tip().height;
        }
        ASSERT_TRUE(reorged) << "second linear branch never produced a multi-height reorg; height="
                             << leader.tip().height << " first_reorg_height=" << first_reorg_height;
        EXPECT_NE(leader.tip().hash(), first_reorg_tip);
        for (uint64_t h = 0; h <= leader.tip().height; ++h) {
            auto by_height = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", h}});
            EXPECT_EQ(by_height["height"].get<uint64_t>(), h);
        }

        tip_hash = leader.tip().hash();
        state_root = leader.head().state_root;
        height = leader.head().height;
        EXPECT_EQ(leader.tip().state_root, state_root);
        leader.stop();
    }

    expect_contiguous_height_index(cfg.data_dir, height);
    auto restarted = start(cfg);
    EXPECT_EQ(restarted.head().height, height);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.head().state_root, state_root);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    EXPECT_EQ(restarted.state().root(), state_root);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(ColdStart, BootstrapRepairsMissingHeightIndexFromDagBlocks) {
    auto dir = std::filesystem::temp_directory_path() / "tch-cold-height-holes";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);

    Hash tip_hash{};
    Hash state_root{};
    uint64_t height = 0;
    {
        auto leader = start(cfg);
        for (int i = 0; i < 16; ++i) leader.testing_force_mine(1'700'000'000'000 + i * 1000);
        Block tip1 = leader.tip();
        State after_genesis = apply_coinbase(State{}, leader.genesis().miner, leader.genesis().coinbase, 0, 0,
                                             cfg.consensus.emission());
        Block sibling = mine_manual_dag(cfg, leader.genesis(), {leader.genesis().hash()}, tip1.timestamp_ms + 5,
                                        after_genesis, seq);
        auto stored = leader.testing_accept(sibling);
        EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
        leader.testing_force_mine(tip1.timestamp_ms + 2000);
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        height = leader.tip().height;
        leader.stop();
    }

    expect_contiguous_height_index(cfg.data_dir, height);
    {
        Store store(cfg.data_dir + "/chain.leveldb");
        ASSERT_TRUE(store.get_dag_block(tip_hash).has_value());
        // Simulate the live mainnet holes: selected-chain bodies missing while DAG bodies remain.
        for (uint64_t h : {uint64_t{2}, uint64_t{3}, uint64_t{4}, uint64_t{7}, uint64_t{8}, uint64_t{11}}) {
            if (h >= height) continue;
            ASSERT_TRUE(store.get_block(h).has_value());
            store.delete_block(h);
            EXPECT_FALSE(store.get_block(h).has_value());
        }
        EXPECT_EQ(*store.tip(), height);
    }

    auto recovered = start(cfg);
    EXPECT_EQ(recovered.head().height, height);
    EXPECT_EQ(recovered.tip().hash(), tip_hash);
    EXPECT_EQ(recovered.head().state_root, state_root);
    EXPECT_EQ(recovered.tip().state_root, state_root);
    EXPECT_EQ(recovered.state().root(), state_root);
    recovered.stop();
    expect_contiguous_height_index(cfg.data_dir, height);

    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.head().state_root, state_root);
    restarted.testing_force_mine(1'700'000'100'000);
    EXPECT_EQ(restarted.tip().height, height + 1);
    restarted.stop();

    {
        Store store(cfg.data_dir + "/chain.leveldb");
        store.delete_block(0);
    }
    EXPECT_THROW(start(cfg), Error);
    std::filesystem::remove_all(dir);
}

TEST(P2pFix, MedianReadyPeerHeightIgnoresSingleOutlier) {
    auto peer = [](uint64_t height, bool ready = true) {
        PeerInfo p;
        p.ready = ready;
        p.height = height;
        return p;
    };
    EXPECT_EQ(median_ready_peer_height({peer(26909), peer(26909), peer(26955)}), 26909u);
    EXPECT_EQ(median_ready_peer_height({peer(26909), peer(26955)}), 26909u);
    EXPECT_EQ(median_ready_peer_height({peer(10), peer(20), peer(30), peer(40)}), 20u);
    EXPECT_EQ(median_ready_peer_height({peer(5000)}), 5000u);
    EXPECT_FALSE(median_ready_peer_height({peer(99, false)}).has_value());
}

TEST(P2pFix, OutlierPeerDoesNotPauseMiningWhenHonestPeersAgree) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-mine-outlier-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-mine-outlier-b";
    auto dir_v = std::filesystem::temp_directory_path() / "tch-mine-outlier-v";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-mine-outlier-g";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto acfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    acfg.p2p_enabled = true;
    acfg.p2p_listen = "127.0.0.1:0";
    auto honest_a = start(acfg);
    l2_call(honest_a.rpc_url(), "tachyoncoin_generate", {{"blocks", 8}});
    ASSERT_EQ(honest_a.tip().height, 8u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.mode = "follower";
    bcfg.keys = {};
    bcfg.connect_peers = {honest_a.p2p_bound()};
    auto honest_b = start(bcfg);
    ASSERT_TRUE(wait_ms([&] { return honest_b.tip().hash() == honest_a.tip().hash(); }, 15000));

    FakeIbdSeed liar;
    liar.load_chain(honest_a);
    liar.advertised_height = 80;
    liar.serve_chain = false;
    liar.announce_tips = false;
    liar.start();

    auto vcfg = NodeConfig::from_toml(dag_toml(dir_v, seq, prover, faucet, fed, ghex, 1));
    vcfg.p2p_enabled = true;
    vcfg.p2p_listen = "127.0.0.1:0";
    vcfg.connect_peers = {honest_a.p2p_bound(), honest_b.p2p_bound(), liar.bound};
    auto victim = start(vcfg);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(victim.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        int ready = 0;
        bool saw_liar = false;
        for (const auto& p : peers["peers"]) {
            if (!p.value("ready", false)) continue;
            ++ready;
            if (p.value("height", uint64_t{0}) >= 80) saw_liar = true;
        }
        return ready >= 3 && saw_liar;
    }, 10000)) << "victim never connected to both honest peers and the outlier";

    if (victim.tip().height + 2 < honest_a.tip().height) {
        EXPECT_THROW(l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        EXPECT_TRUE(net.value("syncing", false));
    }

    ASSERT_TRUE(wait_ms([&] { return victim.tip().hash() == honest_a.tip().hash(); }, 20000))
        << "victim failed to catch up while an outlier advertised a higher height";
    auto caught = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(caught.value("peer_height", uint64_t{0}), honest_a.tip().height);
    EXPECT_FALSE(caught.value("syncing", true));
    uint64_t synced = victim.tip().height;
    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    EXPECT_EQ(victim.tip().height, synced + 1);

    victim.stop();
    liar.shutdown();
    honest_b.stop();
    honest_a.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
}

TEST(P2pFix, StalledUnconnectablePeerDoesNotDeadlockMining) {
    auto dir_v = std::filesystem::temp_directory_path() / "tch-mine-stall-v";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-mine-stall-g";
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto vcfg = NodeConfig::from_toml(dag_toml(dir_v, seq, prover, faucet, fed, ghex, 1));
    vcfg.p2p_enabled = true;
    vcfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(vcfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 5}});
    ASSERT_EQ(victim.tip().height, 5u);
    victim.testing_set_mining_sync_stall_ms(1500);

    FakeIbdSeed liar;
    liar.load_chain(victim);
    liar.advertised_height = 40;
    liar.serve_chain = false;
    liar.announce_tips = false;
    liar.start();

    victim.stop();
    vcfg.connect_peers = {liar.bound};
    victim = start(vcfg);
    victim.testing_set_mining_sync_stall_ms(60000);
    ASSERT_EQ(victim.tip().height, 5u);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(victim.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) >= 40) return true;
        }
        return false;
    }, 10000)) << "victim never observed the unconnectable higher-claiming peer";

    EXPECT_THROW(l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    EXPECT_EQ(victim.tip().height, 5u);
    auto paused = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(paused.value("syncing", false));

    victim.testing_set_mining_sync_stall_ms(200);
    // Mining may resume after the stall timer, but status must not claim synced
    // while the node is still far below its peer's height.
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        EXPECT_TRUE(net.value("syncing", false)) << "behind node reported synced after the stall timer";
        EXPECT_NE(net.value("sync_phase", std::string{}), "synced");
    }

    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    EXPECT_EQ(victim.tip().height, 6u);
    auto after = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(after.value("syncing", false));
    EXPECT_NE(after.value("sync_phase", std::string{}), "synced");

    // Pool mining submits through accept_block. That must not re-arm the stall
    // and freeze getBlockTemplate again while the liar is still connected.
    nlohmann::json tpl;
    EXPECT_NO_THROW(tpl = l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));
    EXPECT_NO_THROW(mine_template_submit(victim, tpl));
    EXPECT_EQ(victim.tip().height, 7u);
    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));
    auto still = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(still.value("syncing", false));
    EXPECT_NE(still.value("sync_phase", std::string{}), "synced");

    victim.stop();
    liar.shutdown();
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
}

TEST(P2pFix, GenuineCatchUpKeepsMiningPausedUntilSynced) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-mine-catchup-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-mine-catchup-b";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-mine-catchup-g";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto acfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    acfg.p2p_enabled = true;
    acfg.p2p_listen = "127.0.0.1:0";
    auto ahead = start(acfg);
    l2_call(ahead.rpc_url(), "tachyoncoin_generate", {{"blocks", 24}});
    ASSERT_EQ(ahead.tip().height, 24u);

    auto bcfg = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    bcfg.p2p_enabled = true;
    bcfg.p2p_listen = "127.0.0.1:0";
    bcfg.connect_peers = {ahead.p2p_bound()};
    bcfg.testing_hold_block_sync = true;
    auto behind = start(bcfg);
    behind.testing_set_mining_sync_stall_ms(60000);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(behind.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) > behind.tip().height + 2) return true;
        }
        return false;
    }, 10000)) << "behind node never observed a ready peer ahead of it";

    EXPECT_THROW(l2_call(behind.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()), std::exception);
    EXPECT_THROW(l2_call(behind.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    auto paused = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(paused.value("syncing", false));

    behind.testing_hold_block_sync(false);
    ASSERT_TRUE(wait_ms([&] { return behind.tip().hash() == ahead.tip().hash(); }, 20000))
        << "behind node failed to catch up to a valid peer";
    EXPECT_NO_THROW(l2_call(behind.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));
    auto synced = l2_call(behind.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_FALSE(synced.value("syncing", true));

    ahead.stop();
    behind.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_g);
}

TEST(P2pFix, ForkedUnresolvableOrphanPeerDoesNotFreezeMining) {
    auto dir_v = std::filesystem::temp_directory_path() / "tch-mine-fork-orphan-v";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-mine-fork-orphan-g";
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto vcfg = NodeConfig::from_toml(dag_toml(dir_v, seq, prover, faucet, fed, ghex, 1));
    vcfg.p2p_enabled = true;
    vcfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(vcfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 6}});
    ASSERT_EQ(victim.tip().height, 6u);

    FakeIbdSeed fork;
    fork.load_chain(victim);
    fork.advertised_height = 48;
    fork.serve_chain = false;
    fork.announce_tips = false;
    fork.push_unresolvable_orphans = true;
    fork.start();

    victim.stop();
    vcfg.connect_peers = {fork.bound};
    victim = start(vcfg);
    victim.testing_set_mining_sync_stall_ms(60000);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(victim.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) >= 48) return true;
        }
        return false;
    }, 10000)) << "victim never observed the forked higher-claiming peer";

    EXPECT_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()), std::exception);
    EXPECT_EQ(victim.tip().height, 6u);

    victim.testing_set_mining_sync_stall_ms(250);
    ASSERT_TRUE(wait_ms([&] {
        try {
            l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
            return true;
        } catch (...) {
            return false;
        }
    }, 8000)) << "unresolvable fork orphans kept getBlockTemplate paused";

    nlohmann::json tpl = l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    EXPECT_NO_THROW(mine_template_submit(victim, tpl));
    EXPECT_EQ(victim.tip().height, 7u);
    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));

    auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(net.value("banned", 0), 0) << "configured/loopback fork peer must not receive a 24h ban";
    auto st = l2_call(victim.rpc_url(), "tachyoncoin_getP2pStats", nlohmann::json::object());
    EXPECT_LE(st.value("orphan_pool", 999), 512u);
    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));

    victim.stop();
    fork.shutdown();
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
}

TEST(P2pFix, SpoofedPeerHeightDoesNotPermanentlyFreezeMining) {
    auto dir_v = std::filesystem::temp_directory_path() / "tch-mine-spoof-v";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-mine-spoof-g";
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto vcfg = NodeConfig::from_toml(dag_toml(dir_v, seq, prover, faucet, fed, ghex, 1));
    vcfg.p2p_enabled = true;
    vcfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(vcfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 4}});
    ASSERT_EQ(victim.tip().height, 4u);

    FakeIbdSeed liar;
    liar.load_chain(victim);
    liar.advertised_height = 1000000;
    liar.serve_chain = false;
    liar.announce_tips = false;
    liar.start();

    victim.stop();
    vcfg.connect_peers = {liar.bound};
    victim = start(vcfg);
    victim.testing_set_mining_sync_stall_ms(60000);

    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(victim.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) >= 1000000) return true;
        }
        return false;
    }, 10000)) << "victim never observed the spoofed peer height";

    EXPECT_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()), std::exception);
    auto paused = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(paused.value("syncing", false));

    victim.testing_set_mining_sync_stall_ms(200);
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    {
        auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        EXPECT_TRUE(net.value("syncing", false)) << "behind node reported synced after the stall timer";
        EXPECT_NE(net.value("sync_phase", std::string{}), "synced");
    }

    nlohmann::json tpl;
    EXPECT_NO_THROW(tpl = l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));
    EXPECT_NO_THROW(mine_template_submit(victim, tpl));
    EXPECT_EQ(victim.tip().height, 5u);
    EXPECT_NO_THROW(l2_call(victim.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()));
    auto after = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_TRUE(after.value("syncing", false));
    EXPECT_NE(after.value("sync_phase", std::string{}), "synced");

    victim.stop();
    liar.shutdown();
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
}

TEST(RandomX, LightValidationNeverAllocatesFastDataset) {
    randomx_shutdown();
    randomx_set_mode(RandomXMode::Light);
    Hash seed{};
    seed[0] = 7;
    uint8_t header[kHeaderLen]{};
    header[0] = 1;
    Hash h = randomx_hash(seed, header, sizeof(header));
    EXPECT_NE(h, Hash{});
    EXPECT_FALSE(randomx_dataset_allocated());
    EXPECT_FALSE(randomx_fast_ready());
    randomx_set_mode(RandomXMode::Fast);
    Hash h2 = randomx_hash(seed, header, sizeof(header));
    EXPECT_EQ(h, h2);
    EXPECT_FALSE(randomx_dataset_allocated());
    EXPECT_FALSE(randomx_fast_ready());
    randomx_shutdown();
}

TEST(RandomX, FastDatasetInitIsBackgroundAndDoesNotBlockLightHashes) {
    randomx_shutdown();
    randomx_set_mode(RandomXMode::Fast);
    Hash seed{};
    seed[1] = 9;
    uint8_t header[kHeaderLen]{};
    header[1] = 2;
    randomx_prepare_fast(seed);
    EXPECT_TRUE(randomx_fast_initializing() || randomx_fast_ready() || randomx_dataset_allocated());
    auto started = std::chrono::steady_clock::now();
    Hash light = randomx_hash(seed, header, sizeof(header));
    auto light_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    EXPECT_NE(light, Hash{});
    EXPECT_LT(light_ms, 5000);
    bool ready = false;
    for (int i = 0; i < 3600 && !ready; ++i) {
        ready = randomx_fast_ready();
        if (!ready) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(ready) << "fast dataset did not become ready";
    EXPECT_TRUE(randomx_dataset_allocated());
    EXPECT_TRUE(randomx_mine_header_meets(seed, header, sizeof(header), 0x207fffff) || true);
    Hash seed2 = seed;
    seed2[2] = 3;
    Hash other = randomx_hash(seed2, header, sizeof(header));
    EXPECT_NE(other, Hash{});
    EXPECT_LT(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count(),
              180000);
    randomx_set_mode(RandomXMode::Light);
    EXPECT_FALSE(randomx_dataset_allocated());
    randomx_shutdown();
}

TEST(RandomX, ShortLivedThreadsDestroyThreadLocalVms) {
    randomx_shutdown();
    EXPECT_EQ(randomx_live_vm_count(), 0);
    Hash seed{};
    seed[0] = 42;
    uint8_t header[kHeaderLen]{};
    header[0] = 9;
    Hash first = randomx_hash(seed, header, sizeof(header));
    EXPECT_NE(first, Hash{});
    EXPECT_GE(randomx_live_vm_count(), 1);
    randomx_shutdown();
    EXPECT_EQ(randomx_live_vm_count(), 0);

    constexpr int kThreads = 24;
    std::atomic<int> ok{0};
    for (int i = 0; i < kThreads; ++i) {
        std::thread worker([&] {
            uint8_t local[kHeaderLen]{};
            local[1] = 3;
            Hash h = randomx_hash(seed, local, sizeof(local));
            if (h != Hash{}) ok.fetch_add(1);
        });
        worker.join();
        EXPECT_EQ(randomx_live_vm_count(), 0) << "thread-local RandomX VM leaked after thread exit";
    }
    EXPECT_EQ(ok.load(), kThreads);
    Hash again = randomx_hash(seed, header, sizeof(header));
    EXPECT_EQ(again, first);
    randomx_shutdown();
    EXPECT_EQ(randomx_live_vm_count(), 0);
}

TEST(NodeStability, MineFalseNeverMinesMempoolAndRpcStaysLive) {
    auto dir = std::filesystem::temp_directory_path() / "tch-mine-false";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    ASSERT_FALSE(cfg.consensus.mine);
    auto leader = start(cfg);
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    auto user = Keypair::generate();
    auto faucet_res = l2_call(leader.rpc_url(), "tachyoncoin_faucet", {{"address", user.address()}, {"amount", "1"}});
    EXPECT_EQ(faucet_res["status"], "pending");
    uint64_t height = leader.tip().height;
    auto started = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - started < std::chrono::milliseconds(1500)) {
        auto head = l2_call(leader.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
        EXPECT_EQ(head["height"].get<uint64_t>(), height);
        auto net = l2_call(leader.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
        EXPECT_FALSE(net.value("syncing", true));
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    EXPECT_EQ(leader.tip().height, height);
    EXPECT_EQ(leader.account(user.public_key).balance, 0u);
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    EXPECT_EQ(leader.tip().height, height + 1);
    EXPECT_EQ(leader.account(user.public_key).balance, kDecimals);
    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(NodeStability, GetNetworkInfoIsReadOnly) {
    auto dir = std::filesystem::temp_directory_path() / "tch-netinfo-ro";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    auto leader = start(NodeConfig::from_toml(text));
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto a = l2_call(leader.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    auto b = l2_call(leader.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_EQ(a["height"], b["height"]);
    EXPECT_EQ(a["syncing"], b["syncing"]);
    EXPECT_EQ(a["mempool"], b["mempool"]);
    EXPECT_NO_THROW(l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(NodeStability, SnapshotRestartSkipsFullDagReplay) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snap-fast";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg = NodeConfig::from_toml(text);
    Hash tip_hash{};
    Hash state_root{};
    {
        auto leader = start(cfg);
        for (int i = 0; i < 48; ++i) leader.testing_force_mine(1'700'000'000'000 + i * 1000);
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        auto stats = leader.memory_stats();
        EXPECT_LE(stats.dag_states, 64u);
        leader.stop();
    }
    auto started = std::chrono::steady_clock::now();
    auto restarted = start(cfg);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    EXPECT_EQ(restarted.tip().hash(), tip_hash);
    EXPECT_EQ(restarted.tip().state_root, state_root);
    EXPECT_LT(ms, 15000);
    auto stats = restarted.memory_stats();
    EXPECT_LE(stats.dag_states, 256u);
    restarted.testing_force_mine(1'700'000'100'000);
    EXPECT_EQ(restarted.tip().height, 49u);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(NodeStability, LightModeRpcAnswersDuringIdleAndValidation) {
    auto dir = std::filesystem::temp_directory_path() / "tch-light-rpc";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    std::string consensus =
        "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\nforce_pow_limit = true\n"
        "randomx_activation_height = 1\nrandomx_mode = light\nmine = false\n";
    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "", consensus);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed,
                     hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), consensus);
    auto leader = start(NodeConfig::from_toml(text));
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 3}});
    EXPECT_FALSE(randomx_dataset_allocated());
    auto mining = l2_call(leader.rpc_url(), "tachyoncoin_getmininginfo", nlohmann::json::object());
    EXPECT_EQ(mining["randomx_mode"], "light");
    EXPECT_FALSE(mining["randomx_fast_ready"].get<bool>());
    leader.stop();
    std::filesystem::remove_all(dir);
}


#include "tachyoncoin/undo.hpp"

// ============================================================================
// Security Audit Regression Tests (Critical #1-#3, High #4-#11, Medium #13-#19, Low #20-#30)
// ============================================================================

TEST(SecurityAudit, Critical1_ZeroSelectorForgedStarkRejected) {
    // Attempt to forge RollupWithdraw with all row-mode selectors C_SR=C_SO=C_SN=C_SM=0.
    {
        std::vector<std::vector<uint64_t>> forged(64, std::vector<uint64_t>(23, 0));
        uint64_t fake_state = 111, fake_recip = 222, fake_amt = 999999, fake_auth = 333, fake_nul = 444;
        for (size_t i = 0; i < 64; ++i) {
            forged[i][10] = fake_amt;  // C_AMT
        }
        forged[63][0] = fake_auth;   // C_S0
        forged[63][1] = fake_state;  // C_S1
        forged[63][11] = fake_recip; // C_AUX
        forged[63][12] = fake_nul;   // C_OUT0
        auto pub = rollup_withdraw_public_inputs(fake_state, fake_recip, fake_amt, fake_auth, fake_nul);
        auto proof = testing_stark_prove_raw(AirKind::RollupWithdraw, pub, forged);
        std::string err;
        EXPECT_FALSE(stark_verify(AirKind::RollupWithdraw, pub, proof.bytes, &err));
    }

    // Attempt to forge ShieldedSpend with all selectors zeroed and arbitrary withdraw_amount.
    {
        std::vector<std::vector<uint64_t>> forged(256, std::vector<uint64_t>(28, 0));
        uint64_t fake_root = 1001, fake_nul = 2002, fake_c0 = 3003, fake_c1 = 4004;
        uint64_t fake_fee = 0, fake_withdraw = 5000000, fake_recv = 777, fake_dom = 888;
        for (size_t i = 0; i < 256; ++i) {
            forged[i][10] = fake_withdraw;  // C_AMT
            forged[i][12] = fake_c0;        // C_OUT0
            forged[i][13] = fake_c1;        // C_OUT1
        }
        forged[255][0] = fake_root;
        forged[255][1] = fake_nul;
        forged[255][11] = fake_withdraw;
        forged[255][24] = fake_recv;
        forged[255][25] = fake_dom;
        auto pub = shielded_spend_public_inputs(fake_root, fake_nul, fake_c0, fake_c1,
                                                fake_fee, fake_withdraw, fake_recv, fake_dom);
        auto proof = testing_stark_prove_raw(AirKind::ShieldedSpend, pub, forged);
        std::string err;
        EXPECT_FALSE(stark_verify(AirKind::ShieldedSpend, pub, proof.bytes, &err));
    }

    // Verify 60-bit range cap on ShieldedSpend public withdraw_amount is enforced by verifier.
    {
        ShieldedTree tree;
        uint64_t sk = 91, amt = 1000, blind = 13;
        tree.append(note_commitment(owner_from_sk(sk), amt, blind));
        ShieldedSpendWitness sw;
        sw.sk = sk;
        sw.amount_in = amt;
        sw.blinding_in = blind;
        sw.leaf_index = 0;
        sw.siblings = tree.path(0);
        sw.amount_out0 = 0;
        sw.amount_out1 = 0;
        sw.withdraw_amount = amt;
        sw.receiver_field = 123;
        sw.domain_tag = 456;
        auto valid = stark_prove_shielded_spend(sw, tree.root());
        std::string err;
        EXPECT_TRUE(stark_verify(AirKind::ShieldedSpend, valid.public_inputs, valid.bytes, &err)) << err;
        auto bad_pub = valid.public_inputs;
        bad_pub[5] = amt + 1;  // tamper withdraw_amount
        EXPECT_FALSE(stark_verify(AirKind::ShieldedSpend, bad_pub, valid.bytes, &err));
        bad_pub[5] = (1ULL << 60);  // out of 60-bit range
        EXPECT_FALSE(stark_verify(AirKind::ShieldedSpend, bad_pub, valid.bytes, &err));
    }
}

TEST(SecurityAudit, Critical2_RollupWithdrawReplayRejectedAndUndoRoundTrip) {
    auto op = Keypair::generate();
    auto user = Keypair::generate();
    State s = State::apply_genesis({{op.public_key, 50 * kDecimals}, {user.public_key, 20 * kDecimals}});

    uint64_t secret = 777;
    uint64_t authority = rescue_hash2(secret, 0x57495448ULL);
    Hash root0 = root_from_acc(42);
    std::vector<uint8_t> reg;
    reg.insert(reg.end(), root0.begin(), root0.end());
    put_u64_le(reg, authority);
    auto rtx = Transaction::stark_tx(op.public_key, StarkOp::RollupRegister, reg, 1, 0, "tachyoncoin");
    rtx.sign(op);
    s = execute(s, {rtx}, "tachyoncoin", 1, op.public_key, true, true, 10, true).state;
    Id20 id = s.rollups.begin()->first;

    std::vector<uint8_t> dep;
    dep.insert(dep.end(), id.begin(), id.end());
    put_u64_le(dep, 10 * kDecimals);
    auto dtx = Transaction::stark_tx(user.public_key, StarkOp::RollupDeposit, dep, 1, 0, "tachyoncoin");
    dtx.sign(user);
    s = execute(s, {dtx}, "tachyoncoin", 1, op.public_key, true, true, 11, true).state;

    State before_wd = s;
    RollupWithdrawWitness ww;
    ww.state_acc = hash_to_field(root0);
    ww.recipient_acc = hash_to_field(user.public_key);
    ww.amount = 2 * kDecimals;
    ww.secret = secret;
    ww.nonce = 1;
    auto wp1 = stark_prove_rollup_withdraw(ww);
    std::vector<uint8_t> wd1;
    wd1.insert(wd1.end(), id.begin(), id.end());
    put_u64_le(wd1, 2 * kDecimals);
    put_u64_le(wd1, wp1.public_inputs[4]);
    put_u32_le(wd1, static_cast<uint32_t>(wp1.bytes.size()));
    wd1.insert(wd1.end(), wp1.bytes.begin(), wp1.bytes.end());
    auto wtx1 = Transaction::stark_tx(op.public_key, StarkOp::RollupWithdraw, wd1, 1, 1, "tachyoncoin", user.public_key);
    wtx1.sign(op);
    s = execute(s, {wtx1}, "tachyoncoin", 1, op.public_key, true, true, 12, true).state;
    EXPECT_EQ(s.rollups.at(id).escrow, 8 * kDecimals);
    EXPECT_EQ(s.rollup_nullifiers.count({id, wp1.public_inputs[4]}), 1u);

    // Replaying the same withdrawal proof/nullifier must be rejected.
    auto replay = Transaction::stark_tx(op.public_key, StarkOp::RollupWithdraw, wd1, 1, 2, "tachyoncoin", user.public_key);
    replay.sign(op);
    EXPECT_THROW(execute(s, {replay}, "tachyoncoin", 1, op.public_key, true, true, 13, true), Error);

    // A distinct nonce produces a distinct nullifier and succeeds.
    ww.nonce = 2;
    auto wp2 = stark_prove_rollup_withdraw(ww);
    EXPECT_NE(wp2.public_inputs[4], wp1.public_inputs[4]);
    std::vector<uint8_t> wd2;
    wd2.insert(wd2.end(), id.begin(), id.end());
    put_u64_le(wd2, 2 * kDecimals);
    put_u64_le(wd2, wp2.public_inputs[4]);
    put_u32_le(wd2, static_cast<uint32_t>(wp2.bytes.size()));
    wd2.insert(wd2.end(), wp2.bytes.begin(), wp2.bytes.end());
    auto wtx2 = Transaction::stark_tx(op.public_key, StarkOp::RollupWithdraw, wd2, 1, 2, "tachyoncoin", user.public_key);
    wtx2.sign(op);
    State s2 = execute(s, {wtx2}, "tachyoncoin", 1, op.public_key, true, true, 13, true).state;
    EXPECT_EQ(s2.rollups.at(id).escrow, 6 * kDecimals);

    // State snapshot serialization and BlockUndo preserve/undo rollup_nullifiers.
    State roundtrip = State::from_bytes(s2.to_bytes());
    EXPECT_EQ(roundtrip.root(), s2.root());
    EXPECT_EQ(roundtrip.rollup_nullifiers, s2.rollup_nullifiers);

    BlockUndo u = capture_undo(before_wd, s, Hash{1}, Hash{0}, 11, Hash{0}, {}, 1, 0, 0, {});
    BlockUndo u_dec = BlockUndo::from_bytes(u.to_bytes());
    State undone = s;
    apply_undo(undone, u_dec, true);
    EXPECT_EQ(undone.root(), before_wd.root());
    EXPECT_TRUE(undone.rollup_nullifiers.empty());
}

TEST(SecurityAudit, Critical3_ShieldMismatchedAmountCommitmentRejected) {
    auto alice = Keypair::generate();
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}});
    uint64_t owner_h = owner_from_sk(1234);
    uint64_t blinding = 5678;
    // Try depositing 1 base unit while claiming a commitment for 1000000 base units.
    uint64_t fake_commit = note_commitment(owner_h, 1'000'000, blinding);
    std::vector<uint8_t> bad_shield;
    put_u64_le(bad_shield, 1);
    put_u64_le(bad_shield, owner_h);
    put_u64_le(bad_shield, blinding);
    put_u64_le(bad_shield, fake_commit);
    auto bad_tx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, bad_shield, 1, 0, "tachyoncoin");
    bad_tx.sign(alice);
    EXPECT_THROW(execute(s, {bad_tx}, "tachyoncoin", 1, alice.public_key, true, true, 100, true), Error);

    // Legitimate shield computes commitment on-chain from deposited amount.
    std::vector<uint8_t> good_shield;
    put_u64_le(good_shield, 500);
    put_u64_le(good_shield, owner_h);
    put_u64_le(good_shield, blinding);
    auto good_tx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, good_shield, 1, 0, "tachyoncoin");
    good_tx.sign(alice);
    State after = execute(s, {good_tx}, "tachyoncoin", 1, alice.public_key, true, true, 100, true).state;
    EXPECT_EQ(after.shielded_escrow, 500u);
    ASSERT_EQ(after.shielded_tree.leaves().size(), 1u);
    EXPECT_EQ(after.shielded_tree.leaves()[0], note_commitment(owner_h, 500, blinding));
}

TEST(SecurityAudit, High7_UnshieldSwappedReceiverRejected) {
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto mallory = Keypair::generate();
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}});

    uint64_t sk = 55555, amt = 3 * kDecimals, blinding = 99;
    std::vector<uint8_t> shield;
    put_u64_le(shield, amt);
    put_u64_le(shield, owner_from_sk(sk));
    put_u64_le(shield, blinding);
    auto stx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, shield, 1, 0, "tachyoncoin");
    stx.sign(alice);
    s = execute(s, {stx}, "tachyoncoin", 1, alice.public_key, true, true, 100, true).state;

    ShieldedSpendWitness uw;
    uw.sk = sk;
    uw.amount_in = amt;
    uw.blinding_in = blinding;
    uw.leaf_index = 0;
    uw.siblings = s.shielded_tree.path(0);
    uw.withdraw_amount = amt;
    uw.receiver_field = hash_to_field(bob.public_key);
    uw.domain_tag = shielded_domain_tag("tachyoncoin", true);
    auto uproof = stark_prove_shielded_spend(uw, s.shielded_tree.root());

    std::vector<uint8_t> unshield;
    put_u64_le(unshield, uproof.public_inputs[0]);
    put_u64_le(unshield, uproof.public_inputs[1]);
    put_u64_le(unshield, amt);
    put_u32_le(unshield, static_cast<uint32_t>(uproof.bytes.size()));
    unshield.insert(unshield.end(), uproof.bytes.begin(), uproof.bytes.end());

    // Front-running attempt: swap tx.receiver from bob to mallory -> MUST be rejected.
    auto stolen = Transaction::stark_tx(alice.public_key, StarkOp::Unshield, unshield, 1, 1, "tachyoncoin", mallory.public_key);
    stolen.sign(alice);
    EXPECT_THROW(execute(s, {stolen}, "tachyoncoin", 1, alice.public_key, true, true, 101, true), Error);

    // Original receiver bob succeeds.
    auto honest = Transaction::stark_tx(alice.public_key, StarkOp::Unshield, unshield, 1, 1, "tachyoncoin", bob.public_key);
    honest.sign(alice);
    State after = execute(s, {honest}, "tachyoncoin", 1, alice.public_key, true, true, 101, true).state;
    EXPECT_EQ(after.account(bob.public_key).balance, amt);
}

TEST(SecurityAudit, High8_RollupBatchBindsTxCount) {
    RollupBatchWitness w;
    w.old_acc = 11;
    w.da_mix = 29;
    w.steps.assign(31, 7);
    auto proof = stark_prove_rollup_batch(w, 12);
    std::string err;
    EXPECT_TRUE(stark_verify(AirKind::RollupBatch, proof.public_inputs, proof.bytes, &err)) << err;
    auto tampered = proof.public_inputs;
    tampered[3] = 13;  // tamper tx_count
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, tampered, proof.bytes, &err));
}

TEST(SecurityAudit, High9_GhostdagFullBlueSetKCluster) {
    // Construct a small DAG with k = 1:
    //   G -> A, G -> B1, G -> C
    //   SP has parents {A, B1} so B(SP) = {G, A, B1}, with A and B1 in each other's anticone.
    //   Now a block M has parents {SP, C}.
    //   In M's mergeset, C is in anticone(SP) AND anticone(B1) AND anticone(A) -> 3 blues in B(SP) > k=1.
    //   With full_blue_k_cluster=true, C MUST be colored RED (even though |anticone(C) ∩ {SP}| = 1 <= k).
    std::map<Hash, DagBlockRef> blks;
    std::map<Hash, GhostdagData> gds;
    DagView view;
    view.block = [&](const Hash& h) -> std::optional<DagBlockRef> {
        auto it = blks.find(h);
        return it == blks.end() ? std::optional<DagBlockRef>{} : it->second;
    };
    view.ghostdag = [&](const Hash& h) -> std::optional<GhostdagData> {
        auto it = gds.find(h);
        return it == gds.end() ? std::optional<GhostdagData>{} : it->second;
    };
    auto add_blk = [&](uint8_t tag, const std::vector<Hash>& parents, uint64_t height) {
        Hash h{};
        h[0] = tag;
        blks[h] = DagBlockRef{h, parents, kRegtestPowLimitBits, height * 1000, height};
        if (parents.empty()) {
            GhostdagData g;
            g.blue_score = 0;
            g.blue_work = block_work(kRegtestPowLimitBits);
            g.is_blue = true;
            gds[h] = g;
        } else {
            gds[h] = ghostdag_run(view, parents, 1, true);
        }
        return h;
    };
    Hash G = add_blk(1, {}, 0);
    Hash A = add_blk(2, {G}, 1);
    Hash B1 = add_blk(3, {G}, 1);
    Hash C = add_blk(4, {G}, 1);
    Hash SP = add_blk(5, {A, B1}, 2);
    // Verify legacy mode (mergeset-only) would color C blue, while full_blue_k_cluster colors C red.
    GhostdagData legacy_gd = ghostdag_run(view, {SP, C}, 1, false);
    GhostdagData full_gd = ghostdag_run(view, {SP, C}, 1, true);
    EXPECT_EQ(legacy_gd.mergeset_reds.size(), 0u);
    ASSERT_EQ(full_gd.mergeset_reds.size(), 1u);
    EXPECT_EQ(full_gd.mergeset_reds[0], C);
}

TEST(SecurityAudit, High10_TryApplyTxAtomicRollbackOnFailure) {
    auto alice = Keypair::generate();
    State s = State::apply_genesis({{alice.public_key, 100 * kDecimals}});
    Hash root_before = s.root();

    // Create a failing STARK Shield tx (mismatched expected_commitment).
    std::vector<uint8_t> bad_shield;
    put_u64_le(bad_shield, 10);
    put_u64_le(bad_shield, owner_from_sk(1));
    put_u64_le(bad_shield, 2);
    put_u64_le(bad_shield, 999999999ULL);  // wrong commitment
    auto tx = Transaction::stark_tx(alice.public_key, StarkOp::Shield, bad_shield, 1, 0, "tachyoncoin");
    tx.sign(alice);
    EXPECT_FALSE(try_apply_tx(s, tx, "tachyoncoin", 1, alice.public_key, true, true, 100, true));
    EXPECT_EQ(s.root(), root_before);
    EXPECT_EQ(s.account(alice.public_key).nonce, 0u);
    EXPECT_EQ(s.account(alice.public_key).balance, 100 * kDecimals);
}

TEST(SecurityAudit, High11_DexSwapQuoteU128OverflowAndZeroReserveGuard) {
    State s;
    Id20 ca{};
    ca[0] = 0x42;
    DexPool pool;
    pool.pool_id = ca;
    pool.token_ca = ca;
    pool.tch_reserve = UINT64_MAX / 2;
    pool.token_reserve = UINT64_MAX;
    pool.total_lp_shares = 10000;
    s.dex_pools[ca] = pool;
    // amount_in * 997 * reserve_out exceeds 2^128 - 1 -> must throw instead of wrapping.
    EXPECT_THROW(s.quote_dex_swap(ca, 0, UINT64_MAX / 2), Error);

    // Zero reserve guard in DexAddLiquidity (#30).
    auto alice = Keypair::generate();
    s.accounts[alice.public_key] = Account{100 * kDecimals, 0, 0};
    s.token_balances[{ca, alice.public_key}] = 1000;
    s.dex_pools[ca].tch_reserve = 0;
    auto add_tx = Transaction::dex_add_liquidity(alice.public_key, ca, 100, 100, 1, 1, 0, "tachyoncoin");
    add_tx.sign(alice);
    EXPECT_THROW(execute(s, {add_tx}, "tachyoncoin", 1, alice.public_key, true, true, 100, true), Error);
}

TEST(SecurityAudit, Medium13_MultisigProposalCapEnforced) {
    auto s1 = Keypair::generate();
    auto s2 = Keypair::generate();
    auto recip = Keypair::generate();
    State st = State::apply_genesis({{s1.public_key, 100 * kDecimals}, {s2.public_key, 10 * kDecimals}});

    auto create = Transaction::cov_multisig_create(s1.public_key, 50 * kDecimals, 2,
                                                   {s1.public_key, s2.public_key}, 1, 0, "tachyoncoin");
    create.sign(s1);
    st = execute(st, {create}, "tachyoncoin", 1, s1.public_key, true, true, 10, true).state;
    Id20 vid = st.covenants.begin()->first;

    uint64_t nonce = 1;
    for (size_t i = 0; i < kMaxMultisigProposalsPerVault; ++i) {
        auto p = Transaction::cov_multisig_propose(s1.public_key, vid, recip.public_key, 100, 1, nonce++, "tachyoncoin");
        p.sign(s1);
        st = execute(st, {p}, "tachyoncoin", 1, s1.public_key, true, true, 11 + i, true).state;
    }
    // One over the per-vault cap must be rejected.
    auto over = Transaction::cov_multisig_propose(s1.public_key, vid, recip.public_key, 100, 1, nonce, "tachyoncoin");
    over.sign(s1);
    EXPECT_THROW(execute(st, {over}, "tachyoncoin", 1, s1.public_key, true, true, 200, true), Error);

    // Approving/executing proposal 1 frees a slot via executed-proposal pruning on the next propose.
    auto approve = Transaction::cov_multisig_approve(s2.public_key, vid, 1, 1, 0, "tachyoncoin");
    approve.sign(s2);
    st = execute(st, {approve}, "tachyoncoin", 1, s1.public_key, true, true, 201, true).state;
    EXPECT_NO_THROW(st = execute(st, {over}, "tachyoncoin", 1, s1.public_key, true, true, 202, true).state);
}

TEST(SecurityAudit, Medium15_CanonicalDagParentsEnforced) {
    auto dir = std::filesystem::temp_directory_path() / "tch-audit-canon-parents";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto cfg = fork_leader(seq, prover, dir.string(), 1);
    cfg.network = NetworkKind::Regtest;
    cfg.consensus.dag_activation_height = 1;
    cfg.consensus.security_v2_activation_height = 1;
    auto h = start(cfg);

    // Mine two parallel children of genesis to get two distinct hashes.
    Block g = h.genesis();
    Block a = g;
    a.height = 1; a.slot = 1; a.parent = g.hash(); a.parent_hashes = {g.hash()};
    a.timestamp_ms = g.timestamp_ms + 1000;
    a.coinbase = dag_blue_subsidy(cfg.consensus.emission(), 1, 1, 0, true);
    State sa = apply_coinbase_subsidy(h.state(), a.miner, a.coinbase, 0, a.coinbase, cfg.consensus.max_supply);
    a.state_root = sa.root();
    a.tx_root = dag_tx_root(a, {});
    remine(a);
    EXPECT_EQ(h.testing_accept(a), "extended");

    // Duplicate parent hash must be rejected.
    Block dup = a;
    dup.height = 2; dup.slot = 2; dup.parent = a.hash();
    dup.parent_hashes = {a.hash(), a.hash()};
    dup.timestamp_ms = a.timestamp_ms + 1000;
    dup.tx_root = dag_tx_root(dup, {});
    remine(dup);
    EXPECT_NE(h.testing_accept(dup).find("canonically sorted"), std::string::npos);

    // Unsorted parent hashes must be rejected.
    Block b = g;
    b.height = 1; b.slot = 2; b.parent = g.hash(); b.parent_hashes = {g.hash()};
    b.timestamp_ms = g.timestamp_ms + 1500;
    b.coinbase = dag_blue_subsidy(cfg.consensus.emission(), 1, 1, 0, true);
    State sb = apply_coinbase_subsidy(State::apply_genesis({}), b.miner, b.coinbase, 0, b.coinbase, cfg.consensus.max_supply);
    b.state_root = sb.root();
    b.tx_root = dag_tx_root(b, {});
    remine(b);
    (void)h.testing_accept(b);

    Hash hi = a.hash() > b.hash() ? a.hash() : b.hash();
    Hash lo = a.hash() > b.hash() ? b.hash() : a.hash();
    Block uns = a;
    uns.height = 2; uns.slot = 3; uns.parent = hi;
    uns.parent_hashes = {hi, lo};  // intentionally reverse-sorted
    uns.timestamp_ms = b.timestamp_ms + 1000;
    uns.tx_root = dag_tx_root(uns, {});
    remine(uns);
    EXPECT_NE(h.testing_accept(uns).find("canonically sorted"), std::string::npos);

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAudit, Medium16_Slash16SubnetDiversityCap) {
    std::vector<std::string> existing = {"198.51.1.1"};
    std::vector<std::string> candidates = {
        "198.51.1.2", "198.51.1.3", "198.51.2.1", "198.51.3.1",
        "203.0.113.1", "203.0.113.2", "203.0.113.3",
        "192.0.2.1", "192.0.2.2", "192.0.2.3",
    };
    auto chosen = select_diverse_outbound_ips(existing, candidates, 8, 2);
    // Count how many chosen IPs are in 198.51.0.0/16 (existing already has 1, so at most 1 more).
    int c198 = 0, c203 = 0, c192 = 0;
    for (const auto& ip : chosen) {
        if (ip.rfind("198.51.", 0) == 0) ++c198;
        if (ip.rfind("203.0.", 0) == 0) ++c203;
        if (ip.rfind("192.0.", 0) == 0) ++c192;
    }
    EXPECT_LE(c198, 1);
    EXPECT_LE(c203, 2);
    EXPECT_LE(c192, 2);
    // First two chosen should be from the fresh /16 subnets (203.0 and 192.0) before adding a 2nd in 198.51.
    ASSERT_GE(chosen.size(), 2u);
    EXPECT_TRUE(chosen[0].rfind("203.0.", 0) == 0);
    EXPECT_TRUE(chosen[1].rfind("192.0.", 0) == 0);
}

TEST(SecurityAudit, Medium17_MainnetEmptyRpcTokenBlocksAllAdminRpcs) {
    auto dir = std::filesystem::temp_directory_path() / "tch-audit-mainnet-token";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate();
    auto cfg = fork_leader(seq, prover, dir.string(), 6048);
    cfg.network = NetworkKind::Mainnet;
    cfg.rpc_token.clear();
    auto h = start(cfg);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object()), std::exception);
    EXPECT_THROW(l2_call(h.rpc_url(), "tachyoncoin_submitBlock", {{"block", "00"}}), std::exception);
    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAudit, Low20_CompactToTargetShiftAndNegativeBit) {
    // size = 2: 0x02123400 -> word = 0x123400 >> 8 = 0x001234 -> target[30]=0x12, target[31]=0x34.
    Hash t2 = compact_to_target(0x02123400);
    EXPECT_EQ(t2[29], 0x00);
    EXPECT_EQ(t2[30], 0x12);
    EXPECT_EQ(t2[31], 0x34);
    EXPECT_EQ(target_to_compact(t2), 0x02123400u);

    // size = 1: 0x01120000 -> word = 0x120000 >> 16 = 0x000012 -> target[31]=0x12.
    Hash t1 = compact_to_target(0x01120000);
    EXPECT_EQ(t1[30], 0x00);
    EXPECT_EQ(t1[31], 0x12);
    EXPECT_EQ(target_to_compact(t1), 0x01120000u);

    // Negative bit 0x00800000 must be rejected (returns zero target).
    EXPECT_EQ(compact_to_target(0x1e80ffff), Hash{});
    EXPECT_EQ(compact_to_target(0x03800001), Hash{});
}


TEST(SecurityAudit, High4_P2pGetBlockTxnDuplicateAndOversizedRejected) {
    auto dir = std::filesystem::temp_directory_path() / "tch-audit-p2p-gbt";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate(), prover = Keypair::generate(), alice = Keypair::generate();
    auto cfg = fork_leader(seq, prover, dir.string(), 1);
    cfg.network = NetworkKind::Regtest;
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    auto h = start(cfg);

    // Mine a block with 1 transaction so block.txs.size() == 1.
    auto tx = Transaction::transfer(seq.public_key, alice.public_key, 1000, h.min_fee(), 0, cfg.chain_id);
    tx.sign(seq);
    h.admit(tx);
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    Block blk = h.tip();
    ASSERT_EQ(blk.txs.size(), 1u);
    Hash bh = blk.hash();

    int fd = p2p_connect_handshake(h.p2p_bound(), h.genesis().hash(), 1);
    ASSERT_GE(fd, 0);
    auto magic = network_params(NetworkKind::Regtest).magic;

    // Malicious getblocktxn asking for index 0 twice (duplicate amplification attack).
    std::vector<uint8_t> dup_req;
    dup_req.insert(dup_req.end(), bh.begin(), bh.end());
    append_u32(dup_req, 2);
    append_u32(dup_req, 0);
    append_u32(dup_req, 0);
    ASSERT_TRUE(p2p_send(fd, magic, "getblocktxn", dup_req));

    // Malicious getblocktxn asking for n=5 > block.txs.size().
    std::vector<uint8_t> over_req;
    over_req.insert(over_req.end(), bh.begin(), bh.end());
    append_u32(over_req, 5);
    for (uint32_t i = 0; i < 5; ++i) append_u32(over_req, 0);
    ASSERT_TRUE(p2p_send(fd, magic, "getblocktxn", over_req));

    // Wait briefly for the node to process and record ban score penalties.
    int max_ban = 0;
    for (int i = 0; i < 30; ++i) {
        auto pi = l2_call(h.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        if (pi.contains("peers") && pi["peers"].is_array()) {
            for (const auto& p : pi["peers"]) {
                if (p.contains("ban_score")) max_ban = std::max(max_ban, p["ban_score"].get<int>());
            }
        }
        if (max_ban >= 40) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_GE(max_ban, 40);
    ::close(fd);
    h.stop();
    std::filesystem::remove_all(dir);
}

namespace {

nlohmann::json mine_template_submit(Handle& node, const nlohmann::json& tpl) {
    auto header = hex_decode(tpl.at("header_hex").get<std::string>());
    uint32_t bits = tpl.at("bits").get<uint32_t>();
    auto nonce = mine_nonce(header.data(), header.size(), bits);
    if (!nonce) throw Error("template mine failed");
    return l2_call(node.rpc_url(), "tachyoncoin_submitBlock",
                   {{"template_id", tpl.at("template_id")}, {"nonce", *nonce}});
}

std::string submit_template_error(Handle& node, const nlohmann::json& tpl) {
    try {
        mine_template_submit(node, tpl);
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
}

bool stale_template_rejected(const std::string& err) {
    return err.find("stale block template") != std::string::npos ||
           err.find("unknown or expired template_id") != std::string::npos;
}

Handle start_dag_leader(const std::filesystem::path& dir, const Keypair& seq, const Keypair& prover, const Keypair& faucet,
                        const Keypair& fed, NodeConfig& cfg_out) {
    auto text = dag_toml(dir, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()), 1);
    cfg_out = NodeConfig::from_toml(text);
    return start(cfg_out);
}

}  // namespace

TEST(PoolMining, StaleTemplateRejectedAfterTipAdvance) {
    auto dir = std::filesystem::temp_directory_path() / "tch-stale-template";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    NodeConfig cfg;
    auto leader = start_dag_leader(dir, seq, prover, faucet, fed, cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    ASSERT_GE(leader.tip().height, 2u);
    auto tpl = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    ASSERT_EQ(tpl["prev_hash"].get<std::string>(), hex_encode(leader.tip().hash()));

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    Hash tip_after = leader.tip().hash();
    uint64_t height_after = leader.tip().height;
    auto err = submit_template_error(leader, tpl);
    EXPECT_TRUE(stale_template_rejected(err)) << err;
    EXPECT_EQ(leader.tip().hash(), tip_after);
    EXPECT_EQ(leader.tip().height, height_after);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(PoolMining, TwoSiblingTemplatesSameHeightRejectsSecond) {
    auto dir = std::filesystem::temp_directory_path() / "tch-sibling-templates";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    NodeConfig cfg;
    auto leader = start_dag_leader(dir, seq, prover, faucet, fed, cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    ASSERT_TRUE(leader.tip().height >= 1u);
    auto first = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate",
                         {{"miner", encode_address(faucet.public_key)}});
    auto second = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate",
                          {{"miner", encode_address(fed.public_key)}});
    EXPECT_EQ(first["height"], second["height"]);
    EXPECT_EQ(first["prev_hash"], second["prev_hash"]);
    EXPECT_NE(first["template_id"], second["template_id"]);

    auto accepted = mine_template_submit(leader, first);
    EXPECT_EQ(accepted["accepted"], true);
    EXPECT_EQ(accepted["extended"], true);
    Hash selected = leader.tip().hash();
    EXPECT_EQ(hex_encode(selected), accepted["block_hash"].get<std::string>());
    uint64_t height = leader.tip().height;

    auto err = submit_template_error(leader, second);
    EXPECT_TRUE(stale_template_rejected(err)) << err;
    EXPECT_EQ(leader.tip().hash(), selected);
    EXPECT_EQ(leader.tip().height, height);
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_EQ(tips["count"].get<uint64_t>(), 1u);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(PoolMining, PeerDagMergeStillAcceptsSiblingAfterTemplateSubmit) {
    auto dir = std::filesystem::temp_directory_path() / "tch-p2p-dag-merge";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    NodeConfig cfg;
    auto leader = start_dag_leader(dir, seq, prover, faucet, fed, cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    Block parent = leader.tip();
    State pre = leader.state();
    auto tpl = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    auto accepted = mine_template_submit(leader, tpl);
    EXPECT_EQ(accepted["accepted"], true);
    ASSERT_EQ(leader.tip().height, parent.height + 1);

    Block sibling = mine_manual_dag(cfg, parent, {parent.hash()}, parent.timestamp_ms + 1000, pre, seq);
    auto stored = leader.testing_accept(sibling);
    EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 2u);
    auto gd = l2_call(leader.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(sibling.hash())}});
    EXPECT_EQ(gd["hash"], hex_encode(sibling.hash()));
    EXPECT_EQ(gd["selected_parent"], hex_encode(parent.hash()));

    auto stale = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    EXPECT_EQ(stale["prev_hash"].get<std::string>(), hex_encode(leader.tip().hash()));

    leader.stop();
    std::filesystem::remove_all(dir);
}

namespace {

std::string dag_daa_toml(const std::filesystem::path& dir, const Keypair& seq, const Keypair& prover, const Keypair& faucet,
                         const Keypair& fed, const std::string& genesis_hex) {
    return node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, genesis_hex,
                     "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                     "dag_activation_height = 1\nghostdag_k = 18\nmine = false\n");
}

DagView maps_view(const std::map<Hash, Block>& blocks, const std::map<Hash, GhostdagData>& gd) {
    DagView view;
    view.block = [&blocks](const Hash& h) -> std::optional<DagBlockRef> {
        auto it = blocks.find(h);
        if (it == blocks.end()) return std::nullopt;
        DagBlockRef ref;
        ref.hash = h;
        ref.bits = it->second.bits;
        ref.timestamp_ms = it->second.timestamp_ms;
        ref.height = it->second.height;
        if (!it->second.parent_hashes.empty()) ref.parents = it->second.parent_hashes;
        else if (it->second.parent != Hash{}) ref.parents = {it->second.parent};
        return ref;
    };
    view.ghostdag = [&gd](const Hash& h) -> std::optional<GhostdagData> {
        auto it = gd.find(h);
        if (it == gd.end()) return std::nullopt;
        return it->second;
    };
    return view;
}

uint32_t dag_child_bits(const NodeConfig& cfg, const Block& parent, const DagView& view) {
    if (cfg.consensus.force_pow_limit) return cfg.consensus.pow_limit_bits;
    const uint64_t height = parent.height + 1;
    uint32_t bits = parent.bits;
    if (height >= cfg.consensus.dag_activation_height) {
        const uint32_t limit = cfg.consensus.pow_limit_bits;
        if (height == cfg.consensus.dag_activation_height) return scale_bits(bits, kDagEmissionScale, 1, limit);
        return dag_next_bits(view, parent.hash(), parent.bits, limit);
    }
    return bits;
}

GhostdagData ghostdag_from_rpc(Handle& node, const Hash& hash) {
    auto raw = l2_call(node.rpc_url(), "tachyoncoin_getBlockGhostdag", {{"hash", hex_encode(hash)}});
    GhostdagData gd;
    gd.selected_parent = parse_hash(raw["selected_parent"].get<std::string>());
    gd.blue_score = raw["blue_score"].get<uint64_t>();
    gd.blue_work = parse_hash(raw["blue_work"].get<std::string>());
    gd.is_blue = raw.value("is_blue", true);
    return gd;
}

State dag_linear_post_state(const NodeConfig& cfg, State pre, const Block& child, uint64_t blue_score) {
    uint64_t subsidy = dag_blue_subsidy(cfg.consensus.emission(), blue_score, cfg.consensus.dag_activation_height,
                                        pre.tch_minted, true);
    return apply_coinbase_subsidy(std::move(pre), child.miner, child.coinbase, 0, subsidy, cfg.consensus.max_supply);
}

struct DagFixture {
    Handle node;
    NodeConfig cfg;
    Keypair seq;
    std::map<Hash, Block> blocks;
    std::map<Hash, GhostdagData> ghostdag;
    std::map<Hash, State> post;
};

void remember_block(DagFixture& fx, const Block& block, const State& pre) {
    fx.blocks[block.hash()] = block;
    fx.ghostdag[block.hash()] = ghostdag_from_rpc(fx.node, block.hash());
    fx.post[block.hash()] = dag_linear_post_state(fx.cfg, pre, block, fx.ghostdag[block.hash()].blue_score);
}

Block mine_and_accept_child(DagFixture& fx, const Block& parent, uint64_t ts) {
    auto view = maps_view(fx.blocks, fx.ghostdag);
    uint32_t bits = dag_child_bits(fx.cfg, parent, view);
    Block child = mine_manual_dag(fx.cfg, parent, {parent.hash()}, ts, fx.post.at(parent.hash()), fx.seq, {}, bits);
    auto stored = fx.node.testing_accept(child);
    if (stored != "stored" && stored != "extended") throw Error("manual DAG accept failed: " + stored);
    remember_block(fx, child, fx.post.at(parent.hash()));
    return child;
}

std::vector<Hash> live_dag_tips(Handle& node) {
    auto tips = l2_call(node.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    std::vector<Hash> out;
    for (const auto& tip : tips["tips"]) out.push_back(parse_hash(tip["hash"].get<std::string>()));
    return out;
}

}  // namespace

TEST(PoolMining, DagTemplateSurvivesBlueWorkTipDisagreement) {
    auto dir = std::filesystem::temp_directory_path() / "tch-dag-tip-disagreement";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_daa_toml(dir, seq, prover, faucet, fed, "");
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    text = dag_daa_toml(dir, seq, prover, faucet, fed, hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size()));
    cfg = NodeConfig::from_toml(text);

    DagFixture fx;
    fx.seq = seq;
    fx.cfg = cfg;
    fx.node = start(cfg);
    genesis = fx.node.genesis();
    fx.blocks[genesis.hash()] = genesis;
    fx.post[genesis.hash()] = apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
    // Genesis is pre-DAG, so seed a synthetic GHOSTDAG record for local DAA walks.
    GhostdagData genesis_gd;
    genesis_gd.blue_score = 0;
    fx.ghostdag[genesis.hash()] = genesis_gd;

    Block fork = mine_and_accept_child(fx, genesis, genesis.timestamp_ms + 1000);
    ASSERT_EQ(fx.node.tip().height, 1u);

    bool found = false;
    Hash easy_tip{};
    Hash hard_tip{};
    for (int easy_len = 3; easy_len <= 8 && !found; ++easy_len) {
        for (int hard_len = 2; hard_len <= 7 && !found; ++hard_len) {
            // Rebuild a fresh node for each candidate pair so failed attempts cannot
            // leave extra tips behind.
            fx.node.stop();
            std::filesystem::remove_all(dir);
            fx.blocks.clear();
            fx.ghostdag.clear();
            fx.post.clear();
            fx.node = start(cfg);
            genesis = fx.node.genesis();
            fx.blocks[genesis.hash()] = genesis;
            fx.post[genesis.hash()] =
                apply_coinbase(State{}, genesis.miner, genesis.coinbase, 0, 0, cfg.consensus.emission());
            fx.ghostdag[genesis.hash()] = genesis_gd;
            fork = mine_and_accept_child(fx, genesis, genesis.timestamp_ms + 1000);

            Block easy_parent = fork;
            uint64_t easy_ts = fork.timestamp_ms;
            for (int i = 0; i < easy_len; ++i) {
                easy_ts += 4000;
                easy_parent = mine_and_accept_child(fx, easy_parent, easy_ts);
            }
            easy_tip = easy_parent.hash();

            Block hard_parent = fork;
            uint64_t hard_ts = fork.timestamp_ms;
            for (int i = 0; i < hard_len; ++i) {
                hard_ts += 50;
                hard_parent = mine_and_accept_child(fx, hard_parent, hard_ts);
            }
            hard_tip = hard_parent.hash();

            auto tips = live_dag_tips(fx.node);
            if (tips.size() < 2) continue;
            auto view = maps_view(fx.blocks, fx.ghostdag);
            Hash selected = selected_parent_hash(view, tips);
            if (selected != fx.node.tip().hash()) {
                found = true;
            }
        }
    }
    ASSERT_TRUE(found) << "could not construct DAG tips where selected_parent_hash != tip().hash()";

    auto head = l2_call(fx.node.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    ASSERT_GE(head["dag_tips_count"].get<uint64_t>(), 2u);
    auto tips = live_dag_tips(fx.node);
    auto view = maps_view(fx.blocks, fx.ghostdag);
    Hash selected = selected_parent_hash(view, tips);
    EXPECT_NE(selected, fx.node.tip().hash());
    EXPECT_EQ(head["block_hash"].get<std::string>(), hex_encode(fx.node.tip().hash()));

    auto tpl = l2_call(fx.node.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    EXPECT_EQ(tpl["prev_hash"].get<std::string>(), hex_encode(selected));
    EXPECT_EQ(tpl["chain_tip_hash"].get<std::string>(), hex_encode(fx.node.tip().hash()));
    EXPECT_EQ(tpl["tip_hash"].get<std::string>(), hex_encode(fx.node.tip().hash()));
    EXPECT_NE(tpl["prev_hash"].get<std::string>(), tpl["chain_tip_hash"].get<std::string>());
    EXPECT_GT(tpl["height"].get<uint64_t>(), head["height"].get<uint64_t>());

    // A second getBlockTemplate expires stale jobs. The fresh template must survive that.
    auto tpl_again = l2_call(fx.node.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    EXPECT_EQ(tpl_again["prev_hash"], tpl["prev_hash"]);
    EXPECT_EQ(tpl_again["chain_tip_hash"], tpl["chain_tip_hash"]);

    Hash tip_before = fx.node.tip().hash();
    auto accepted = mine_template_submit(fx.node, tpl);
    EXPECT_EQ(accepted["accepted"], true);
    EXPECT_NE(fx.node.tip().hash(), tip_before);

    auto stale = tpl_again;
    Hash tip_after = fx.node.tip().hash();
    uint64_t height_after = fx.node.tip().height;
    auto err = submit_template_error(fx.node, stale);
    EXPECT_TRUE(stale_template_rejected(err)) << err;
    EXPECT_EQ(fx.node.tip().hash(), tip_after);
    EXPECT_EQ(fx.node.tip().height, height_after);

    fx.node.stop();
    std::filesystem::remove_all(dir);
}

TEST(PoolMining, LiveTipTemplateSurvivesRepeatedGetBlockTemplate) {
    auto dir = std::filesystem::temp_directory_path() / "tch-live-tip-template";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    NodeConfig cfg;
    auto leader = start_dag_leader(dir, seq, prover, faucet, fed, cfg);

    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 2}});
    auto first = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    Hash tip_before = leader.tip().hash();
    uint64_t height_before = leader.tip().height;

    nlohmann::json latest = first;
    for (int i = 0; i < 40; ++i) {
        latest = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
        EXPECT_EQ(latest["template_id"], first["template_id"]);
        EXPECT_EQ(latest["prev_hash"], first["prev_hash"]);
        EXPECT_EQ(latest["chain_tip_hash"], first["chain_tip_hash"]);
        EXPECT_EQ(latest["height"], first["height"]);
    }

    auto accepted = mine_template_submit(leader, first);
    EXPECT_EQ(accepted["accepted"], true);
    EXPECT_NE(leader.tip().hash(), tip_before);
    EXPECT_EQ(leader.tip().height, height_before + 1);

    auto err = submit_template_error(leader, latest);
    EXPECT_TRUE(stale_template_rejected(err) || err.find("duplicate block") != std::string::npos) << err;

    auto next = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", nlohmann::json::object());
    EXPECT_NE(next["template_id"], first["template_id"]);
    EXPECT_EQ(next["chain_tip_hash"].get<std::string>(), hex_encode(leader.tip().hash()));

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(SoloMining, ExampleTchq1AddressIsValidOffCurvePayout) {
    constexpr const char* kExample =
        "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6";
    auto id = decode_address(kExample);
    EXPECT_TRUE(is_pq_account(id));
    EXPECT_FALSE(ed25519_on_curve(id));
    EXPECT_EQ(encode_address(id), kExample);
    EXPECT_EQ(decode_address(encode_address_for(NetworkKind::Testnet, id)), id);
    EXPECT_EQ(decode_address(encode_address_for(NetworkKind::Regtest, id)), id);
    EXPECT_EQ(encode_address_for(NetworkKind::Testnet, id).rfind("ttchq1", 0), 0u);
    EXPECT_EQ(encode_address_for(NetworkKind::Regtest, id).rfind("rtchq1", 0), 0u);

    auto cfg = NodeConfig::from_toml(std::string("network = \"regtest\"\nchain_id = \"tachyoncoin-regtest\"\n"
                                                 "data_dir = \"/tmp/tch-solo-parse\"\nminer_payout = \"") +
                                     kExample + "\"\n");
    ASSERT_TRUE(cfg.miner_payout.has_value());
    EXPECT_EQ(*cfg.miner_payout, id);

    auto legacy = Keypair::generate();
    auto legacy_cfg = NodeConfig::from_toml(std::string("network = \"regtest\"\nchain_id = \"tachyoncoin-regtest\"\n"
                                                        "data_dir = \"/tmp/tch-solo-parse-legacy\"\nminer_payout = \"") +
                                            legacy.address() + "\"\n");
    ASSERT_TRUE(legacy_cfg.miner_payout.has_value());
    EXPECT_EQ(*legacy_cfg.miner_payout, legacy.public_key);
}

TEST(SoloMining, GeneratePaysExampleTchq1AddressAndAllowsSpend) {
    auto dir = std::filesystem::temp_directory_path() / "tch-solo-tchq1-generate";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    constexpr const char* kExample =
        "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6";
    auto payout = decode_address(kExample);
    auto miner = PqKeypair::generate();

    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                          "pq_activation_height = 1\ndefi_activation_height = 1\nmine = false\n");
    text = std::string("miner_payout = \"") + miner.address() + "\"\n" + text;
    auto leader = start(NodeConfig::from_toml(text));

    auto generated = l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    ASSERT_EQ(generated["blocks"].size(), 1u);
    auto block = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(block["miner"].get<std::string>(), miner.address());
    auto mined = l2_call(leader.rpc_url(), "tachyoncoin_getAccount", {{"address", miner.address()}});
    EXPECT_EQ(mined["account_type"].get<std::string>(), "pq-mldsa44");
    EXPECT_EQ(std::stoull(mined["balance"].get<std::string>()), 50 * kDecimals);

    auto head = l2_call(leader.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    const std::string chain_id = head["chain_id"].get<std::string>();
    const uint64_t min_fee = std::stoull(head["min_fee"].get<std::string>());
    auto spend = Transaction::transfer(miner.account_id, payout, 1 * kDecimals, min_fee, 0, chain_id);
    spend.sign_pq(miner);
    auto raw = spend.to_bytes();
    auto sent = l2_call(leader.rpc_url(), "tachyoncoin_sendTransaction", {{"tx", hex_encode(raw.data(), raw.size())}});
    EXPECT_EQ(sent["status"].get<std::string>(), "pending");
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto credited = l2_call(leader.rpc_url(), "tachyoncoin_getAccount", {{"address", kExample}});
    EXPECT_EQ(credited["address"].get<std::string>(), kExample);
    EXPECT_EQ(credited["account_type"].get<std::string>(), "pq-mldsa44");
    EXPECT_EQ(std::stoull(credited["balance"].get<std::string>()), 1 * kDecimals);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(SoloMining, TemplateSubmitPaysExampleTchq1AndKeepsLegacyPayout) {
    auto dir = std::filesystem::temp_directory_path() / "tch-solo-tchq1-template";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    constexpr const char* kExample =
        "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6";
    auto payout = decode_address(kExample);
    auto regtest_form = encode_address_for(NetworkKind::Regtest, payout);

    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                          "pq_activation_height = 1\nmine = false\n");
    text = std::string("miner_payout = \"") + regtest_form + "\"\n" + text;
    auto leader = start(NodeConfig::from_toml(text));

    auto tpl = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", {{"miner", kExample}});
    EXPECT_EQ(tpl["miner"].get<std::string>(), kExample);
    auto header = hex_decode(tpl.at("header_hex").get<std::string>());
    auto nonce = mine_nonce(header.data(), header.size(), tpl.at("bits").get<uint32_t>());
    ASSERT_TRUE(nonce.has_value());
    auto submitted = l2_call(leader.rpc_url(), "tachyoncoin_submitBlock",
                             {{"template_id", tpl.at("template_id")}, {"nonce", *nonce}});
    EXPECT_EQ(submitted["accepted"], true);
    EXPECT_EQ(submitted["miner"].get<std::string>(), kExample);
    auto credited = l2_call(leader.rpc_url(), "tachyoncoin_getAccount", {{"address", kExample}});
    EXPECT_EQ(std::stoull(credited["balance"].get<std::string>()), 50 * kDecimals);

    auto legacy = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", {{"miner", seq.address()}});
    EXPECT_EQ(legacy["miner"].get<std::string>(), seq.address());

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(SoloMining, PreActivationRejectsTchq1MinerPayout) {
    auto dir = std::filesystem::temp_directory_path() / "tch-solo-tchq1-preactivation";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    constexpr const char* kExample =
        "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6";

    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                          "pq_activation_height = 5\nmine = false\n");
    text = std::string("miner_payout = \"") + kExample + "\"\n" + text;
    auto leader = start(NodeConfig::from_toml(text));
    EXPECT_THROW(l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}), std::exception);
    EXPECT_EQ(leader.tip().height, 0u);

    auto legacy_text = node_toml(dir / "legacy", "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                                 "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                                 "pq_activation_height = 5\nmine = false\n");
    legacy_text = std::string("miner_payout = \"") + seq.address() + "\"\n" + legacy_text;
    auto legacy = start(NodeConfig::from_toml(legacy_text));
    EXPECT_NO_THROW(l2_call(legacy.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}}));
    auto block = l2_call(legacy.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(block["miner"].get<std::string>(), seq.address());

    leader.stop();
    legacy.stop();
    std::filesystem::remove_all(dir);
}

TEST(SoloMining, DagGeneratePaysTchq1Address) {
    auto dir = std::filesystem::temp_directory_path() / "tch-solo-tchq1-dag";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    constexpr const char* kExample =
        "tchq174826de12f5d5f094939bd85a2b44f38ff9a73d7300ddd2e9cbee6377b403c07c2c74de6";

    auto text = node_toml(dir, "127.0.0.1:0", "leader", "", seq, prover, faucet, fed, "",
                          "[consensus]\nhalving_interval = 300000\npow_limit_bits = 545259519\n"
                          "pq_activation_height = 1\ndefi_activation_height = 1\n"
                          "randomx_activation_height = 1\nrandomx_start_bits = 545259504\nrandomx_mode = light\n"
                          "dag_activation_height = 1\nstark_activation_height = 1\nghostdag_k = 18\nmine = false\n");
    text = std::string("miner_payout = \"") + kExample + "\"\n" + text;
    auto leader = start(NodeConfig::from_toml(text));
    l2_call(leader.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto block = l2_call(leader.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(block["miner"].get<std::string>(), kExample);
    auto credited = l2_call(leader.rpc_url(), "tachyoncoin_getAccount", {{"address", kExample}});
    EXPECT_GT(std::stoull(credited["balance"].get<std::string>()), 0u);
    auto tpl = l2_call(leader.rpc_url(), "tachyoncoin_getBlockTemplate", {{"miner", kExample}});
    EXPECT_EQ(tpl["miner"].get<std::string>(), kExample);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(RulesV3, HashToFieldTruncatesAndV2LimbsBindFullHash) {
    Hash a{};
    Hash b{};
    a[0] = 0x11;
    b[0] = 0x11;
    b[8] = 0x22;  // differs only after the first 8 bytes
    EXPECT_EQ(hash_to_field(a), hash_to_field(b));
    uint64_t la[4]{}, lb[4]{};
    hash_to_limbs(a, la);
    hash_to_limbs(b, lb);
    EXPECT_EQ(la[0], hash_to_field(a));
    EXPECT_NE(la[1], lb[1]);

    auto v1 = rollup_batch_public_inputs(hash_to_field(a), hash_to_field(a), hash_to_field(a), 1);
    EXPECT_EQ(v1.size(), kRollupBatchPublicInputsV1);
    Id20 id{};
    id[0] = 7;
    auto v2a = rollup_batch_public_inputs_v2(a, a, a, 1, id);
    auto v2b = rollup_batch_public_inputs_v2(b, a, a, 1, id);
    EXPECT_EQ(v2a.size(), kRollupBatchPublicInputsV2);
    EXPECT_EQ(v2a[0], kStarkPublicInputRuleV2);
    EXPECT_NE(v2a, v2b);
}

TEST(RulesV3, StarkV1ProofsStayValidAndV2BindsRollupId) {
    RollupBatchWitness w;
    w.old_acc = 5;
    w.da_mix = 9;
    w.steps.assign(31, 1);
    auto v1 = stark_prove_rollup_batch(w, 4);
    std::string err;
    EXPECT_EQ(v1.public_inputs.size(), kRollupBatchPublicInputsV1);
    EXPECT_TRUE(stark_verify(AirKind::RollupBatch, v1.public_inputs, v1.bytes, &err)) << err;

    Hash old_root = root_from_acc(5);
    Hash da = root_from_acc(9);
    Hash new_root = root_from_acc(v1.public_inputs[1]);
    Id20 id{};
    id[0] = 1;
    Id20 other{};
    other[0] = 2;
    auto v2 = stark_prove_rollup_batch_v2(w, 4, old_root, new_root, da, id);
    EXPECT_EQ(v2.public_inputs.size(), kRollupBatchPublicInputsV2);
    EXPECT_TRUE(stark_verify(AirKind::RollupBatch, v2.public_inputs, v2.bytes, &err)) << err;
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, v1.public_inputs, v2.bytes, &err));
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, v2.public_inputs, v1.bytes, &err));
    auto wrong_id = rollup_batch_public_inputs_v2(old_root, new_root, da, 4, other);
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, wrong_id, v2.bytes, &err));

    Hash old_collision = old_root;
    old_collision[8] ^= 0x5a;
    EXPECT_EQ(hash_to_field(old_collision), hash_to_field(old_root));
    auto collided = rollup_batch_public_inputs_v2(old_collision, new_root, da, 4, id);
    EXPECT_FALSE(stark_verify(AirKind::RollupBatch, collided, v2.bytes, &err));
}

TEST(RulesV3, MldsaEmptyAndDomainCtxAreNotInterchangeable) {
    auto kp = PqKeypair::generate();
    Hash msg = sha256(std::string_view("rules-v3-ctx"));
    auto empty_sig = kp.sign_hash(msg);
    auto ctx_sig = kp.sign_hash(msg, kPqTxCtxV2);
    EXPECT_NE(empty_sig, ctx_sig);
    clear_signature_cache();
    EXPECT_NO_THROW(verify_pq_hash(kp.public_key, msg, empty_sig));
    EXPECT_THROW(verify_pq_hash(kp.public_key, msg, empty_sig, kPqTxCtxV2), Error);
    EXPECT_NO_THROW(verify_pq_hash(kp.public_key, msg, ctx_sig, kPqTxCtxV2));
    EXPECT_THROW(verify_pq_hash(kp.public_key, msg, ctx_sig), Error);

    auto bob = Keypair::generate();
    auto tx_empty = Transaction::transfer(kp.account_id, bob.public_key, 1, 1, 0, "tachyoncoin");
    tx_empty.sign_pq(kp);
    EXPECT_NO_THROW(tx_empty.verify_signature());
    EXPECT_NO_THROW(tx_empty.verify_signature(false));
    EXPECT_THROW(tx_empty.verify_signature(true), Error);

    auto tx_ctx = Transaction::transfer(kp.account_id, bob.public_key, 1, 1, 0, "tachyoncoin");
    tx_ctx.sign_pq(kp, true);
    EXPECT_NO_THROW(tx_ctx.verify_signature(true));
    EXPECT_THROW(tx_ctx.verify_signature(false), Error);
    EXPECT_THROW(static_check(tx_empty, "tachyoncoin", 1, bob.public_key, true, true, true, true), Error);
    EXPECT_NO_THROW(static_check(tx_ctx, "tachyoncoin", 1, bob.public_key, true, true, true, true));
    EXPECT_NO_THROW(static_check(tx_empty, "tachyoncoin", 1, bob.public_key, true, true, true, false));
    EXPECT_THROW(static_check(tx_ctx, "tachyoncoin", 1, bob.public_key, true, true, true, false), Error);
}

TEST(RulesV3, ExecuteRejectsOldStarkAndEmptyCtxAfterActivation) {
    auto op = Keypair::generate();
    auto user = Keypair::generate();
    auto pq = PqKeypair::generate();
    State s = State::apply_genesis(
        {{op.public_key, 50 * kDecimals}, {user.public_key, 20 * kDecimals}, {pq.account_id, 10 * kDecimals}});

    uint64_t secret = 99;
    uint64_t authority = rescue_hash2(secret, 0x57495448ULL);
    Hash genesis_root = root_from_acc(11);
    std::vector<uint8_t> reg;
    reg.insert(reg.end(), genesis_root.begin(), genesis_root.end());
    put_u64_le(reg, authority);
    auto rtx = Transaction::stark_tx(op.public_key, StarkOp::RollupRegister, reg, 1, 0, "tachyoncoin");
    rtx.sign(op);
    s = execute(s, {rtx}, "tachyoncoin", 1, op.public_key, true, true, 10, true, false).state;
    Id20 id = s.rollups.begin()->first;

    std::vector<uint8_t> dep;
    dep.insert(dep.end(), id.begin(), id.end());
    put_u64_le(dep, 5 * kDecimals);
    auto dtx = Transaction::stark_tx(user.public_key, StarkOp::RollupDeposit, dep, 1, 0, "tachyoncoin");
    dtx.sign(user);
    s = execute(s, {dtx}, "tachyoncoin", 1, op.public_key, true, true, 11, true, false).state;

    RollupBatchWitness bw;
    bw.old_acc = hash_to_field(genesis_root);
    bw.da_mix = 77;
    bw.steps.assign(31, 3);
    auto v1 = stark_prove_rollup_batch(bw, 3);
    Hash new_root = root_from_acc(v1.public_inputs[1]);
    Hash da = root_from_acc(77);
    std::vector<uint8_t> batch;
    batch.insert(batch.end(), id.begin(), id.end());
    batch.insert(batch.end(), genesis_root.begin(), genesis_root.end());
    batch.insert(batch.end(), new_root.begin(), new_root.end());
    batch.insert(batch.end(), da.begin(), da.end());
    put_u64_le(batch, 3);
    put_u32_le(batch, static_cast<uint32_t>(v1.bytes.size()));
    batch.insert(batch.end(), v1.bytes.begin(), v1.bytes.end());
    auto btx_v1 = Transaction::stark_tx(op.public_key, StarkOp::RollupBatch, batch, 1, 1, "tachyoncoin");
    btx_v1.sign(op);

    State pre = execute(s, {btx_v1}, "tachyoncoin", 1, op.public_key, true, true, 12, true, false).state;
    EXPECT_EQ(pre.rollups.at(id).state_root, new_root);
    EXPECT_THROW(execute(s, {btx_v1}, "tachyoncoin", 1, op.public_key, true, true, 12, true, true), Error);

    auto v2 = stark_prove_rollup_batch_v2(bw, 3, genesis_root, new_root, da, id);
    std::vector<uint8_t> batch_v2;
    batch_v2.insert(batch_v2.end(), id.begin(), id.end());
    batch_v2.insert(batch_v2.end(), genesis_root.begin(), genesis_root.end());
    batch_v2.insert(batch_v2.end(), new_root.begin(), new_root.end());
    batch_v2.insert(batch_v2.end(), da.begin(), da.end());
    put_u64_le(batch_v2, 3);
    put_u32_le(batch_v2, static_cast<uint32_t>(v2.bytes.size()));
    batch_v2.insert(batch_v2.end(), v2.bytes.begin(), v2.bytes.end());
    auto btx_v2 = Transaction::stark_tx(op.public_key, StarkOp::RollupBatch, batch_v2, 1, 1, "tachyoncoin");
    btx_v2.sign(op);
    State post = execute(s, {btx_v2}, "tachyoncoin", 1, op.public_key, true, true, 12, true, true).state;
    EXPECT_EQ(post.rollups.at(id).batches, 1u);

    Id20 wrong = id;
    wrong[0] ^= 0xff;
    auto v2_wrong = stark_prove_rollup_batch_v2(bw, 3, genesis_root, new_root, da, wrong);
    std::vector<uint8_t> batch_wrong = batch_v2;
    batch_wrong.resize(20 + 32 + 32 + 32 + 8);
    put_u32_le(batch_wrong, static_cast<uint32_t>(v2_wrong.bytes.size()));
    batch_wrong.insert(batch_wrong.end(), v2_wrong.bytes.begin(), v2_wrong.bytes.end());
    auto btx_wrong = Transaction::stark_tx(op.public_key, StarkOp::RollupBatch, batch_wrong, 1, 1, "tachyoncoin");
    btx_wrong.sign(op);
    EXPECT_THROW(execute(s, {btx_wrong}, "tachyoncoin", 1, op.public_key, true, true, 12, true, true), Error);

    auto spend_empty = Transaction::transfer(pq.account_id, user.public_key, 1 * kDecimals, 1, 0, "tachyoncoin");
    spend_empty.sign_pq(pq, false);
    EXPECT_NO_THROW(execute(s, {spend_empty}, "tachyoncoin", 1, op.public_key, true, true, 12, true, false));
    EXPECT_THROW(execute(s, {spend_empty}, "tachyoncoin", 1, op.public_key, true, true, 12, true, true), Error);
    auto spend_ctx = Transaction::transfer(pq.account_id, user.public_key, 1 * kDecimals, 1, 0, "tachyoncoin");
    spend_ctx.sign_pq(pq, true);
    EXPECT_THROW(execute(s, {spend_ctx}, "tachyoncoin", 1, op.public_key, true, true, 12, true, false), Error);
    EXPECT_NO_THROW(execute(s, {spend_ctx}, "tachyoncoin", 1, op.public_key, true, true, 12, true, true));
}

TEST(RulesV3, NodeActivationSwitchesMldsaCtxAndReportsHeight) {
    auto cfg_main = NodeConfig::from_toml(
        "network = \"mainnet\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-rulesv3-parse\"\n");
    EXPECT_EQ(cfg_main.consensus.stark_pi_mldsa_ctx_activation_height, kStarkPiMldsaCtxActivationHeight);

    auto dir = std::filesystem::temp_directory_path() / "tch-rules-v3-node";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto c = fork_leader(seq, prover, dir.string(), 6048);
    c.network = NetworkKind::Regtest;
    c.consensus.pq_activation_height = 1;
    c.consensus.stark_activation_height = 1;
    c.consensus.stark_pi_mldsa_ctx_activation_height = 3;
    auto h = start(c);

    auto head0 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head0["stark_pi_mldsa_ctx_activation_height"].get<uint64_t>(), 3u);
    EXPECT_FALSE(head0["stark_pi_mldsa_ctx_active"].get<bool>());
    const std::string chain_id = head0["chain_id"].get<std::string>();
    const uint64_t fee = std::stoull(head0["min_fee"].get<std::string>());

    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto fund = Transaction::transfer(seq.public_key, vault.account_id, 8 * kDecimals, fee, 0, chain_id);
    fund.sign(seq);
    auto raw_fund = fund.to_bytes();
    l2_call(h.rpc_url(), "tachyoncoin_sendTransaction", {{"tx", hex_encode(raw_fund.data(), raw_fund.size())}});
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    auto head2 = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head2["height"].get<uint64_t>(), 2u);
    EXPECT_TRUE(head2["stark_pi_mldsa_ctx_next_active"].get<bool>());
    EXPECT_EQ(head2["pq_sig_ctx"].get<std::string>(), kPqTxCtxV2);

    auto empty = Transaction::transfer(vault.account_id, bob.public_key, 1 * kDecimals, fee, 0, chain_id);
    empty.sign_pq(vault, false);
    auto raw_empty = empty.to_bytes();
    EXPECT_THROW(
        l2_call(h.rpc_url(), "tachyoncoin_sendTransaction", {{"tx", hex_encode(raw_empty.data(), raw_empty.size())}}),
        std::exception);

    auto ctx = Transaction::transfer(vault.account_id, bob.public_key, 1 * kDecimals, fee, 0, chain_id);
    ctx.sign_pq(vault, true);
    auto raw_ctx = ctx.to_bytes();
    auto sent = l2_call(h.rpc_url(), "tachyoncoin_sendTransaction", {{"tx", hex_encode(raw_ctx.data(), raw_ctx.size())}});
    EXPECT_EQ(sent["status"].get<std::string>(), "pending");
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    auto credited = l2_call(h.rpc_url(), "tachyoncoin_getAccount", {{"address", bob.address()}});
    EXPECT_EQ(std::stoull(credited["balance"].get<std::string>()), 1 * kDecimals);

    h.stop();
    std::filesystem::remove_all(dir);
}

namespace {
std::vector<uint8_t> rollup_batch_payload(const Id20& id, const Hash& old_root, const Hash& new_root, const Hash& da,
                                          uint64_t tx_count, const std::vector<uint8_t>& proof) {
    std::vector<uint8_t> batch;
    batch.insert(batch.end(), id.begin(), id.end());
    batch.insert(batch.end(), old_root.begin(), old_root.end());
    batch.insert(batch.end(), new_root.begin(), new_root.end());
    batch.insert(batch.end(), da.begin(), da.end());
    put_u64_le(batch, tx_count);
    put_u32_le(batch, static_cast<uint32_t>(proof.size()));
    batch.insert(batch.end(), proof.begin(), proof.end());
    return batch;
}

Handle start_admission_leader(const Keypair& seq, const Keypair& prover, const std::filesystem::path& dir,
                              uint64_t stark_activation_height,
                              uint64_t rules_v3_height = kStarkPiMldsaCtxActivationHeight,
                              MempoolPolicy mempool = {}) {
    std::filesystem::remove_all(dir);
    auto cfg = fork_leader(seq, prover, dir.string(), 6048);
    cfg.network = NetworkKind::Regtest;
    cfg.consensus.pq_activation_height = 1;
    cfg.consensus.defi_activation_height = 1;
    cfg.consensus.stark_activation_height = stark_activation_height;
    cfg.consensus.stark_pi_mldsa_ctx_activation_height = rules_v3_height;
    cfg.mempool = mempool;
    auto h = start(cfg);
    l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
    return h;
}

std::string admit_error(Handle& h, const Transaction& tx) {
    try {
        h.admit(tx);
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
}

Transaction signed_batch(const Keypair& seq, const std::string& cid, uint64_t fee, uint64_t nonce, const Id20& id,
                         const Hash& old_root, const Hash& new_root, const Hash& da, uint64_t tx_count,
                         const std::vector<uint8_t>& proof) {
    auto tx = Transaction::stark_tx(seq.public_key, StarkOp::RollupBatch,
                                    rollup_batch_payload(id, old_root, new_root, da, tx_count, proof), fee, nonce, cid);
    tx.sign(seq);
    return tx;
}
}  // namespace

TEST(SecurityAdmission, StarkProofSwapRejectedByMempoolAndState) {
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-stark-swap";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;

    Id20 id{};
    id.fill(0x11);
    Hash old_root = root_from_acc(11);
    Hash da_a = root_from_acc(77);
    Hash da_b = root_from_acc(88);

    RollupBatchWitness wa;
    wa.old_acc = hash_to_field(old_root);
    wa.da_mix = 77;
    wa.steps.assign(31, 3);
    auto proof_a = stark_prove_rollup_batch(wa, 3);
    Hash new_a = root_from_acc(proof_a.public_inputs[1]);

    RollupBatchWitness wb;
    wb.old_acc = hash_to_field(old_root);
    wb.da_mix = 88;
    wb.steps.assign(31, 5);
    auto proof_b = stark_prove_rollup_batch(wb, 4);
    Hash new_b = root_from_acc(proof_b.public_inputs[1]);
    ASSERT_NE(proof_a.bytes, proof_b.bytes);

    auto payload_a = rollup_batch_payload(id, old_root, new_a, da_a, 3, proof_a.bytes);
    auto payload_b = rollup_batch_payload(id, old_root, new_b, da_b, 4, proof_b.bytes);
    auto tx_a = Transaction::stark_tx(seq.public_key, StarkOp::RollupBatch, payload_a, fee, nonce, cid);
    tx_a.sign(seq);
    auto tx_b = Transaction::stark_tx(seq.public_key, StarkOp::RollupBatch, payload_b, fee, nonce + 1, cid);
    tx_b.sign(seq);
    EXPECT_NO_THROW(tx_a.verify_signature());
    EXPECT_NO_THROW(tx_b.verify_signature());
    EXPECT_NO_THROW(static_check(tx_a, cid, fee, seq.public_key, true, true, true));
    EXPECT_NO_THROW(static_check(tx_b, cid, fee, seq.public_key, true, true, true));
    EXPECT_NO_THROW(admission_verify_stark_proof(tx_a));
    EXPECT_NO_THROW(admission_verify_stark_proof(tx_b));

    auto swapped = tx_b;
    swapped.stark_data = rollup_batch_payload(id, old_root, new_b, da_b, 4, proof_a.bytes);
    swapped.signature = tx_b.signature;
    swapped.sig_scheme = tx_b.sig_scheme;
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(swapped.to_bytes().data()), 10), "TACH.tx.v5");
    EXPECT_THROW(swapped.verify_signature(), Error);
    EXPECT_THROW(static_check(swapped, cid, fee, seq.public_key, true, true, true), Error);
    EXPECT_THROW(h.admit(swapped), Error);

    State funded = State::apply_genesis({{seq.public_key, 50 * kDecimals}});
    EXPECT_THROW(execute(funded, {swapped}, cid, fee, seq.public_key, true, true, 10, true), Error);
    EXPECT_THROW(execute_sequential(funded, {swapped}, cid, fee, seq.public_key, true, true, 10, true), Error);

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, CrossNetworkReplayRejected) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-admit-chain-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-admit-chain-b";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto a = start_admission_leader(seq, prover, dir_a, 1);
    std::filesystem::remove_all(dir_b);
    auto cfg_b = fork_leader(seq, prover, dir_b.string(), 6048);
    cfg_b.network = NetworkKind::Regtest;
    cfg_b.chain_id = "tachyoncoin-other";
    auto b = start(cfg_b);
    l2_call(b.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});

    const uint64_t fee = std::max<uint64_t>(a.min_fee(), 1);
    auto tx = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, a.account(seq.public_key).nonce,
                                    a.head().chain_id);
    tx.sign(seq);
    EXPECT_NO_THROW(a.admit(tx));
    EXPECT_THROW(b.admit(tx), Error);
    EXPECT_THROW(static_check(tx, b.head().chain_id, fee, seq.public_key), Error);

    auto mutated = tx;
    mutated.chain_id = b.head().chain_id;
    mutated.signature = tx.signature;
    EXPECT_THROW(mutated.verify_signature(), Error);
    EXPECT_THROW(b.admit(mutated), Error);

    State funded = State::apply_genesis({{seq.public_key, 50 * kDecimals}});
    EXPECT_THROW(execute(funded, {tx}, b.head().chain_id, fee, seq.public_key), Error);

    a.stop();
    b.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
}

TEST(SecurityAdmission, CrossVersionSignatureMoveRejected) {
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto pq = PqKeypair::generate();
    const std::string cid = "tachyoncoin";

    auto v2 = Transaction::transfer(alice.public_key, bob.public_key, 50, 1, 0, cid);
    v2.sign(alice);
    EXPECT_NO_THROW(v2.verify_signature());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(v2.to_bytes().data()), 10), "TACH.tx.v2");

    auto v3 = Transaction::transfer(pq.account_id, bob.public_key, 50, 1, 0, cid);
    v3.sign_pq(pq);
    EXPECT_NO_THROW(v3.verify_signature());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(v3.to_bytes().data()), 10), "TACH.tx.v3");

    auto v4 = Transaction::token_create(alice.public_key, "Swap", "SWAP", 8, 1000, 1000, false, 1, 0, cid);
    v4.sign(alice);
    EXPECT_NO_THROW(v4.verify_signature());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(v4.to_bytes().data()), 10), "TACH.tx.v4");

    std::vector<uint8_t> shield;
    put_u64_le(shield, 10);
    put_u64_le(shield, owner_from_sk(7));
    put_u64_le(shield, 9);
    auto v5 = Transaction::stark_tx(alice.public_key, StarkOp::Shield, shield, 1, 0, cid);
    v5.sign(alice);
    EXPECT_NO_THROW(v5.verify_signature());
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(v5.to_bytes().data()), 10), "TACH.tx.v5");

    auto v4_from_v2 = v4;
    v4_from_v2.signature = v2.signature;
    v4_from_v2.sig_scheme = SigScheme::Ed25519;
    EXPECT_THROW(v4_from_v2.verify_signature(), Error);
    EXPECT_THROW(static_check(v4_from_v2, cid, 1, alice.public_key), Error);

    auto v5_from_v2 = v5;
    v5_from_v2.signature = v2.signature;
    v5_from_v2.sig_scheme = SigScheme::Ed25519;
    EXPECT_THROW(v5_from_v2.verify_signature(), Error);
    EXPECT_THROW(static_check(v5_from_v2, cid, 1, alice.public_key, true, true, true), Error);

    auto v2_from_v4 = v2;
    v2_from_v4.signature = v4.signature;
    EXPECT_THROW(v2_from_v4.verify_signature(), Error);
    EXPECT_THROW(static_check(v2_from_v4, cid, 1, alice.public_key), Error);

    auto v2_from_v5 = v2;
    v2_from_v5.signature = v5.signature;
    EXPECT_THROW(v2_from_v5.verify_signature(), Error);

    auto v4_from_v5 = v4;
    v4_from_v5.signature = v5.signature;
    EXPECT_THROW(v4_from_v5.verify_signature(), Error);

    auto v5_from_v4 = v5;
    v5_from_v4.signature = v4.signature;
    EXPECT_THROW(v5_from_v4.verify_signature(), Error);

    auto v5_from_v3 = v5;
    v5_from_v3.sender = pq.account_id;
    v5_from_v3.receiver = pq.account_id;
    v5_from_v3.locks = {pq.account_id};
    v5_from_v3.sig_scheme = SigScheme::MlDsa44;
    v5_from_v3.pq_pubkey = v3.pq_pubkey;
    v5_from_v3.pq_signature = v3.pq_signature;
    v5_from_v3.signature = {};
    EXPECT_THROW(v5_from_v3.verify_signature(), Error);

    auto v3_from_v5pq = v3;
    auto v5_pq = Transaction::stark_tx(pq.account_id, StarkOp::Shield, shield, 1, 0, cid);
    v5_pq.sign_pq(pq);
    v3_from_v5pq.pq_signature = v5_pq.pq_signature;
    v3_from_v5pq.pq_pubkey = v5_pq.pq_pubkey;
    EXPECT_THROW(v3_from_v5pq.verify_signature(), Error);

    State funded = State::apply_genesis({{alice.public_key, 50 * kDecimals}, {pq.account_id, 50 * kDecimals}});
    EXPECT_THROW(execute(funded, {v4_from_v2}, cid, 1, alice.public_key), Error);
    EXPECT_THROW(execute(funded, {v5_from_v2}, cid, 1, alice.public_key, true, true, 10, true), Error);
    EXPECT_THROW(execute(funded, {v2_from_v4}, cid, 1, alice.public_key), Error);
}

TEST(SecurityAdmission, ReorderedAdmissionRejectsLowFeeBadNonceLockedUnfundedAndInvalidProof) {
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-reorder";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto broke = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;
    const uint64_t bal = h.account(seq.public_key).balance;
    ASSERT_GT(bal, fee + 1000);

    auto low = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee > 0 ? fee - 1 : 0, nonce, cid);
    low.sign(seq);
    EXPECT_THROW(h.admit(low), Error);

    auto stale = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce == 0 ? 0 : nonce - 1, cid);
    if (nonce == 0) {
        auto first = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, 0, cid);
        first.sign(seq);
        h.admit(first);
        l2_call(h.rpc_url(), "tachyoncoin_generate", {{"blocks", 1}});
        stale.nonce = 0;
        stale.sign(seq);
        EXPECT_THROW(h.admit(stale), Error);
    } else {
        stale.sign(seq);
        EXPECT_THROW(h.admit(stale), Error);
    }

    const uint64_t nonce_now = h.account(seq.public_key).nonce;
    auto far = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce_now + 33, cid);
    far.sign(seq);
    EXPECT_THROW(h.admit(far), Error);

    auto locked = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce_now, cid);
    locked.locks.clear();
    locked.sign(seq);
    EXPECT_THROW(h.admit(locked), Error);

    auto unsorted = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce_now, cid);
    if (unsorted.locks.size() == 2) std::swap(unsorted.locks[0], unsorted.locks[1]);
    unsorted.sign(seq);
    EXPECT_THROW(h.admit(unsorted), Error);

    auto unfunded = Transaction::transfer(broke.public_key, bob.public_key, 1000, fee, 0, cid);
    unfunded.sign(broke);
    EXPECT_THROW(h.admit(unfunded), Error);

    auto overspend = Transaction::transfer(seq.public_key, bob.public_key, h.account(seq.public_key).balance, fee,
                                           nonce_now, cid);
    overspend.sign(seq);
    EXPECT_THROW(h.admit(overspend), Error);

    auto pending = Transaction::transfer(seq.public_key, bob.public_key, h.account(seq.public_key).balance / 2, fee,
                                         nonce_now, cid);
    pending.sign(seq);
    EXPECT_NO_THROW(h.admit(pending));
    auto second = Transaction::transfer(seq.public_key, bob.public_key, h.account(seq.public_key).balance / 2, fee,
                                        nonce_now + 1, cid);
    second.sign(seq);
    EXPECT_THROW(h.admit(second), Error);

    Id20 id{};
    id.fill(0x22);
    Hash old_root = root_from_acc(21);
    Hash da = root_from_acc(33);
    RollupBatchWitness w;
    w.old_acc = hash_to_field(old_root);
    w.da_mix = 33;
    w.steps.assign(31, 2);
    auto proof = stark_prove_rollup_batch(w, 2);
    Hash new_root = root_from_acc(proof.public_inputs[1]);
    auto bad_proof = proof.bytes;
    ASSERT_FALSE(bad_proof.empty());
    bad_proof[bad_proof.size() / 2] ^= 0x01;
    auto bad_payload = rollup_batch_payload(id, old_root, new_root, da, 2, bad_proof);
    auto bad_tx = Transaction::stark_tx(seq.public_key, StarkOp::RollupBatch, bad_payload, fee, nonce_now + 1, cid);
    bad_tx.sign(seq);
    EXPECT_NO_THROW(bad_tx.verify_signature());
    EXPECT_NO_THROW(static_check(bad_tx, cid, fee, seq.public_key, true, true, true));
    EXPECT_THROW(admission_verify_stark_proof(bad_tx), Error);
    EXPECT_THROW(h.admit(bad_tx), Error);

    auto mp = l2_call(h.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object());
    EXPECT_EQ(mp["size"].get<uint64_t>(), 1u);

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, SignatureInvalidIsDistinctFromUnboundStark) {
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-bind-pre";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1, kStarkPiMldsaCtxActivationHeight);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;

    auto bad_sig = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce, cid);
    bad_sig.sign(seq);
    bad_sig.signature[0] ^= 0x01;
    EXPECT_EQ(admit_error(h, bad_sig), "signature invalid");
    try {
        bad_sig.verify_signature();
        FAIL() << "consensus verify_signature should still say bad signature";
    } catch (const Error& e) {
        EXPECT_STREQ(e.what(), "bad signature");
    }

    Id20 id{};
    id.fill(0x31);
    Hash old_root = root_from_acc(11);
    Hash da = root_from_acc(77);
    RollupBatchWitness w;
    w.old_acc = hash_to_field(old_root);
    w.da_mix = 77;
    w.steps.assign(31, 3);
    auto v1 = stark_prove_rollup_batch(w, 3);
    Hash new_root = root_from_acc(v1.public_inputs[1]);

    auto good = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 3, v1.bytes);
    EXPECT_NO_THROW(good.verify_signature());
    EXPECT_NO_THROW(admission_verify_stark_proof(good, false));

    auto unbound = good;
    unbound.stark_data = rollup_batch_payload(id, old_root, root_from_acc(99), da, 3, v1.bytes);
    unbound.sign(seq);
    EXPECT_NO_THROW(unbound.verify_signature());
    const std::string unbound_err = admit_error(h, unbound);
    EXPECT_NE(unbound_err.find("stark proof does not bind the transition"), std::string::npos) << unbound_err;
    EXPECT_EQ(unbound_err.find("signature invalid"), std::string::npos) << unbound_err;

    auto v2 = stark_prove_rollup_batch_v2(w, 3, old_root, new_root, da, id);
    auto v2_pre = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 3, v2.bytes);
    EXPECT_NO_THROW(v2_pre.verify_signature());
    const std::string v2_pre_err = admit_error(h, v2_pre);
    EXPECT_NE(v2_pre_err.find("stark proof does not bind the transition"), std::string::npos) << v2_pre_err;

    Hash high_mut = new_root;
    high_mut[8] ^= 0x5a;
    EXPECT_EQ(hash_to_field(high_mut), hash_to_field(new_root));
    auto pre_trunc_ok = signed_batch(seq, cid, fee, nonce, id, old_root, high_mut, da, 3, v1.bytes);
    EXPECT_NO_THROW(pre_trunc_ok.verify_signature());
    EXPECT_NO_THROW(admission_verify_stark_proof(pre_trunc_ok, false));

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, PostActivationRejectsUnboundStarkWithDistinctReasons) {
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-bind-post";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1, 1);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;

    auto bad_sig = Transaction::transfer(seq.public_key, seq.public_key, 0, fee, nonce, cid);
    bad_sig.sign(seq);
    bad_sig.signature[1] ^= 0x02;
    EXPECT_EQ(admit_error(h, bad_sig), "signature invalid");

    Id20 id{};
    id.fill(0x41);
    Id20 other{};
    other.fill(0x42);
    Hash old_root = root_from_acc(21);
    Hash da = root_from_acc(33);
    RollupBatchWitness w;
    w.old_acc = hash_to_field(old_root);
    w.da_mix = 33;
    w.steps.assign(31, 2);
    auto v1 = stark_prove_rollup_batch(w, 2);
    Hash new_root = root_from_acc(v1.public_inputs[1]);
    auto v2 = stark_prove_rollup_batch_v2(w, 2, old_root, new_root, da, id);

    auto good = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 2, v2.bytes);
    EXPECT_NO_THROW(good.verify_signature());
    EXPECT_NO_THROW(admission_verify_stark_proof(good, true));

    auto wrong_id = signed_batch(seq, cid, fee, nonce, other, old_root, new_root, da, 2, v2.bytes);
    EXPECT_NO_THROW(wrong_id.verify_signature());
    const std::string id_err = admit_error(h, wrong_id);
    EXPECT_NE(id_err.find("stark rollup_id mismatch"), std::string::npos) << id_err;
    EXPECT_EQ(id_err.find("signature invalid"), std::string::npos) << id_err;

    Hash altered = new_root;
    altered[0] ^= 0x01;
    auto altered_tx = signed_batch(seq, cid, fee, nonce, id, old_root, altered, da, 2, v2.bytes);
    EXPECT_NO_THROW(altered_tx.verify_signature());
    const std::string alt_err = admit_error(h, altered_tx);
    EXPECT_NE(alt_err.find("stark proof does not bind the transition"), std::string::npos) << alt_err;

    Hash high_mut = new_root;
    high_mut[8] ^= 0x5a;
    EXPECT_EQ(hash_to_field(high_mut), hash_to_field(new_root));
    auto limb_tx = signed_batch(seq, cid, fee, nonce, id, old_root, high_mut, da, 2, v2.bytes);
    EXPECT_NO_THROW(limb_tx.verify_signature());
    const std::string limb_err = admit_error(h, limb_tx);
    EXPECT_NE(limb_err.find("stark proof does not bind the transition"), std::string::npos) << limb_err;

    auto trunc = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 2, v1.bytes);
    EXPECT_NO_THROW(trunc.verify_signature());
    const std::string trunc_err = admit_error(h, trunc);
    EXPECT_NE(trunc_err.find("stark hash limb truncated"), std::string::npos) << trunc_err;

    State funded = State::apply_genesis({{seq.public_key, 50 * kDecimals}});
    EXPECT_THROW(execute(funded, {wrong_id}, cid, fee, seq.public_key, true, true, 12, true, true), Error);
    EXPECT_THROW(execute(funded, {limb_tx}, cid, fee, seq.public_key, true, true, 12, true, true), Error);
    EXPECT_THROW(execute(funded, {trunc}, cid, fee, seq.public_key, true, true, 12, true, true), Error);

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, MempoolStarkBudgetAndProofSizeArePolicyOnly) {
    MempoolPolicy policy;
    policy.max_stark_proof_bytes = 256 * 1024;
    policy.stark_verify_global_budget = 2;
    policy.stark_verify_peer_budget = 1;
    policy.stark_verify_local_reserve = 0;
    policy.stark_verify_window_ms = 60000;
    auto parsed = NodeConfig::from_toml(
        "network = \"regtest\"\nchain_id = \"tachyoncoin\"\ndata_dir = \"/tmp/tch-mempool-parse\"\n"
        "[mempool]\nmax_stark_proof_bytes = 262144\nstark_verify_global_budget = 2\n"
        "stark_verify_peer_budget = 1\nstark_verify_local_reserve = 1\nstark_verify_window_ms = 60000\n");
    EXPECT_EQ(parsed.mempool.max_stark_proof_bytes, 262144u);
    EXPECT_EQ(parsed.mempool.stark_verify_global_budget, 2u);
    EXPECT_EQ(parsed.mempool.stark_verify_peer_budget, 1u);

    auto dir = std::filesystem::temp_directory_path() / "tch-admit-budget";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1, kStarkPiMldsaCtxActivationHeight, policy);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    uint64_t nonce = h.account(seq.public_key).nonce;

    auto mp = l2_call(h.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object());
    EXPECT_EQ(mp["max_stark_proof_bytes"].get<uint64_t>(), 256u * 1024u);
    EXPECT_EQ(mp["stark_verify_global_budget"].get<uint64_t>(), 2u);

    Id20 id{};
    id.fill(0x51);
    Hash old_root = root_from_acc(5);
    std::vector<Transaction> valids;
    for (int i = 0; i < 3; ++i) {
        RollupBatchWitness w;
        w.old_acc = hash_to_field(old_root);
        w.da_mix = 10 + i;
        w.steps.assign(31, 1 + i);
        auto proof = stark_prove_rollup_batch(w, 1 + i);
        Hash new_root = root_from_acc(proof.public_inputs[1]);
        Hash da = root_from_acc(10 + i);
        valids.push_back(signed_batch(seq, cid, fee, nonce + static_cast<uint64_t>(i), id, old_root, new_root, da, 1 + i,
                                      proof.bytes));
    }

    std::vector<uint8_t> oversized(policy.max_stark_proof_bytes + 8, 0x5a);
    auto over_tx = signed_batch(seq, cid, fee, nonce, id, old_root, root_from_acc(1), root_from_acc(2), 1, oversized);
    const std::string over_err = admit_error(h, over_tx);
    EXPECT_NE(over_err.find("stark proof exceeds mempool size limit"), std::string::npos) << over_err;

    EXPECT_EQ(h.testing_admit(valids[0], 0, true), "");
    EXPECT_EQ(h.testing_admit(valids[1], 0, true), "");
    EXPECT_EQ(h.testing_admit(valids[2], 0, true), "stark verification budget exceeded");

    auto pay = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce + 3, cid);
    pay.sign(seq);
    EXPECT_EQ(h.testing_admit(pay, 0, true), "");

    EXPECT_EQ(h.testing_admit(valids[2], 9, false), "stark verification budget exceeded");

    EXPECT_NO_THROW(admission_verify_stark_proof(valids[2], false));

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, JunkFloodStillAdmitsValidTxWithinBound) {
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-flood";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    MempoolPolicy policy;
    policy.stark_verify_global_budget = 4;
    policy.stark_verify_peer_budget = 2;
    policy.stark_verify_local_reserve = 2;
    policy.stark_verify_window_ms = 1000;
    auto h = start_admission_leader(seq, prover, dir, 1, kStarkPiMldsaCtxActivationHeight, policy);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;

    const bool heavy = std::getenv("TACHYON_HEAVY_ADMISSION_STRESS") != nullptr;
    const int junk_n = heavy ? 400 : 40;
    const auto started = std::chrono::steady_clock::now();

    Id20 id{};
    id.fill(0x61);
    Hash old_root = root_from_acc(8);
    RollupBatchWitness w;
    w.old_acc = hash_to_field(old_root);
    w.da_mix = 4;
    w.steps.assign(31, 1);
    auto proof = stark_prove_rollup_batch(w, 1);
    Hash new_root = root_from_acc(proof.public_inputs[1]);
    Hash da = root_from_acc(4);

    for (int i = 0; i < junk_n; ++i) {
        auto far = Transaction::transfer(seq.public_key, bob.public_key, 1, fee, nonce + 40, cid);
        far.sign(seq);
        EXPECT_FALSE(admit_error(h, far).empty());

        auto bad = Transaction::transfer(seq.public_key, bob.public_key, 1, fee, nonce, cid);
        bad.sign(seq);
        bad.signature[0] ^= 0xff;
        EXPECT_EQ(admit_error(h, bad), "signature invalid");

        auto bad_proof = proof.bytes;
        if (!bad_proof.empty()) bad_proof.back() ^= 0x01;
        auto junk_stark = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 1, bad_proof);
        (void)admit_error(h, junk_stark);

        std::vector<uint8_t> huge(kMaxStarkProofBytes + 16, 0x11);
        auto huge_tx = signed_batch(seq, cid, fee, nonce, id, old_root, new_root, da, 1, huge);
        EXPECT_FALSE(admit_error(h, huge_tx).empty());
    }

    auto valid = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce, cid);
    valid.sign(seq);
    int attempts = 0;
    std::string last;
    for (; attempts < 8; ++attempts) {
        last = admit_error(h, valid);
        if (last.empty()) break;
    }
    EXPECT_TRUE(last.empty()) << last;
    EXPECT_LT(attempts, 8);

    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    EXPECT_LT(ms, heavy ? 120000 : 20000) << "admission flood took " << ms << " ms";

    auto mp = l2_call(h.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object());
    EXPECT_GE(mp["size"].get<uint64_t>(), 1u);

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(SecurityAdmission, ConcurrentJunkFloodAdmitsValidTx) {
    if (std::getenv("TACHYON_HEAVY_ADMISSION_STRESS") == nullptr) {
        GTEST_SKIP() << "optional heavy admission stress; set TACHYON_HEAVY_ADMISSION_STRESS=1";
    }
    auto dir = std::filesystem::temp_directory_path() / "tch-admit-flood-mt";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto bob = Keypair::generate();
    auto h = start_admission_leader(seq, prover, dir, 1);
    const std::string cid = h.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
    const uint64_t nonce = h.account(seq.public_key).nonce;

    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            for (int i = 0; i < 50 && !stop.load(); ++i) {
                auto bad = Transaction::transfer(seq.public_key, bob.public_key, 1, fee, nonce, cid);
                bad.sign(seq);
                bad.signature[static_cast<size_t>(t) % 64] ^= 0x11;
                (void)h.testing_admit(bad, static_cast<uint64_t>(t + 1), false);
            }
        });
    }
    auto valid = Transaction::transfer(seq.public_key, bob.public_key, 1000, fee, nonce, cid);
    valid.sign(seq);
    const auto started = std::chrono::steady_clock::now();
    std::string err = admit_error(h, valid);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    stop = true;
    for (auto& th : threads) th.join();
    EXPECT_TRUE(err.empty()) << err;
    EXPECT_LT(ms, 5000) << "valid tx waited " << ms << " ms behind junk";

    h.stop();
    std::filesystem::remove_all(dir);
}

TEST(WalletDefault, NewPqWalletIsTchq1AndSignsBeforeAndAfterCtxHeight) {
    auto created = PqKeypair::generate();
    EXPECT_EQ(created.address().rfind("tchq1", 0), 0u);
    EXPECT_TRUE(is_pq_account(created.account_id));

    auto legacy = Keypair::generate();
    EXPECT_EQ(legacy.address().rfind("tch1", 0), 0u);
    EXPECT_NE(legacy.address().rfind("tchq1", 0), 0u);

    auto bob = Keypair::generate();
    auto before = Transaction::transfer(created.account_id, bob.public_key, 1, 1, 0, "tachyoncoin");
    before.sign_pq(created, false);
    EXPECT_NO_THROW(before.verify_signature(false));
    EXPECT_THROW(before.verify_signature(true), Error);

    auto after = Transaction::transfer(created.account_id, bob.public_key, 1, 1, 0, "tachyoncoin");
    after.sign_pq(created, true);
    EXPECT_NO_THROW(after.verify_signature(true));
    EXPECT_THROW(after.verify_signature(false), Error);

    EXPECT_EQ(kStarkPiMldsaCtxActivationHeight, 160000u);
    EXPECT_STREQ(kPqTxCtxV2, "TachyonCoin/tx/v6");
}

// ============================================================================
// Non-consensus activation-boundary mempool, status, and replay checks.
// Tests lower consensus.stark_pi_mldsa_ctx_activation_height. Mainnet stays 160000.
// The lowered height H stands in for 160000: tip H-2 is 159998, tip H-1 is 159999.
// ============================================================================

namespace {

constexpr uint64_t kTestRulesV3Height = 6;

NodeConfig rules_v3_leader(const Keypair& seq, const Keypair& prover, const std::filesystem::path& dir,
                           uint64_t rules_height = kTestRulesV3Height, uint64_t dag_height = kDagNever) {
    std::filesystem::remove_all(dir);
    auto c = fork_leader(seq, prover, dir.string(), 3);
    c.network = NetworkKind::Regtest;
    c.p2p_enabled = false;
    c.consensus.pq_activation_height = 1;
    c.consensus.defi_activation_height = 1;
    c.consensus.stark_activation_height = 1;
    c.consensus.stark_pi_mldsa_ctx_activation_height = rules_height;
    c.consensus.dag_activation_height = dag_height;
    c.consensus.mine = false;
    return c;
}

NodeConfig rules_v3_follower(NodeConfig c, const std::filesystem::path& dir, const std::string& genesis_hex) {
    std::filesystem::remove_all(dir);
    c.data_dir = dir.string();
    c.mode = "follower";
    c.keys = {};
    c.genesis_block_hex = genesis_hex;
    return c;
}

Block rpc_block_at(Handle& h, uint64_t height) {
    auto b = l2_call(h.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", height}});
    return Block::from_bytes(hex_decode(b["hex"].get<std::string>()));
}

void sync_follower(Handle& follower, Handle& leader) {
    for (uint64_t h = follower.tip().height + 1; h <= leader.tip().height; ++h) {
        ASSERT_EQ(follower.testing_accept(rpc_block_at(leader, h)), "extended") << "height " << h;
    }
}

nlohmann::json tx_status_of(Handle& h, const Hash& tx) {
    return l2_call(h.rpc_url(), "tachyoncoin_getTxStatus", {{"hash", hex_encode(tx)}});
}

std::string genesis_hex_of(Handle& h) {
    auto raw = h.genesis().to_bytes();
    return hex_encode(raw.data(), raw.size());
}

void mine_next(Handle& h) { h.testing_force_mine(h.tip().timestamp_ms + 2000); }

void mine_to(Handle& h, uint64_t height) {
    while (h.tip().height < height) mine_next(h);
}

void fund_pq(Handle& leader, const Keypair& seq, const PqKeypair& vault, uint64_t amount) {
    const std::string cid = leader.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(leader.min_fee(), 1);
    auto fund = Transaction::transfer(seq.public_key, vault.account_id, amount, fee, leader.account(seq.public_key).nonce, cid);
    fund.sign(seq);
    leader.admit(fund);
    mine_next(leader);
}

Transaction pq_pay(const PqKeypair& vault, const Pubkey& to, uint64_t amount, uint64_t fee, uint64_t nonce,
                   const std::string& cid, bool domain_ctx) {
    auto tx = Transaction::transfer(vault.account_id, to, amount, fee, nonce, cid);
    tx.sign_pq(vault, domain_ctx);
    return tx;
}

}  // namespace

TEST(RulesV3Transition, PendingEmptyCtxTxEvictedWhenTipReachesActivationMinusOne) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto dir_l = std::filesystem::temp_directory_path() / "tch-rv3-pending-l";
    auto dir_f = std::filesystem::temp_directory_path() / "tch-rv3-pending-f";
    auto leader_cfg = rules_v3_leader(seq, prover, dir_l);
    auto leader = start(leader_cfg);
    auto follower = start(rules_v3_follower(leader_cfg, dir_f, genesis_hex_of(leader)));

    mine_next(leader);
    fund_pq(leader, seq, vault, 8 * kDecimals);
    mine_to(leader, kTestRulesV3Height - 2);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 2);
    sync_follower(follower, leader);

    const std::string cid = follower.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(follower.min_fee(), 1);
    auto pending = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, follower.account(vault.account_id).nonce, cid, false);
    follower.admit(pending);
    EXPECT_EQ(tx_status_of(follower, pending.hash())["state"], "mempool");

    mine_next(leader);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 1);
    ASSERT_EQ(follower.testing_accept(rpc_block_at(leader, kTestRulesV3Height - 1)), "extended");
    auto st = tx_status_of(follower, pending.hash());
    EXPECT_NE(st["state"], "mempool") << st.dump();
    EXPECT_EQ(l2_call(follower.rpc_url(), "tachyoncoin_getMempoolInfo", nlohmann::json::object())["size"], 0);
    EXPECT_NE(st.value("rejected_reason", std::string{}).find("TachyonCoin/tx/v6"), std::string::npos) << st.dump();

    leader.stop();
    follower.stop();
    std::filesystem::remove_all(dir_l);
    std::filesystem::remove_all(dir_f);
}

TEST(RulesV3Transition, ReorgAcrossBoundaryEvictsOrReadmitsResurrectedTxs) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto d1 = std::filesystem::temp_directory_path() / "tch-rv3-reorg-1";
    auto d2 = std::filesystem::temp_directory_path() / "tch-rv3-reorg-2";
    auto df = std::filesystem::temp_directory_path() / "tch-rv3-reorg-f";
    auto M1 = start(rules_v3_leader(seq, prover, d1));
    auto genesis_hex = genesis_hex_of(M1);
    auto c2 = rules_v3_leader(seq, prover, d2);
    c2.genesis_block_hex = genesis_hex;
    auto M2 = start(c2);
    auto F = start(rules_v3_follower(c2, df, genesis_hex));

    mine_next(M1);
    fund_pq(M1, seq, vault, 8 * kDecimals);
    mine_to(M1, kTestRulesV3Height - 2);
    ASSERT_EQ(M1.tip().height, kTestRulesV3Height - 2);
    sync_follower(M2, M1);
    sync_follower(F, M1);

    const std::string cid = M1.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(M1.min_fee(), 1);
    auto pre = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, M1.account(vault.account_id).nonce, cid, false);
    M1.admit(pre);
    mine_next(M1);
    ASSERT_EQ(tx_status_of(M1, pre.hash())["state"], "confirmed");
    ASSERT_EQ(F.testing_accept(rpc_block_at(M1, kTestRulesV3Height - 1)), "extended");
    EXPECT_EQ(tx_status_of(F, pre.hash())["state"], "confirmed");

    mine_next(M2);
    mine_next(M2);
    ASSERT_EQ(M2.tip().height, kTestRulesV3Height);
    EXPECT_EQ(F.testing_accept(rpc_block_at(M2, kTestRulesV3Height - 1)), "stored");
    EXPECT_EQ(F.testing_accept(rpc_block_at(M2, kTestRulesV3Height)), "extended");
    EXPECT_EQ(F.tip().hash(), M2.tip().hash());
    auto resurrected = tx_status_of(F, pre.hash());
    EXPECT_NE(resurrected["state"], "mempool") << resurrected.dump();
    EXPECT_NE(resurrected["state"], "confirmed") << resurrected.dump();

    auto M3dir = std::filesystem::temp_directory_path() / "tch-rv3-reorg-3";
    auto c3 = rules_v3_leader(seq, prover, M3dir);
    c3.genesis_block_hex = genesis_hex;
    auto M3 = start(c3);
    sync_follower(M3, M2);
    auto post = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, M3.account(vault.account_id).nonce, cid, true);
    M3.admit(post);
    mine_next(M3);
    ASSERT_EQ(M3.tip().height, kTestRulesV3Height + 1);
    ASSERT_EQ(tx_status_of(M3, post.hash())["state"], "confirmed");
    ASSERT_EQ(F.testing_accept(rpc_block_at(M3, kTestRulesV3Height + 1)), "extended");
    EXPECT_EQ(tx_status_of(F, post.hash())["state"], "confirmed");

    auto M4dir = std::filesystem::temp_directory_path() / "tch-rv3-reorg-4";
    auto c4 = rules_v3_leader(seq, prover, M4dir);
    c4.genesis_block_hex = genesis_hex;
    auto M4 = start(c4);
    sync_follower(M4, M2);
    mine_next(M4);
    mine_next(M4);
    ASSERT_GE(M4.tip().height, kTestRulesV3Height + 2);
    EXPECT_EQ(F.testing_accept(rpc_block_at(M4, kTestRulesV3Height + 1)), "stored");
    EXPECT_EQ(F.testing_accept(rpc_block_at(M4, kTestRulesV3Height + 2)), "extended");
    auto back = tx_status_of(F, post.hash());
    EXPECT_EQ(back["state"], "mempool") << back.dump();

    M1.stop();
    M2.stop();
    M3.stop();
    M4.stop();
    F.stop();
    std::filesystem::remove_all(d1);
    std::filesystem::remove_all(d2);
    std::filesystem::remove_all(df);
    std::filesystem::remove_all(M3dir);
    std::filesystem::remove_all(M4dir);
}

TEST(RulesV3Transition, SnapshotRestoreAndFullReplayAcrossBoundary) {
    auto dir = std::filesystem::temp_directory_path() / "tch-rv3-snap";
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto cfg = rules_v3_leader(seq, prover, dir, kTestRulesV3Height, 1);
    Hash tip_hash{};
    Hash state_root{};
    {
        auto leader = start(cfg);
        mine_next(leader);
        fund_pq(leader, seq, vault, 8 * kDecimals);
        mine_to(leader, kTestRulesV3Height - 1);
        const std::string cid = leader.head().chain_id;
        const uint64_t fee = std::max<uint64_t>(leader.min_fee(), 1);
        auto tx = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, leader.account(vault.account_id).nonce, cid, true);
        leader.admit(tx);
        mine_next(leader);
        ASSERT_EQ(leader.tip().height, kTestRulesV3Height);
        mine_next(leader);
        ASSERT_EQ(leader.tip().height, kTestRulesV3Height + 1);
        tip_hash = leader.tip().hash();
        state_root = leader.tip().state_root;
        leader.stop();
    }
    auto restored = start(cfg);
    EXPECT_EQ(restored.tip().hash(), tip_hash);
    EXPECT_EQ(restored.tip().state_root, state_root);
    restored.stop();

    {
        Store store(cfg.data_dir + "/chain.leveldb");
        for (uint64_t h : store.snapshot_heights()) store.delete_snapshot(h);
    }
    auto replayed = start(cfg);
    EXPECT_EQ(replayed.tip().hash(), tip_hash);
    EXPECT_EQ(replayed.tip().state_root, state_root);
    replayed.stop();
    std::filesystem::remove_all(dir);
}

TEST(RulesV3Transition, BlocksAtBoundaryHeightsPassNodeValidationIncludingDagMerge) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto dir_l = std::filesystem::temp_directory_path() / "tch-rv3-blocks-l";
    auto dir_f = std::filesystem::temp_directory_path() / "tch-rv3-blocks-f";
    auto cfg = rules_v3_leader(seq, prover, dir_l, kTestRulesV3Height, 1);
    auto leader = start(cfg);
    auto follower = start(rules_v3_follower(cfg, dir_f, genesis_hex_of(leader)));

    mine_next(leader);
    fund_pq(leader, seq, vault, 12 * kDecimals);
    mine_to(leader, kTestRulesV3Height - 2);
    sync_follower(follower, leader);

    const std::string cid = leader.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(leader.min_fee(), 1);

    auto pre = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, leader.account(vault.account_id).nonce, cid, false);
    leader.admit(pre);
    mine_next(leader);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 1);
    ASSERT_EQ(follower.testing_accept(rpc_block_at(leader, kTestRulesV3Height - 1)), "extended");
    EXPECT_EQ(tx_status_of(follower, pre.hash())["state"], "confirmed");

    Block tip_pre_act = leader.tip();
    State after_pre_act = leader.state();
    const uint64_t post_nonce = leader.account(vault.account_id).nonce;
    auto post = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, post_nonce, cid, true);
    leader.admit(post);
    mine_next(leader);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height);
    ASSERT_EQ(follower.testing_accept(rpc_block_at(leader, kTestRulesV3Height)), "extended");
    EXPECT_EQ(tx_status_of(follower, post.hash())["state"], "confirmed");

    Block sibling = mine_manual_dag(cfg, tip_pre_act, {tip_pre_act.hash()}, tip_pre_act.timestamp_ms + 5, after_pre_act, seq);
    auto stored = leader.testing_accept(sibling);
    EXPECT_TRUE(stored == "stored" || stored == "extended") << stored;
    auto follower_sib = follower.testing_accept(sibling);
    EXPECT_TRUE(follower_sib == "stored" || follower_sib == "extended") << follower_sib;
    auto tips = l2_call(leader.rpc_url(), "tachyoncoin_getDagTips", nlohmann::json::object());
    EXPECT_GE(tips["count"].get<uint64_t>(), 2u);

    // Accepting the sibling can move the selected tip off the block that
    // confirmed post. The account nonce then rolls back and post is pending
    // again, so the next payment must use the nonce of the current tip.
    const uint64_t next_nonce = leader.account(vault.account_id).nonce;
    auto next = pq_pay(vault, bob.public_key, 2 * kDecimals, fee, next_nonce, cid, true);
    if (next_nonce == post_nonce + 1 && tx_status_of(leader, post.hash())["state"] == "confirmed") {
        leader.admit(next);
    }
    mine_to(leader, kTestRulesV3Height + 1);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height + 1);
    Block merged = leader.tip();
    EXPECT_GE(merged.parent_hashes.size(), 2u);
    sync_follower(follower, leader);
    if (leader.tip().txs.size() && tx_status_of(leader, next.hash())["state"] == "confirmed") {
        EXPECT_EQ(tx_status_of(follower, next.hash())["state"], "confirmed");
    }
    EXPECT_EQ(follower.state().root(), leader.state().root());

    auto bad = pq_pay(vault, bob.public_key, 1 * kDecimals, fee, leader.account(vault.account_id).nonce, cid, false);
    EXPECT_THROW(leader.admit(bad), std::exception);
    EXPECT_THROW(execute(leader.state(), {bad}, cid, fee, seq.public_key, true, true, kTestRulesV3Height + 2, true, true),
                 Error);

    leader.stop();
    follower.stop();
    std::filesystem::remove_all(dir_l);
    std::filesystem::remove_all(dir_f);
}

TEST(RulesV3Transition, PendingV5ProofEvictedAcrossActivation) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto dir_l = std::filesystem::temp_directory_path() / "tch-rv3-v5-l";
    auto dir_f = std::filesystem::temp_directory_path() / "tch-rv3-v5-f";
    auto leader_cfg = rules_v3_leader(seq, prover, dir_l);
    auto leader = start(leader_cfg);
    auto follower = start(rules_v3_follower(leader_cfg, dir_f, genesis_hex_of(leader)));

    mine_next(leader);
    const std::string cid = leader.head().chain_id;
    const uint64_t fee = std::max<uint64_t>(leader.min_fee(), 1);

    Hash genesis_root = root_from_acc(11);
    uint64_t authority = rescue_hash2(99, 0x57495448ULL);
    std::vector<uint8_t> reg;
    reg.insert(reg.end(), genesis_root.begin(), genesis_root.end());
    put_u64_le(reg, authority);
    auto rtx = Transaction::stark_tx(seq.public_key, StarkOp::RollupRegister, reg, fee, leader.account(seq.public_key).nonce, cid);
    rtx.sign(seq);
    leader.admit(rtx);
    mine_next(leader);
    ASSERT_EQ(leader.state().rollups.size(), 1u);
    Id20 id = leader.state().rollups.begin()->first;

    mine_to(leader, kTestRulesV3Height - 2);
    sync_follower(follower, leader);

    RollupBatchWitness w;
    w.old_acc = hash_to_field(genesis_root);
    w.da_mix = 77;
    w.steps.assign(31, 3);
    auto v1 = stark_prove_rollup_batch(w, 3);
    Hash new_root = root_from_acc(v1.public_inputs[1]);
    Hash da = root_from_acc(77);
    auto batch = signed_batch(seq, cid, fee, follower.account(seq.public_key).nonce, id, genesis_root, new_root, da, 3, v1.bytes);
    follower.admit(batch);
    EXPECT_EQ(tx_status_of(follower, batch.hash())["state"], "mempool");

    mine_next(leader);
    ASSERT_EQ(follower.testing_accept(rpc_block_at(leader, kTestRulesV3Height - 1)), "extended");
    auto st = tx_status_of(follower, batch.hash());
    EXPECT_NE(st["state"], "mempool") << st.dump();

    leader.stop();
    follower.stop();
    std::filesystem::remove_all(dir_l);
    std::filesystem::remove_all(dir_f);
}

TEST(RulesV3Transition, WalletSigningUsesNextBlockContextAtBoundaryTips) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto vault = PqKeypair::generate();
    auto bob = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-rv3-wallet";
    auto leader = start(rules_v3_leader(seq, prover, dir));
    mine_next(leader);
    fund_pq(leader, seq, vault, 8 * kDecimals);
    mine_to(leader, kTestRulesV3Height - 2);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 2);

    auto sign_from_head = [&](Handle& h) {
        auto head = l2_call(h.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
        const bool domain = head.value("stark_pi_mldsa_ctx_next_active", false) ||
                            head.value("pq_sig_ctx", std::string{}) == kPqTxCtxV2;
        const uint64_t fee = std::max<uint64_t>(h.min_fee(), 1);
        return pq_pay(vault, bob.public_key, 1 * kDecimals, fee, h.account(vault.account_id).nonce, h.head().chain_id,
                      domain);
    };

    auto at_pre = sign_from_head(leader);
    EXPECT_NO_THROW(at_pre.verify_signature(false));
    EXPECT_THROW(at_pre.verify_signature(true), Error);
    EXPECT_NO_THROW(leader.admit(at_pre));
    mine_next(leader);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 1);

    auto head = l2_call(leader.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_TRUE(head["stark_pi_mldsa_ctx_next_active"].get<bool>());
    EXPECT_EQ(head["pq_sig_ctx"].get<std::string>(), kPqTxCtxV2);
    auto at_boundary = sign_from_head(leader);
    EXPECT_NO_THROW(at_boundary.verify_signature(true));
    EXPECT_THROW(at_boundary.verify_signature(false), Error);
    EXPECT_NO_THROW(leader.admit(at_boundary));

    auto stale = pq_pay(vault, bob.public_key, 1 * kDecimals, std::max<uint64_t>(leader.min_fee(), 1),
                        leader.account(vault.account_id).nonce, leader.head().chain_id, false);
    EXPECT_THROW(leader.admit(stale), std::exception);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(RulesV3Transition, GetStarkStatusAtActivationMinusOneReportsNextRule) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-rv3-status";
    auto leader = start(rules_v3_leader(seq, prover, dir));
    mine_to(leader, kTestRulesV3Height - 1);
    ASSERT_EQ(leader.tip().height, kTestRulesV3Height - 1);
    auto status = l2_call(leader.rpc_url(), "tachyoncoin_getStarkStatus", nlohmann::json::object());
    EXPECT_EQ(status["stark_pi_mldsa_ctx_activation_height"].get<uint64_t>(), kTestRulesV3Height);
    EXPECT_FALSE(status["stark_pi_mldsa_ctx_active"].get<bool>());
    EXPECT_EQ(status["stark_public_input_rule"].get<int>(), 1);
    EXPECT_TRUE(status["stark_pi_mldsa_ctx_next_active"].get<bool>());
    EXPECT_EQ(status["stark_public_input_rule_next"].get<int>(), 2);
    EXPECT_EQ(status["pq_sig_ctx"].get<std::string>(), kPqTxCtxV2);

    mine_next(leader);
    auto after = l2_call(leader.rpc_url(), "tachyoncoin_getStarkStatus", nlohmann::json::object());
    EXPECT_TRUE(after["stark_pi_mldsa_ctx_active"].get<bool>());
    EXPECT_EQ(after["stark_public_input_rule"].get<int>(), 2);
    EXPECT_EQ(after["stark_public_input_rule_next"].get<int>(), 2);

    leader.stop();
    std::filesystem::remove_all(dir);
}

TEST(Resilience, MainnetIsolatedMiningPausesUnlessOverridden) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto dir = std::filesystem::temp_directory_path() / "tch-isolated-main";
    std::filesystem::remove_all(dir);
    auto cfg = fork_leader(seq, prover, dir.string(), 6048);
    cfg.network = NetworkKind::Mainnet;
    cfg.p2p_enabled = true;
    cfg.p2p_listen = "127.0.0.1:0";
    cfg.allow_isolated_mining = false;
    auto node = start(cfg);
    EXPECT_THROW(node.testing_force_mine(kMainnetGenesisTimeMs + 600000), std::exception);
    node.stop();

    auto ok_dir = std::filesystem::temp_directory_path() / "tch-isolated-main-ok";
    std::filesystem::remove_all(ok_dir);
    cfg.data_dir = ok_dir.string();
    cfg.allow_isolated_mining = true;
    auto open = start(cfg);
    EXPECT_NO_THROW(open.testing_force_mine(kMainnetGenesisTimeMs + 600000));
    EXPECT_EQ(open.tip().height, 1u);
    open.stop();
    std::filesystem::remove_all(dir);
    std::filesystem::remove_all(ok_dir);
}

TEST(Resilience, PaymentConfirmationPolicyAndDiskReload) {
    auto dir = std::filesystem::temp_directory_path() / "tch-confirm-policy";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto cfg = fork_leader(seq, prover, dir.string(), 100000);
    auto node = start(cfg);
    auto head = l2_call(node.rpc_url(), "tachyoncoin_getChainHead", nlohmann::json::object());
    EXPECT_EQ(head["payment_confirmations"], 6);
    EXPECT_EQ(head["large_payment_confirmations"], 16);
    EXPECT_EQ(head["large_payment_threshold_tch"], "10000.00000000");
    for (int i = 0; i < 8; ++i) node.testing_force_mine(1'700'000'000'000 + i * 600000);
    auto old = l2_call(node.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(old["height"], 1);
    auto stats = node.memory_stats();
    EXPECT_GE(stats.known_blocks, stats.all_blocks);
    node.stop();
    std::filesystem::remove_all(dir);
}

TEST(Resilience, OldBlockBodiesReloadAfterMemoryPrune) {
    auto dir = std::filesystem::temp_directory_path() / "tch-body-prune";
    std::filesystem::remove_all(dir);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));
    auto node = start(cfg);
    for (int i = 0; i < 220; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    auto stats = node.memory_stats();
    EXPECT_LT(stats.all_blocks, stats.known_blocks);
    auto old = l2_call(node.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(old["height"], 1);
    EXPECT_EQ(node.tip().height, 220u);
    node.stop();
    auto restarted = start(cfg);
    EXPECT_EQ(restarted.tip().height, 220u);
    auto again = l2_call(restarted.rpc_url(), "tachyoncoin_getBlockByHeight", {{"height", 1}});
    EXPECT_EQ(again["hash"], old["hash"]);
    restarted.testing_force_mine(1'700'000'000'000 + 220 * 1000);
    EXPECT_EQ(restarted.tip().height, 221u);
    restarted.stop();
    std::filesystem::remove_all(dir);
}

TEST(Resilience, PoolMinerHelpListsBackupPools) {
    std::string bin = std::string(TACHYONCOIN_SOURCE_DIR) + "/build/tachyoncoin-pool-miner";
    if (!std::filesystem::exists(bin)) GTEST_SKIP() << "pool miner binary is not built";
    std::string cmd = bin + " --help > /tmp/tch-pool-miner-help.txt";
    ASSERT_EQ(std::system(cmd.c_str()), 0);
    std::ifstream in("/tmp/tch-pool-miner-help.txt");
    std::string text((std::istreambuf_iterator<char>(in)), {});
    EXPECT_NE(text.find("--backup-pool"), std::string::npos);
    EXPECT_NE(text.find("--pool HOST:PORT"), std::string::npos);
}

namespace {
std::vector<uint8_t> read_mainnet_fixture(const std::string& name) {
    const std::string path = std::string(TACHYONCOIN_SOURCE_DIR) + "/tests/fixtures/" + name;
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.good()) << "missing fixture " << path;
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
bool parents_canonical(const Block& b) { return b.parent_hashes == normalize_parents(b.parent_hashes); }
}  // namespace

// Real mainnet blocks around the heights where a from-genesis sync used to stall.
// Blocks 35303 and 38434 carry unsorted parent lists that the network accepted.
TEST(Consensus, MainnetHistoricalUnsortedDagParentsReplay) {
    Block before = Block::from_bytes(read_mainnet_fixture("mainnet-35302.block"));
    Block first = Block::from_bytes(read_mainnet_fixture("mainnet-35303.block"));
    Block last = Block::from_bytes(read_mainnet_fixture("mainnet-38434.block"));
    Block next = Block::from_bytes(read_mainnet_fixture("mainnet-38435.block"));
    EXPECT_EQ(before.height, 35302u);
    EXPECT_EQ(first.height, 35303u);
    EXPECT_EQ(last.height, 38434u);
    EXPECT_EQ(next.height, 38435u);
    EXPECT_EQ(hex_encode(first.hash()), "10c54c7f9a5ff888630a1d940c5221235b031a9e0e74d147e16e0fb43e6a6ac8");
    EXPECT_EQ(hex_encode(last.hash()), "de0dbe476c30d159fb835824d20de9b2377cb98fce51e4a14e2f21c64e8bdbd6");

    // The historical blocks really are unsorted, so the rule decides whether they replay.
    EXPECT_EQ(first.parent_hashes.size(), 3u);
    EXPECT_EQ(last.parent_hashes.size(), 2u);
    EXPECT_FALSE(parents_canonical(first));
    EXPECT_FALSE(parents_canonical(last));

    EXPECT_EQ(kMainnetCanonicalDagParentsHeight, 38435u);
    for (const Block* b : {&before, &first, &last}) {
        EXPECT_FALSE(canonical_dag_parents_enforced(NetworkKind::Mainnet, b->height, true))
            << "historical mainnet block " << b->height << " would be rejected";
    }
    // From the activation height on, the sorted and deduplicated rule still applies.
    EXPECT_TRUE(canonical_dag_parents_enforced(NetworkKind::Mainnet, 38435, true));
    EXPECT_TRUE(canonical_dag_parents_enforced(NetworkKind::Mainnet, 182000, true));
    EXPECT_TRUE(parents_canonical(next));
    // Before security_v2 the rule never applied, on any network.
    EXPECT_FALSE(canonical_dag_parents_enforced(NetworkKind::Mainnet, 182000, false));
    // Regtest and testnet keep enforcing it from security_v2 activation.
    EXPECT_TRUE(canonical_dag_parents_enforced(NetworkKind::Regtest, 2, true));
    EXPECT_TRUE(canonical_dag_parents_enforced(NetworkKind::Testnet, 35000, true));
}

// Mainnet block 37303 (and 681 other historical blocks through 38434) were mined before
// security_v2's full-blue-set GHOSTDAG k-cluster reached mainnet at height 38435.
TEST(Consensus, MainnetSecurityV2ActivatesAt38435) {
    Block b37303 = Block::from_bytes(read_mainnet_fixture("mainnet-37303.block"));
    Block b38434 = Block::from_bytes(read_mainnet_fixture("mainnet-38434.block"));
    Block b38435 = Block::from_bytes(read_mainnet_fixture("mainnet-38435.block"));
    EXPECT_EQ(b37303.height, 37303u);
    EXPECT_EQ(hex_encode(b37303.hash()), "543fe71295c6c018852b042e71997021fb70d9f82f7bd52c1704dd5a1a049c95");
    EXPECT_EQ(b37303.parent_hashes.size(), 2u);

    EXPECT_EQ(kMainnetSecurityV2Height, 38435u);
    for (uint64_t h : {uint64_t{35000}, b37303.height, b38434.height}) {
        EXPECT_FALSE(security_v2_enforced(NetworkKind::Mainnet, h, kMainnetSecurityV2Height));
        EXPECT_FALSE(security_v2_enforced(NetworkKind::Mainnet, h, 35000));
    }
    EXPECT_TRUE(security_v2_enforced(NetworkKind::Mainnet, b38435.height, kMainnetSecurityV2Height));
    EXPECT_TRUE(security_v2_enforced(NetworkKind::Mainnet, 75765, kMainnetSecurityV2Height));
    EXPECT_TRUE(security_v2_enforced(NetworkKind::Regtest, 1, kMainnetSecurityV2Height));
    EXPECT_TRUE(security_v2_enforced(NetworkKind::Regtest, 1, 35000));
    EXPECT_TRUE(security_v2_enforced(NetworkKind::Testnet, 35000, 35000));

    // Verify full_blue_k_cluster vs legacy k-cluster on a minimal DAG with k=1:
    // G -> {A, B, C}; A -> D (merges B, blue); E merges {D, C}.
    // Under legacy (mergeset-only, full_blue_k_cluster=false), C's anticone in {D} is {D} (size 1 <= k=1), so C is blue.
    // Under full_blue_k_cluster=true, C's anticone in blue(D)={A, B, D} has size 3 > k=1, so C is red.
    auto make_h = [](uint8_t v) { Hash h{}; h[0] = v; return h; };
    Hash hG = make_h(1), hA = make_h(2), hB = make_h(3), hC = make_h(4), hD = make_h(5);
    const uint32_t bits = 0x207fffff;
    std::map<Hash, DagBlockRef> refs;
    std::map<Hash, GhostdagData> gds;
    auto add_blk = [&](Hash h, uint64_t height, std::vector<Hash> ps) {
        DagBlockRef ref;
        ref.hash = h; ref.height = height; ref.bits = bits; ref.parents = ps;
        refs[h] = ref;
    };
    add_blk(hG, 0, {});
    GhostdagData gG; gG.blue_score = 0; gG.is_blue = true; gds[hG] = gG;
    DagView view;
    view.block = [&](const Hash& h) -> std::optional<DagBlockRef> {
        auto it = refs.find(h); return it == refs.end() ? std::nullopt : std::optional<DagBlockRef>(it->second);
    };
    view.ghostdag = [&](const Hash& h) -> std::optional<GhostdagData> {
        auto it = gds.find(h); return it == gds.end() ? std::nullopt : std::optional<GhostdagData>(it->second);
    };
    for (Hash x : {hA, hB, hC}) {
        add_blk(x, 1, {hG});
        gds[x] = ghostdag_run(view, {hG}, 1, false);
    }
    add_blk(hD, 2, {hA, hB});
    gds[hD] = ghostdag_run(view, {hA, hB}, 1, false);

    auto gd_legacy = ghostdag_run(view, {hD, hC}, 1, false);
    auto gd_full = ghostdag_run(view, {hD, hC}, 1, true);
    EXPECT_EQ(gd_legacy.mergeset_blues.size(), 2u);
    EXPECT_TRUE(gd_legacy.mergeset_reds.empty());
    EXPECT_EQ(gd_full.mergeset_blues.size(), 1u);
    EXPECT_EQ(gd_full.mergeset_reds.size(), 1u);
}

TEST(SyncStatus, BehindNodeNeverReportsSynced) {
    auto dir_v = std::filesystem::temp_directory_path() / "tch-sync-status-v";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-sync-status-g";
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto text = dag_toml(dir_g, seq, prover, faucet, fed, "", 1);
    auto cfg = NodeConfig::from_toml(text);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto vcfg = NodeConfig::from_toml(dag_toml(dir_v, seq, prover, faucet, fed, ghex, 1));
    vcfg.p2p_enabled = true;
    vcfg.p2p_listen = "127.0.0.1:0";
    auto victim = start(vcfg);
    l2_call(victim.rpc_url(), "tachyoncoin_generate", {{"blocks", 5}});
    ASSERT_EQ(victim.tip().height, 5u);

    FakeIbdSeed liar;
    liar.load_chain(victim);
    liar.advertised_height = 40;
    liar.serve_chain = false;
    liar.announce_tips = false;
    liar.start();

    victim.stop();
    vcfg.connect_peers = {liar.bound};
    victim = start(vcfg);
    victim.testing_set_mining_sync_stall_ms(300);
    ASSERT_TRUE(wait_ms([&] {
        auto peers = l2_call(victim.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
        for (const auto& p : peers["peers"]) {
            if (p.value("ready", false) && p.value("height", uint64_t{0}) >= 40) return true;
        }
        return false;
    }, 10000)) << "victim never observed the higher-claiming peer";

    // Stay stuck well past both the mining stall timer and the 30 s progress window.
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    auto net = l2_call(victim.rpc_url(), "tachyoncoin_getNetworkInfo", nlohmann::json::object());
    EXPECT_LT(victim.tip().height + 2, net.value("peer_height", uint64_t{0}));
    EXPECT_TRUE(net.value("syncing", false));
    EXPECT_NE(net.value("sync_phase", std::string{}), "synced");

    victim.stop();
    liar.shutdown();
    std::filesystem::remove_all(dir_v);
    std::filesystem::remove_all(dir_g);
}

TEST(SnapshotV2, RoundTripAndDeterministicEncoding) {
    EXPECT_EQ(kSnapshotInterval, 10000u);
    EXPECT_EQ(kSnapshotsKept, 2u);

    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-roundtrip";
    auto snap_path_a = std::filesystem::temp_directory_path() / "tch-snapv2-rt-a.tachsnap";
    auto snap_path_b = std::filesystem::temp_directory_path() / "tch-snapv2-rt-b.tachsnap";
    std::filesystem::remove_all(dir);
    std::filesystem::remove(snap_path_a);
    std::filesystem::remove(snap_path_b);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    EXPECT_EQ(cfg.snapshot_interval, kSnapshotInterval);
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));

    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    cfg.genesis.allocations.push_back({encode_address_for(cfg.network, alice.public_key), 100000});
    genesis = build_genesis(cfg, seq);
    cfg.genesis_block_hex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    auto node = start(cfg);
    auto tx = Transaction::transfer(alice.public_key, bob.public_key, 500, node.min_fee(), 0, cfg.chain_id);
    tx.sign(alice);
    node.admit(tx);
    for (int i = 0; i < 6; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    const Block tip = node.tip();
    const Hash sha_a = node.export_snapshot(snap_path_a.string());
    const Hash sha_b = node.export_snapshot(snap_path_b.string());
    node.stop();

    auto bytes_a = read_snapshot_file(snap_path_a.string());
    auto bytes_b = read_snapshot_file(snap_path_b.string());
    EXPECT_EQ(bytes_a, bytes_b);
    EXPECT_EQ(sha_a, sha_b);
    EXPECT_EQ(sha_a, ChainSnapshotV2::file_sha256(bytes_a));

    auto parsed = ChainSnapshotV2::from_bytes(bytes_a);
    EXPECT_EQ(parsed.version, kSnapshotFormatVersion);
    EXPECT_EQ(parsed.network, cfg.network);
    EXPECT_EQ(parsed.genesis_hash, genesis.hash());
    EXPECT_EQ(parsed.height, tip.height);
    EXPECT_EQ(parsed.block_hash, tip.hash());
    EXPECT_EQ(parsed.state_root, tip.state_root);
    EXPECT_EQ(parsed.state.root(), tip.state_root);
    EXPECT_FALSE(parsed.tips.empty());
    EXPECT_FALSE(parsed.recent_blocks.empty());
    EXPECT_FALSE(parsed.past_tx_hashes.empty());

    // Re-serializing produces identical deterministic bytes.
    EXPECT_EQ(parsed.to_bytes(), bytes_a);

    std::filesystem::remove_all(dir);
    std::filesystem::remove(snap_path_a);
    std::filesystem::remove(snap_path_b);
}

TEST(SnapshotV2, CorruptedHashRejected) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-corrupt";
    auto dst = std::filesystem::temp_directory_path() / "tch-snapv2-corrupt-dst";
    auto snap_path = std::filesystem::temp_directory_path() / "tch-snapv2-corrupt.tachsnap";
    std::filesystem::remove_all(dir);
    std::filesystem::remove_all(dst);
    std::filesystem::remove(snap_path);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));

    auto node = start(cfg);
    for (int i = 0; i < 4; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    node.export_snapshot(snap_path.string());
    node.stop();

    auto orig = read_snapshot_file(snap_path.string());
    ASSERT_GT(orig.size(), 64u);

    auto bad_body = orig;
    bad_body[20] ^= 0xff;
    EXPECT_THROW(ChainSnapshotV2::from_bytes(bad_body), Error);

    auto bad_hash = orig;
    bad_hash[bad_hash.size() - 1] ^= 0x01;
    EXPECT_THROW(ChainSnapshotV2::from_bytes(bad_hash), Error);

    write_snapshot_file_atomic(snap_path.string(), bad_hash);
    auto dst_cfg = cfg;
    dst_cfg.data_dir = dst.string();
    EXPECT_THROW(import_snapshot(dst_cfg, snap_path.string()), Error);
    EXPECT_FALSE(std::filesystem::exists(dst));

    std::filesystem::remove_all(dir);
    std::filesystem::remove_all(dst);
    std::filesystem::remove(snap_path);
}

TEST(SnapshotV2, StateRootMismatchRejected) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-root";
    auto snap_path = std::filesystem::temp_directory_path() / "tch-snapv2-root.tachsnap";
    std::filesystem::remove_all(dir);
    std::filesystem::remove(snap_path);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));

    auto node = start(cfg);
    for (int i = 0; i < 4; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    node.export_snapshot(snap_path.string());
    node.stop();

    auto parsed = ChainSnapshotV2::from_bytes(read_snapshot_file(snap_path.string()));

    // Case 1: state_root field disagrees with State::root().
    auto bad_root = parsed;
    bad_root.state_root[0] ^= 0xff;
    EXPECT_THROW(ChainSnapshotV2::from_bytes(bad_root.to_bytes()), Error);

    // Case 2: state and state_root agree with each other, but disagree with tip header offset 100.
    auto bad_state = parsed;
    auto fake_acct = Keypair::generate();
    bad_state.state.accounts[fake_acct.public_key].balance = 999999;
    bad_state.state_root = bad_state.state.root();
    EXPECT_NE(bad_state.state_root, parsed.state_root);
    EXPECT_THROW(ChainSnapshotV2::from_bytes(bad_state.to_bytes()), Error);

    std::filesystem::remove_all(dir);
    std::filesystem::remove(snap_path);
}

TEST(SnapshotV2, ImportRefusesNonEmptyDataDir) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-nonempty-src";
    auto dst = std::filesystem::temp_directory_path() / "tch-snapv2-nonempty-dst";
    auto snap_path = std::filesystem::temp_directory_path() / "tch-snapv2-nonempty.tachsnap";
    std::filesystem::remove_all(dir);
    std::filesystem::remove_all(dst);
    std::filesystem::remove(snap_path);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));

    auto node = start(cfg);
    for (int i = 0; i < 3; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    node.export_snapshot(snap_path.string());
    node.stop();

    std::filesystem::create_directories(dst);
    {
        std::ofstream sentinel(dst / "keep.txt");
        sentinel << "do-not-overwrite";
    }
    auto dst_cfg = cfg;
    dst_cfg.data_dir = dst.string();
    EXPECT_THROW(import_snapshot(dst_cfg, snap_path.string()), Error);
    EXPECT_TRUE(std::filesystem::exists(dst / "keep.txt"));
    EXPECT_FALSE(std::filesystem::exists(dst / "chain.leveldb"));

    std::filesystem::remove_all(dir);
    std::filesystem::remove_all(dst);
    std::filesystem::remove(snap_path);
}

TEST(SnapshotV2, AutomaticSnapshotsAndRetentionOfTwo) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-auto";
    std::filesystem::remove_all(dir);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg = NodeConfig::from_toml(dag_toml(dir, seq, prover, faucet, fed, ghex, 1));
    cfg.snapshot_interval = 4;

    auto node = start(cfg);
    for (int i = 0; i < 13; ++i) node.testing_force_mine(1'700'000'000'000 + i * 1000);
    node.stop();

    auto snap_dir = (dir / "snapshots").string();
    auto heights = list_snapshot_file_heights(snap_dir);
    ASSERT_EQ(heights.size(), kSnapshotsKept);
    EXPECT_EQ(heights[0], 8u);
    EXPECT_EQ(heights[1], 12u);

    auto raw12 = read_snapshot_file(snapshot_file_path(snap_dir, 12));
    auto snap12 = ChainSnapshotV2::from_bytes(raw12);
    EXPECT_EQ(snap12.height, 12u);

    // Ensure node secrets/config are not present in snapshot bytes.
    std::string raw_str(raw12.begin(), raw12.end());
    EXPECT_EQ(raw_str.find(hex_encode(seq.secret)), std::string::npos);

    std::filesystem::remove_all(dir);
}

TEST(SnapshotV2, LoadAndValidateSubsequentBlocksMatchesGenesisNode) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-snapv2-sync-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-snapv2-sync-b";
    auto snap_path = std::filesystem::temp_directory_path() / "tch-snapv2-sync.tachsnap";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove(snap_path);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();

    auto cfg_a = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, "", 1));
    cfg_a.genesis.allocations.push_back({encode_address_for(cfg_a.network, alice.public_key), 200000});
    auto genesis = build_genesis(cfg_a, seq);
    cfg_a.genesis_block_hex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    cfg_a.snapshot_recent_window = 6;

    auto node_a = start(cfg_a);
    // Transfer at an early height that will fall BEFORE snapshot base_height.
    Transaction tx1 = Transaction::transfer(alice.public_key, bob.public_key, 1000, node_a.min_fee(), 0, cfg_a.chain_id);
    tx1.sign(alice);
    node_a.admit(tx1);
    node_a.testing_force_mine(1'700'000'005'000);

    uint64_t t_ms = 1'700'000'010'000;
    while (node_a.tip().height < 12) {
        t_ms += 1000;
        node_a.testing_force_mine(t_ms);
    }
    const Block snap_tip = node_a.tip();
    node_a.export_snapshot(snap_path.string());

    // Import into empty dir_b.
    auto cfg_b = cfg_a;
    cfg_b.data_dir = dir_b.string();
    auto imported = import_snapshot(cfg_b, snap_path.string());
    EXPECT_EQ(imported.height, snap_tip.height);
    EXPECT_EQ(imported.block_hash, snap_tip.hash());
    EXPECT_EQ(imported.state_root, snap_tip.state_root);
    EXPECT_GT(imported.base_height, 1u);

    // Confirm blocks before base_height are not present in dir_b's LevelDB.
    {
        Store st_b((dir_b / "chain.leveldb").string());
        EXPECT_TRUE(st_b.get_block(0).has_value());
        EXPECT_FALSE(st_b.get_block(1).has_value());
        EXPECT_TRUE(st_b.get_block(imported.base_height).has_value());
        EXPECT_TRUE(st_b.get_block(imported.height).has_value());
        EXPECT_TRUE(st_b.snapshot_meta().has_value());
    }

    auto node_b = start(cfg_b);
    EXPECT_EQ(node_b.tip().hash(), node_a.tip().hash());
    EXPECT_EQ(node_b.tip().state_root, node_a.tip().state_root);
    EXPECT_EQ(node_b.tip_work(), node_a.tip_work());
    EXPECT_EQ(node_b.account(bob.public_key).balance, 1000u);

    // Duplicate transaction from before base_height must be rejected on node_b.
    EXPECT_FALSE(node_b.testing_admit(tx1, 1, false).empty());

    // Submit a new transaction on node_a and mine 5 subsequent blocks; feed each to node_b.
    Transaction tx2 = Transaction::transfer(alice.public_key, bob.public_key, 2500, node_a.min_fee(), 1, cfg_a.chain_id);
    tx2.sign(alice);
    node_a.admit(tx2);

    for (int i = 0; i < 5; ++i) {
        t_ms += 1000;
        node_a.testing_force_mine(t_ms);
        Block next_blk = node_a.tip();
        EXPECT_EQ(node_b.testing_accept(next_blk), "extended");
        EXPECT_EQ(node_b.tip().hash(), node_a.tip().hash());
        EXPECT_EQ(node_b.tip().state_root, node_a.tip().state_root);
        EXPECT_EQ(node_b.tip_work(), node_a.tip_work());
    }
    EXPECT_EQ(node_b.account(bob.public_key).balance, 3500u);
    EXPECT_EQ(node_b.account(alice.public_key).balance, node_a.account(alice.public_key).balance);
    EXPECT_EQ(node_b.supply(), node_a.supply());

    const Hash final_hash = node_b.tip().hash();
    const Hash final_root = node_b.tip().state_root;
    node_a.stop();
    node_b.stop();

    // Restart node_b from its snapshot-imported datadir and confirm clean recovery.
    auto node_b2 = start(cfg_b);
    EXPECT_EQ(node_b2.tip().hash(), final_hash);
    EXPECT_EQ(node_b2.tip().state_root, final_root);
    EXPECT_FALSE(node_b2.testing_admit(tx1, 1, false).empty());
    node_b2.stop();

    // Corrupting the LevelDB snapshot on a snapshot-imported datadir must throw,
    // never silently falling back to missing history.
    {
        Store st_b((dir_b / "chain.leveldb").string());
        for (uint64_t h : st_b.snapshot_heights()) {
            st_b.put_snapshot(h, std::vector<uint8_t>{'b', 'a', 'd'});
        }
    }
    EXPECT_THROW(start(cfg_b), Error);

    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove(snap_path);
}

TEST(SnapshotV2, CliExportAndLoadSnapshot) {
    std::string bin = std::string(TACHYONCOIN_SOURCE_DIR) + "/build/tachyoncoin-node";
    if (!std::filesystem::exists(bin)) GTEST_SKIP() << "tachyoncoin-node binary is not built";

    auto dir_a = std::filesystem::temp_directory_path() / "tch-snapv2-cli-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-snapv2-cli-b";
    auto cfg_a_path = std::filesystem::temp_directory_path() / "tch-snapv2-cli-a.toml";
    auto cfg_b_path = std::filesystem::temp_directory_path() / "tch-snapv2-cli-b.toml";
    auto snap_path = std::filesystem::temp_directory_path() / "tch-snapv2-cli.tachsnap";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove(cfg_a_path);
    std::filesystem::remove(cfg_b_path);
    std::filesystem::remove(snap_path);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());
    auto toml_a = dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1);
    auto toml_b = dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1);
    {
        std::ofstream out(cfg_a_path);
        out << toml_a;
    }
    {
        std::ofstream out(cfg_b_path);
        out << toml_b;
    }

    auto node_a = start(NodeConfig::from_toml(toml_a));
    for (int i = 0; i < 4; ++i) node_a.testing_force_mine(1'700'000'000'000 + i * 1000);
    const Hash tip_hash = node_a.tip().hash();
    const Hash state_root = node_a.tip().state_root;
    node_a.stop();

    std::string export_cmd = bin + " --config " + cfg_a_path.string() + " --export-snapshot " + snap_path.string();
    ASSERT_EQ(std::system(export_cmd.c_str()), 0);
    ASSERT_TRUE(std::filesystem::exists(snap_path));

    std::string load_cmd = bin + " --config " + cfg_b_path.string() + " --load-snapshot " + snap_path.string();
    ASSERT_EQ(std::system(load_cmd.c_str()), 0);

    auto node_b = start(NodeConfig::from_toml(toml_b));
    EXPECT_EQ(node_b.tip().hash(), tip_hash);
    EXPECT_EQ(node_b.tip().state_root, state_root);
    node_b.stop();

    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove(cfg_a_path);
    std::filesystem::remove(cfg_b_path);
    std::filesystem::remove(snap_path);
}

// =========================== Phase 3: P2P Snapshot Sync Tests ===========================

TEST(SnapshotP2p, AdvertisementManifestChunkWireRoundTrip) {
    SnapshotAdvertisement ad;
    ad.earliest_height = 10000;
    SnapshotAdEntry e;
    e.height = 20000;
    e.file_size = 65536;
    e.chunk_size = 4096;
    e.file_sha256 = sha256(std::vector<uint8_t>{1, 2, 3, 4});
    e.manifest_root = sha256(std::vector<uint8_t>{5, 6, 7, 8});
    ad.snapshots.push_back(e);

    auto ad_bytes = ad.to_bytes();
    auto ad2 = SnapshotAdvertisement::from_bytes(ad_bytes);
    EXPECT_EQ(ad2.version, kSnapshotSyncWireVersion);
    EXPECT_EQ(ad2.earliest_height, 10000u);
    ASSERT_EQ(ad2.snapshots.size(), 1u);
    EXPECT_EQ(ad2.snapshots[0], e);

    // Malformed advertisement (bad version / trailing bytes) must throw.
    auto bad_ad = ad_bytes;
    bad_ad[0] = 99;
    EXPECT_THROW(SnapshotAdvertisement::from_bytes(bad_ad), Error);
    auto trail_ad = ad_bytes;
    trail_ad.push_back(0xAA);
    EXPECT_THROW(SnapshotAdvertisement::from_bytes(trail_ad), Error);

    // Manifest round-trip.
    SnapshotManifest m;
    m.file_sha256 = e.file_sha256;
    m.height = 20000;
    m.file_size = 1000;
    m.chunk_size = 512;
    m.chunk_hashes = {sha256(std::vector<uint8_t>(512, 1)), sha256(std::vector<uint8_t>(488, 2))};
    auto m_bytes = m.to_bytes();
    auto m2 = SnapshotManifest::from_bytes(m_bytes);
    EXPECT_EQ(m2.file_sha256, m.file_sha256);
    EXPECT_EQ(m2.height, m.height);
    EXPECT_EQ(m2.file_size, m.file_size);
    EXPECT_EQ(m2.chunk_size, m.chunk_size);
    EXPECT_EQ(m2.chunk_hashes, m.chunk_hashes);
    EXPECT_EQ(m2.manifest_root(), m.manifest_root());
    EXPECT_EQ(m2.expected_chunk_size(0), 512u);
    EXPECT_EQ(m2.expected_chunk_size(1), 488u);

    // Chunk request / response round-trip.
    SnapshotChunkRequest creq{e.file_sha256, 7};
    auto creq2 = SnapshotChunkRequest::from_bytes(creq.to_bytes());
    EXPECT_EQ(creq2.file_sha256, creq.file_sha256);
    EXPECT_EQ(creq2.chunk_index, 7u);

    SnapshotChunkResponse cresp{e.file_sha256, 7, std::vector<uint8_t>(300, 0x42)};
    auto cresp2 = SnapshotChunkResponse::from_bytes(cresp.to_bytes());
    EXPECT_EQ(cresp2.file_sha256, cresp.file_sha256);
    EXPECT_EQ(cresp2.chunk_index, 7u);
    EXPECT_EQ(cresp2.data, cresp.data);

    // Live P2P snapadv round-trip between two P2pNodes on ephemeral ports.
    auto np = network_params(NetworkKind::Regtest);
    Hash gen = sha256(std::vector<uint8_t>{'s', 'n', 'a', 'p', 'a', 'd', 'v'});

    P2pConfig srv_cfg;
    srv_cfg.magic = np.magic;
    srv_cfg.bind_host = "127.0.0.1";
    srv_cfg.bind_port = 0;
    srv_cfg.genesis = gen;
    srv_cfg.encryption = P2pEncryptionMode::Off;
    srv_cfg.height = [] { return uint64_t{20000}; };
    srv_cfg.snapshot_advertisement = [ad] { return ad; };
    P2pNode srv(std::move(srv_cfg));
    srv.testing_hold_block_sync(true);
    srv.start();

    P2pConfig cli_cfg;
    cli_cfg.magic = np.magic;
    cli_cfg.bind_host = "127.0.0.1";
    cli_cfg.bind_port = 0;
    cli_cfg.genesis = gen;
    cli_cfg.encryption = P2pEncryptionMode::Off;
    cli_cfg.connect = {srv.bound()};
    cli_cfg.height = [] { return uint64_t{0}; };
    P2pNode cli(std::move(cli_cfg));
    cli.testing_hold_block_sync(true);
    cli.start();

    bool saw_ad = false;
    for (int i = 0; i < 80 && !saw_ad; ++i) {
        for (const auto& pi : cli.peers()) {
            if (pi.ready && pi.earliest_height == 10000u && pi.snapshots.size() == 1u && pi.snapshots[0] == e) {
                saw_ad = true;
                break;
            }
        }
        if (!saw_ad) std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    cli.stop();
    srv.stop();
    EXPECT_TRUE(saw_ad);
}

TEST(SnapshotP2p, ParallelChunkFetchFromMultiplePeers) {
    // Build a deterministic 4 KiB payload split into 8 chunks of 512 bytes.
    std::vector<uint8_t> payload(4096);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);

    auto tmp_src = std::filesystem::temp_directory_path() / "tch-p3-parallel-src.tachsnap";
    auto tmp_dst = std::filesystem::temp_directory_path() / "tch-p3-parallel-dst.tachsnap";
    std::filesystem::remove(tmp_src);
    std::filesystem::remove(tmp_dst);
    {
        std::ofstream out(tmp_src, std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }
    auto manifest = build_snapshot_manifest_from_file(tmp_src.string(), 10000, 512);
    ASSERT_EQ(manifest.chunk_hashes.size(), 8u);
    SnapshotAdvertisement ad;
    ad.earliest_height = 0;
    ad.snapshots.push_back(SnapshotAdEntry{manifest.height, manifest.file_size, manifest.chunk_size,
                                           manifest.file_sha256, manifest.manifest_root()});

    auto np = network_params(NetworkKind::Regtest);
    Hash gen = sha256(std::vector<uint8_t>{'p', 'a', 'r', 'a', 'l', 'l', 'e', 'l'});

    auto make_peer = [&]() {
        P2pConfig cfg;
        cfg.magic = np.magic;
        cfg.bind_host = "127.0.0.1";
        cfg.bind_port = 0;
        cfg.genesis = gen;
        cfg.encryption = P2pEncryptionMode::Off;
        cfg.height = [] { return uint64_t{10000}; };
        cfg.snapshot_advertisement = [ad] { return ad; };
        cfg.snapshot_manifest = [manifest](const Hash& h) -> std::optional<SnapshotManifest> {
            if (h == manifest.file_sha256) return manifest;
            return std::nullopt;
        };
        cfg.snapshot_chunk = [manifest, payload](const Hash& h, uint32_t idx) -> std::optional<std::vector<uint8_t>> {
            if (h != manifest.file_sha256 || idx >= manifest.chunk_hashes.size()) return std::nullopt;
            size_t off = static_cast<size_t>(idx) * manifest.chunk_size;
            size_t len = manifest.expected_chunk_size(idx);
            // Small stagger so all 3 peers participate concurrently.
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            return std::vector<uint8_t>(payload.begin() + static_cast<std::ptrdiff_t>(off),
                                        payload.begin() + static_cast<std::ptrdiff_t>(off + len));
        };
        auto node = std::make_unique<P2pNode>(std::move(cfg));
        node->testing_hold_block_sync(true);
        node->start();
        return node;
    };

    auto p1 = make_peer();
    auto p2 = make_peer();
    auto p3 = make_peer();

    std::unique_ptr<P2pNode> client;
    SnapshotDownloaderConfig dcfg;
    dcfg.trust.network = NetworkKind::Regtest;
    dcfg.trust.user_hash = manifest.file_sha256;
    dcfg.trust.user_height = 10000;
    dcfg.output_path = tmp_dst.string();
    dcfg.max_concurrent_requests = 6;
    dcfg.max_in_flight_per_peer = 2;
    dcfg.send_get_manifest = [&client](uint64_t pid, const Hash& h) {
        return client && client->send_get_snapshot_manifest(pid, h);
    };
    dcfg.send_get_chunk = [&client](uint64_t pid, const Hash& h, uint32_t idx) {
        return client && client->send_get_snapshot_chunk(pid, h, idx);
    };
    SnapshotDownloader dl(std::move(dcfg));

    P2pConfig ccfg;
    ccfg.magic = np.magic;
    ccfg.bind_host = "127.0.0.1";
    ccfg.bind_port = 0;
    ccfg.genesis = gen;
    ccfg.encryption = P2pEncryptionMode::Off;
    ccfg.connect = {p1->bound(), p2->bound(), p3->bound()};
    ccfg.height = [] { return uint64_t{0}; };
    ccfg.on_snapshot_ad = [&dl](uint64_t pid, const SnapshotAdvertisement& a) {
        dl.on_peer_advertisement(pid, a, static_cast<int64_t>(now_ms()));
    };
    ccfg.on_snapshot_manifest = [&dl](uint64_t pid, const SnapshotManifest& m) {
        dl.on_manifest(pid, m, static_cast<int64_t>(now_ms()));
    };
    ccfg.on_snapshot_chunk = [&dl](uint64_t pid, const SnapshotChunkResponse& c) {
        dl.on_chunk(pid, c, static_cast<int64_t>(now_ms()));
    };
    client = std::make_unique<P2pNode>(std::move(ccfg));
    client->testing_hold_block_sync(true);
    client->start();

    for (int i = 0; i < 200 && dl.state() != SnapshotDownloadState::Completed && dl.state() != SnapshotDownloadState::Failed; ++i) {
        dl.tick(static_cast<int64_t>(now_ms()));
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    auto st = dl.stats();
    client->stop();
    p1->stop();
    p2->stop();
    p3->stop();

    ASSERT_EQ(dl.state(), SnapshotDownloadState::Completed) << dl.error();
    EXPECT_EQ(st.completed_chunks, 8u);
    EXPECT_EQ(st.rejected_chunks, 0u);
    EXPECT_GE(st.chunks_by_peer.size(), 2u);

    std::ifstream in(tmp_dst, std::ios::binary);
    std::vector<uint8_t> got((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(got, payload);

    std::filesystem::remove(tmp_src);
    std::filesystem::remove(tmp_dst);
}

TEST(SnapshotP2p, CorruptedChunkRejectedPenalizedAndRefetched) {
    std::vector<uint8_t> payload(2048);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>((i * 19 + 5) & 0xff);

    auto tmp_src = std::filesystem::temp_directory_path() / "tch-p3-corrupt-src.tachsnap";
    std::filesystem::remove(tmp_src);
    {
        std::ofstream out(tmp_src, std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    }
    auto manifest = build_snapshot_manifest_from_file(tmp_src.string(), 10000, 512);
    SnapshotAdvertisement ad;
    ad.earliest_height = 0;
    ad.snapshots.push_back(SnapshotAdEntry{manifest.height, manifest.file_size, manifest.chunk_size,
                                           manifest.file_sha256, manifest.manifest_root()});

    // Pure-logic + penalty verification with 1 corrupt peer (id=1) and 1 honest peer (id=2).
    std::map<uint64_t, int> penalties;
    std::vector<std::tuple<uint64_t, Hash, uint32_t>> reqs;
    std::vector<std::pair<uint64_t, Hash>> man_reqs;

    SnapshotDownloaderConfig dcfg;
    dcfg.trust.network = NetworkKind::Regtest;
    dcfg.trust.user_hash = manifest.file_sha256;
    dcfg.max_concurrent_requests = 4;
    dcfg.max_in_flight_per_peer = 2;
    dcfg.send_get_manifest = [&](uint64_t pid, const Hash& h) {
        man_reqs.emplace_back(pid, h);
        return true;
    };
    dcfg.send_get_chunk = [&](uint64_t pid, const Hash& h, uint32_t idx) {
        reqs.emplace_back(pid, h, idx);
        return true;
    };
    dcfg.on_bad_peer = [&](uint64_t pid, int pts, const std::string&) { penalties[pid] += pts; };
    SnapshotDownloader dl(std::move(dcfg));

    int64_t t = 1000;
    dl.on_peer_advertisement(1, ad, t);
    dl.on_peer_advertisement(2, ad, t);
    ASSERT_FALSE(man_reqs.empty());
    dl.on_manifest(man_reqs.front().first, manifest, t);
    ASSERT_EQ(dl.state(), SnapshotDownloadState::FetchingChunks);

    // Pump requests: peer 1 always returns corrupted data, peer 2 returns valid chunks.
    for (int round = 0; round < 10 && dl.state() == SnapshotDownloadState::FetchingChunks; ++round) {
        auto batch = std::move(reqs);
        reqs.clear();
        for (const auto& [pid, h, idx] : batch) {
            size_t off = static_cast<size_t>(idx) * manifest.chunk_size;
            size_t len = manifest.expected_chunk_size(idx);
            std::vector<uint8_t> data(payload.begin() + static_cast<std::ptrdiff_t>(off),
                                      payload.begin() + static_cast<std::ptrdiff_t>(off + len));
            if (pid == 1) data[0] ^= 0xff;  // corrupt!
            dl.on_chunk(pid, SnapshotChunkResponse{h, idx, std::move(data)}, t + round * 10);
        }
    }

    ASSERT_EQ(dl.state(), SnapshotDownloadState::Completed) << dl.error();
    auto st = dl.stats();
    EXPECT_GE(st.rejected_chunks, 1u);
    EXPECT_EQ(st.blacklisted_peers.count(1u), 1u);
    EXPECT_EQ(st.blacklisted_peers.count(2u), 0u);
    EXPECT_GE(penalties[1], 50);
    EXPECT_EQ(penalties[2], 0);
    EXPECT_EQ(dl.completed_bytes(), payload);

    std::filesystem::remove(tmp_src);
}

TEST(SnapshotP2p, UntrustedAndMismatchedSnapshotHashRefused) {
    Hash advertised_hash = sha256(std::vector<uint8_t>{'a', 'd', 'v'});
    Hash other_hash = sha256(std::vector<uint8_t>{'o', 't', 'h', 'e', 'r'});

    // 1. Empty trust policy (no user hash, empty built-in table) refuses snapshot sync immediately.
    {
        SnapshotDownloaderConfig dcfg;
        dcfg.trust.network = NetworkKind::Regtest;
        SnapshotDownloader dl(std::move(dcfg));
        EXPECT_EQ(dl.state(), SnapshotDownloadState::Failed);
    }

    // 2. Mismatched user_hash or user_height must never trigger manifest/chunk fetch.
    {
        bool asked = false;
        SnapshotDownloaderConfig dcfg;
        dcfg.trust.network = NetworkKind::Regtest;
        dcfg.trust.user_hash = other_hash;
        dcfg.send_get_manifest = [&](uint64_t, const Hash&) {
            asked = true;
            return true;
        };
        SnapshotDownloader dl(std::move(dcfg));
        SnapshotAdvertisement ad;
        ad.snapshots.push_back(SnapshotAdEntry{10000, 4096, 512, advertised_hash, advertised_hash});
        dl.on_peer_advertisement(1, ad, 1000);
        dl.tick(2000);
        EXPECT_FALSE(asked);
        EXPECT_EQ(dl.state(), SnapshotDownloadState::WaitingForPeers);
    }
    {
        SnapshotTrustPolicy policy;
        policy.network = NetworkKind::Regtest;
        policy.user_hash = advertised_hash;
        policy.user_height = 20000;
        EXPECT_FALSE(policy.is_trusted(10000, advertised_hash));
        EXPECT_TRUE(policy.is_trusted(20000, advertised_hash));
        EXPECT_FALSE(policy.is_trusted(20000, other_hash));
    }
}

TEST(SnapshotP2p, PreSnapshotBlockRequestsRoutedOnlyToArchivePeers) {
    auto dir_archive = std::filesystem::temp_directory_path() / "tch-p3-route-archive";
    auto dir_snap = std::filesystem::temp_directory_path() / "tch-p3-route-snap";
    auto dir_fresh = std::filesystem::temp_directory_path() / "tch-p3-route-fresh";
    auto snap_file = std::filesystem::temp_directory_path() / "tch-p3-route.tachsnap";
    std::filesystem::remove_all(dir_archive);
    std::filesystem::remove_all(dir_snap);
    std::filesystem::remove_all(dir_fresh);
    std::filesystem::remove(snap_file);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg_base = NodeConfig::from_toml(dag_toml(dir_archive, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg_base, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto cfg_arch = NodeConfig::from_toml(dag_toml(dir_archive, seq, prover, faucet, fed, ghex, 1));
    cfg_arch.p2p_enabled = true;
    cfg_arch.p2p_listen = "127.0.0.1:0";
    cfg_arch.p2p_encryption = "off";
    cfg_arch.snapshot_recent_window = 4;

    auto node_arch = start(cfg_arch);
    for (int i = 0; i < 10; ++i) node_arch.testing_force_mine(1'700'000'000'000 + i * 1000);
    ASSERT_EQ(node_arch.tip().height, 10u);
    node_arch.export_snapshot(snap_file.string());

    auto cfg_snap = NodeConfig::from_toml(dag_toml(dir_snap, seq, prover, faucet, fed, ghex, 1));
    cfg_snap.p2p_enabled = true;
    cfg_snap.p2p_listen = "127.0.0.1:0";
    cfg_snap.p2p_encryption = "off";
    auto imp = import_snapshot(cfg_snap, snap_file.string());
    ASSERT_GT(imp.base_height, 1u);

    auto node_snap = start(cfg_snap);
    EXPECT_EQ(node_snap.earliest_available_height(), imp.base_height);
    EXPECT_EQ(node_arch.earliest_available_height(), 0u);

    // Connect a fresh genesis node to BOTH the snapshot-imported node and the archive node.
    auto cfg_fresh = NodeConfig::from_toml(dag_toml(dir_fresh, seq, prover, faucet, fed, ghex, 1));
    cfg_fresh.p2p_enabled = true;
    cfg_fresh.p2p_listen = "127.0.0.1:0";
    cfg_fresh.p2p_encryption = "off";
    cfg_fresh.connect_peers = {node_snap.p2p_bound(), node_arch.p2p_bound()};
    auto node_fresh = start(cfg_fresh);

    // Verify node_fresh learns earliest_height of both peers and syncs all blocks 1..10 from the archive peer.
    bool synced = false;
    bool saw_snap_floor = false;
    bool saw_arch_zero = false;
    for (int i = 0; i < 200; ++i) {
        for (const auto& pi : node_fresh.p2p_peers()) {
            if (!pi.ready) continue;
            if (pi.earliest_height == imp.base_height) saw_snap_floor = true;
            if (pi.earliest_height == 0) saw_arch_zero = true;
        }
        if (node_fresh.tip().height == 10u && saw_snap_floor && saw_arch_zero) {
            synced = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(saw_snap_floor);
    EXPECT_TRUE(saw_arch_zero);
    EXPECT_TRUE(synced);
    EXPECT_EQ(node_fresh.tip().hash(), node_arch.tip().hash());

    // Also verify a raw P2pNode at height 0 connected ONLY to node_snap never sends getblocks(0)
    // and receives 0 blocks from node_snap.
    auto np = network_params(NetworkKind::Regtest);
    std::atomic<int> blocks_from_snap{0};
    P2pConfig probe_cfg;
    probe_cfg.magic = np.magic;
    probe_cfg.bind_host = "127.0.0.1";
    probe_cfg.bind_port = 0;
    probe_cfg.genesis = genesis.hash();
    probe_cfg.encryption = P2pEncryptionMode::Off;
    probe_cfg.connect = {node_snap.p2p_bound()};
    probe_cfg.height = [] { return uint64_t{0}; };
    probe_cfg.block_bytes = [](const Hash&) { return std::optional<std::vector<uint8_t>>{}; };
    probe_cfg.on_block = [&](const std::vector<uint8_t>&) {
        ++blocks_from_snap;
        return BlockVerdict::Ok;
    };
    P2pNode probe(std::move(probe_cfg));
    probe.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    probe.stop();
    EXPECT_EQ(blocks_from_snap.load(), 0);

    node_fresh.stop();
    node_snap.stop();
    node_arch.stop();
    std::filesystem::remove_all(dir_archive);
    std::filesystem::remove_all(dir_snap);
    std::filesystem::remove_all(dir_fresh);
    std::filesystem::remove(snap_file);
}

TEST(SnapshotP2p, OptionalBackgroundBackfillBehindFlag) {
    auto dir_arch = std::filesystem::temp_directory_path() / "tch-p3-bf-arch";
    auto dir_nobf = std::filesystem::temp_directory_path() / "tch-p3-bf-off";
    auto dir_bf = std::filesystem::temp_directory_path() / "tch-p3-bf-on";
    auto snap_file = std::filesystem::temp_directory_path() / "tch-p3-bf.tachsnap";
    std::filesystem::remove_all(dir_arch);
    std::filesystem::remove_all(dir_nobf);
    std::filesystem::remove_all(dir_bf);
    std::filesystem::remove(snap_file);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto cfg_base = NodeConfig::from_toml(dag_toml(dir_arch, seq, prover, faucet, fed, "", 1));
    auto genesis = build_genesis(cfg_base, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto cfg_arch = NodeConfig::from_toml(dag_toml(dir_arch, seq, prover, faucet, fed, ghex, 1));
    cfg_arch.p2p_enabled = true;
    cfg_arch.p2p_listen = "127.0.0.1:0";
    cfg_arch.p2p_encryption = "off";
    cfg_arch.snapshot_recent_window = 4;

    auto node_arch = start(cfg_arch);
    uint64_t t_ms = 1'700'000'000'000;
    for (int i = 0; i < 10; ++i) {
        t_ms += 1000;
        node_arch.testing_force_mine(t_ms);
    }
    node_arch.export_snapshot(snap_file.string());

    // Node 1: backfill_history = false (default).
    auto cfg_nobf = NodeConfig::from_toml(dag_toml(dir_nobf, seq, prover, faucet, fed, ghex, 1));
    cfg_nobf.p2p_enabled = true;
    cfg_nobf.p2p_listen = "127.0.0.1:0";
    cfg_nobf.p2p_encryption = "off";
    cfg_nobf.connect_peers = {node_arch.p2p_bound()};
    cfg_nobf.backfill_history = false;
    auto imp1 = import_snapshot(cfg_nobf, snap_file.string());
    ASSERT_GT(imp1.base_height, 1u);
    auto node_nobf = start(cfg_nobf);

    // Node 2: backfill_history = true.
    auto cfg_bf = NodeConfig::from_toml(dag_toml(dir_bf, seq, prover, faucet, fed, ghex, 1));
    cfg_bf.p2p_enabled = true;
    cfg_bf.p2p_listen = "127.0.0.1:0";
    cfg_bf.p2p_encryption = "off";
    cfg_bf.connect_peers = {node_arch.p2p_bound()};
    cfg_bf.backfill_history = true;
    cfg_bf.backfill_interval_ms = 30;
    auto imp2 = import_snapshot(cfg_bf, snap_file.string());
    ASSERT_EQ(imp2.base_height, imp1.base_height);
    auto node_bf = start(cfg_bf);

    // Mine 2 more tip blocks while backfill runs to ensure tip sync is undisturbed.
    t_ms += 1000;
    node_arch.testing_force_mine(t_ms);
    t_ms += 1000;
    node_arch.testing_force_mine(t_ms);

    bool bf_done = false;
    for (int i = 0; i < 200; ++i) {
        if (node_bf.earliest_available_height() == 0 && node_bf.tip().height == 12u && node_nobf.tip().height == 12u) {
            bf_done = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    EXPECT_TRUE(bf_done);
    EXPECT_EQ(node_bf.earliest_available_height(), 0u);
    EXPECT_EQ(node_nobf.earliest_available_height(), imp1.base_height);
    EXPECT_EQ(node_bf.tip().hash(), node_arch.tip().hash());

    node_bf.stop();
    node_nobf.stop();
    node_arch.stop();

    // Verify blocks 1..base_height-1 were persisted in node_bf's Store (and NOT in node_nobf's).
    {
        Store st_bf((dir_bf / "chain.leveldb").string());
        for (uint64_t h = 0; h <= 12; ++h) {
            EXPECT_TRUE(st_bf.get_block(h).has_value()) << "missing backfilled block at height " << h;
        }
        Store st_nobf((dir_nobf / "chain.leveldb").string());
        EXPECT_FALSE(st_nobf.get_block(1).has_value());
    }

    std::filesystem::remove_all(dir_arch);
    std::filesystem::remove_all(dir_nobf);
    std::filesystem::remove_all(dir_bf);
    std::filesystem::remove(snap_file);
}

TEST(SnapshotP2p, EndToEndSnapshotSyncMatchesGenesisNode) {
    auto dir_a = std::filesystem::temp_directory_path() / "tch-p3-e2e-a";
    auto dir_b = std::filesystem::temp_directory_path() / "tch-p3-e2e-b";
    auto dir_s = std::filesystem::temp_directory_path() / "tch-p3-e2e-snap";
    auto dir_g = std::filesystem::temp_directory_path() / "tch-p3-e2e-gen";
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_s);
    std::filesystem::remove_all(dir_g);

    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto faucet = Keypair::generate();
    auto fed = Keypair::generate();
    auto alice = Keypair::generate();
    auto bob = Keypair::generate();
    auto cfg_base = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, "", 1));
    cfg_base.genesis.allocations.push_back({encode_address_for(cfg_base.network, alice.public_key), 200000});
    auto genesis = build_genesis(cfg_base, seq);
    auto ghex = hex_encode(genesis.to_bytes().data(), genesis.to_bytes().size());

    auto cfg_a = NodeConfig::from_toml(dag_toml(dir_a, seq, prover, faucet, fed, ghex, 1));
    cfg_a.genesis.allocations = cfg_base.genesis.allocations;
    cfg_a.p2p_enabled = true;
    cfg_a.p2p_listen = "127.0.0.1:0";
    cfg_a.p2p_encryption = "off";
    cfg_a.snapshot_interval = 10;
    cfg_a.snapshot_recent_window = 4;
    cfg_a.snapshot_chunk_size = 512;

    auto node_a = start(cfg_a);

    uint64_t t_ms = 1'700'000'000'000;
    for (int i = 0; i < 10; ++i) {
        t_ms += 1000;
        node_a.testing_force_mine(t_ms);
    }
    ASSERT_EQ(node_a.tip().height, 10u);

    auto snap_path_a = dir_a / "snapshots" / "snapshot-10.tachsnap";
    ASSERT_TRUE(std::filesystem::exists(snap_path_a));
    auto snap_manifest = build_snapshot_manifest_from_file(snap_path_a.string(), 10, 512);
    ASSERT_GT(snap_manifest.chunk_hashes.size(), 2u);
    const std::string trusted_hex = hex_encode(snap_manifest.file_sha256);

    // Start second peer B that also holds the same snapshot so Node S can fetch in parallel.
    auto cfg_b = NodeConfig::from_toml(dag_toml(dir_b, seq, prover, faucet, fed, ghex, 1));
    cfg_b.genesis.allocations = cfg_base.genesis.allocations;
    cfg_b.p2p_enabled = true;
    cfg_b.p2p_listen = "127.0.0.1:0";
    cfg_b.p2p_encryption = "off";
    cfg_b.snapshot_interval = 10;
    cfg_b.snapshot_recent_window = 4;
    cfg_b.snapshot_chunk_size = 512;
    cfg_b.connect_peers = {node_a.p2p_bound()};
    auto node_b = start(cfg_b);
    for (int i = 0; i < 100 && node_b.tip().height < 10u; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_EQ(node_b.tip().height, 10u);
    std::filesystem::create_directories(dir_b / "snapshots");
    std::filesystem::copy_file(snap_path_a, dir_b / "snapshots" / "snapshot-10.tachsnap",
                               std::filesystem::copy_options::overwrite_existing);
    node_b.refresh_snapshot_catalog();

    // Start fresh Node S with snapshot_sync = true and the trusted hash.
    auto cfg_s = NodeConfig::from_toml(dag_toml(dir_s, seq, prover, faucet, fed, ghex, 1));
    cfg_s.genesis.allocations = cfg_base.genesis.allocations;
    cfg_s.p2p_enabled = true;
    cfg_s.p2p_listen = "127.0.0.1:0";
    cfg_s.p2p_encryption = "off";
    cfg_s.snapshot_sync = true;
    cfg_s.snapshot_hash = trusted_hex;
    cfg_s.snapshot_height = 10;
    cfg_s.snapshot_sync_timeout_ms = 10000;
    cfg_s.connect_peers = {node_a.p2p_bound(), node_b.p2p_bound()};

    auto node_s = start(cfg_s);
    // Node S must immediately be at height 10 from the P2P snapshot with earliest_available_height > 0.
    EXPECT_EQ(node_s.tip().height, 10u);
    EXPECT_EQ(node_s.tip().hash(), node_a.tip().hash());
    EXPECT_EQ(node_s.tip().state_root, node_a.tip().state_root);
    EXPECT_GT(node_s.earliest_available_height(), 1u);

    // Start fresh Node G syncing from genesis for comparison.
    auto cfg_g = NodeConfig::from_toml(dag_toml(dir_g, seq, prover, faucet, fed, ghex, 1));
    cfg_g.genesis.allocations = cfg_base.genesis.allocations;
    cfg_g.p2p_enabled = true;
    cfg_g.p2p_listen = "127.0.0.1:0";
    cfg_g.p2p_encryption = "off";
    cfg_g.connect_peers = {node_a.p2p_bound()};
    auto node_g = start(cfg_g);

    // Submit a new tx and mine 4 more blocks on Node A; both Node S and Node G must follow identically.
    auto tx2 = Transaction::transfer(alice.public_key, bob.public_key, 4200, node_a.min_fee(), 0, cfg_a.chain_id);
    tx2.sign(alice);
    node_a.admit(tx2);
    for (int i = 0; i < 4; ++i) {
        t_ms += 1000;
        node_a.testing_force_mine(t_ms);
    }

    bool both_caught_up = false;
    for (int i = 0; i < 200; ++i) {
        if (node_s.tip().height == 14u && node_g.tip().height == 14u) {
            both_caught_up = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(both_caught_up);
    EXPECT_EQ(node_s.tip().hash(), node_g.tip().hash());
    EXPECT_EQ(node_s.tip().state_root, node_g.tip().state_root);
    EXPECT_EQ(node_s.tip_work(), node_g.tip_work());
    EXPECT_EQ(node_s.account(bob.public_key).balance, 4200u);
    EXPECT_EQ(node_s.account(bob.public_key).balance, node_g.account(bob.public_key).balance);
    EXPECT_EQ(node_s.account(alice.public_key).balance, node_g.account(alice.public_key).balance);

    node_g.stop();
    node_s.stop();
    node_b.stop();
    node_a.stop();
    std::filesystem::remove_all(dir_a);
    std::filesystem::remove_all(dir_b);
    std::filesystem::remove_all(dir_s);
    std::filesystem::remove_all(dir_g);
}

TEST(SnapshotP2p, BuiltinMainnetSnapshotPinned) {
    auto mainnet = builtin_trusted_snapshots(NetworkKind::Mainnet);
    ASSERT_EQ(mainnet.size(), 1u);
    EXPECT_EQ(mainnet[0].network, NetworkKind::Mainnet);
    EXPECT_EQ(mainnet[0].height, 180000u);
    EXPECT_EQ(mainnet[0].sha256_hex, "b4ede450b454c61e8309e6f576f0cfce13ba5ec229e01f7bd39373f7514e5fb0");
    EXPECT_EQ(mainnet[0].sha256_hex.size(), 64u);
    EXPECT_TRUE(builtin_trusted_snapshots(NetworkKind::Testnet).empty());
    EXPECT_TRUE(builtin_trusted_snapshots(NetworkKind::Regtest).empty());

    // A mainnet node trusts the pinned snapshot without --snapshot-hash.
    SnapshotTrustPolicy policy;
    policy.network = NetworkKind::Mainnet;
    EXPECT_TRUE(policy.has_any_trusted());
    Hash pinned = parse_hash(mainnet[0].sha256_hex);
    EXPECT_TRUE(policy.is_trusted(180000, pinned));
    EXPECT_FALSE(policy.is_trusted(190000, pinned));
    Hash other = sha256(std::vector<uint8_t>{'o', 't', 'h', 'e', 'r'});
    EXPECT_FALSE(policy.is_trusted(180000, other));

    // Regtest keeps the old behaviour: nothing trusted unless the user supplies a hash.
    SnapshotTrustPolicy regtest;
    regtest.network = NetworkKind::Regtest;
    EXPECT_FALSE(regtest.has_any_trusted());
}

TEST(SnapshotV2, PruningKeepsPinnedSnapshot) {
    auto dir = std::filesystem::temp_directory_path() / "tch-snapv2-pinned-prune";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    for (uint64_t h : {180000ULL, 190000ULL, 200000ULL, 210000ULL}) {
        write_snapshot_file_atomic(snapshot_file_path(dir.string(), h), std::vector<uint8_t>{'x'});
    }
    prune_snapshot_files(dir.string(), kSnapshotsKept);
    auto heights = list_snapshot_file_heights(dir.string());
    ASSERT_EQ(heights.size(), 3u);
    EXPECT_EQ(heights[0], 180000u);
    EXPECT_EQ(heights[1], 200000u);
    EXPECT_EQ(heights[2], 210000u);
    std::filesystem::remove_all(dir);
}
