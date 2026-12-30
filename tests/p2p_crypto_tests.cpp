#include "tachyoncoin/node.hpp"
#include "tachyoncoin/p2p.hpp"
#include "tachyoncoin/p2p_crypto.hpp"
#include "tachyoncoin/types.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstring>
#include <filesystem>
#include <thread>

using namespace tachyoncoin;

namespace {

std::array<uint8_t, 4> magic() { return {0x54, 0x43, 0x48, 0x52}; }

P2pVersionAd sample_ad(const P2pIdentity& id, uint8_t mode, uint32_t features) {
    P2pVersionAd ad;
    ad.version = 4;
    ad.services = 1;
    ad.time = 100;
    ad.height = 7;
    ad.features = features;
    ad.nonce = 99;
    ad.enc_mode = mode;
    ad.identity = id.public_key;
    ad.genesis.fill(0x11);
    return ad;
}

std::vector<uint8_t> plain_frame(const char* cmd, const std::vector<uint8_t>& payload) {
    auto m = magic();
    std::vector<uint8_t> out(m.begin(), m.end());
    for (int i = 0; i < 12; ++i) out.push_back(i < static_cast<int>(std::strlen(cmd)) ? static_cast<uint8_t>(cmd[i]) : 0);
    append_u32(out, static_cast<uint32_t>(payload.size()));
    Hash sum = sha256d(payload.data(), payload.size());
    out.insert(out.end(), sum.begin(), sum.begin() + 4);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

template <class F>
bool wait_for(F f, int ms) {
    for (int i = 0; i < ms / 50; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return f();
}

NodeConfig enc_leader(const Keypair& seq, const Keypair& prover, const std::string& dir, const std::string& enc) {
    NodeConfig c;
    c.network = NetworkKind::Mainnet;
    c.chain_id = "tachyoncoin";
    c.data_dir = dir;
    c.listen = "127.0.0.1:0";
    c.p2p_enabled = true;
    c.p2p_listen = "127.0.0.1:0";
    c.p2p_encryption = enc;
    c.allow_isolated_mining = true;
    c.mode = "leader";
    c.enable_faucet = false;
    c.consensus.pow_limit_bits = kRegtestPowLimitBits;
    c.consensus.force_pow_limit = true;
    c.genesis.sequencer = seq.address();
    c.genesis.prover = prover.address();
    c.genesis.faucet = seq.address();
    c.genesis.federation = prover.address();
    c.genesis.fee_collector = seq.address();
    c.keys.sequencer_secret = hex_encode(seq.secret.data(), 32);
    c.keys.prover_secret = hex_encode(prover.secret.data(), 32);
    c.genesis_timestamp_ms = 1700000000000;
    return c;
}

}  // namespace

TEST(P2pCrypto, VersionKeepsGenesisLastAndDetectsTamper) {
    auto id = P2pIdentity::generate();
    auto ad = sample_ad(id, kP2pEncPrefer, kP2pFeatureEncrypt);
    auto raw = encode_p2p_version(ad, magic(), &id);
    ASSERT_GE(raw.size(), 32u);
    EXPECT_TRUE(std::equal(ad.genesis.begin(), ad.genesis.end(), raw.end() - 32));
    auto decoded = decode_p2p_version(raw, magic());
    ASSERT_TRUE(decoded);
    EXPECT_TRUE(decoded->v4);
    EXPECT_TRUE(decoded->encrypt);
    EXPECT_EQ(decoded->height, 7u);

    auto stripped = raw;
    stripped[28] = 0;  // clear feature bit without resigning
    EXPECT_FALSE(decode_p2p_version(stripped, magic()));

    std::vector<uint8_t> old;
    append_u32(old, 3);
    append_u64(old, 1);
    append_u64(old, 1);
    append_u64(old, 3);
    old.insert(old.end(), ad.genesis.begin(), ad.genesis.end());
    auto old_dec = decode_p2p_version(old, magic());
    ASSERT_TRUE(old_dec);
    EXPECT_FALSE(old_dec->v4);
    EXPECT_FALSE(old_dec->encrypt);
}

TEST(P2pCrypto, HybridHandshakeAgreesAndRejectsTamper) {
    auto init = p2p_hybrid_begin();
    auto resp = p2p_hybrid_respond(init.hello);
    ASSERT_TRUE(resp);
    std::vector<uint8_t> v1{1, 2, 3}, v2{4, 5, 6};
    auto transcript = p2p_handshake_transcript(magic(), v1, v2, init.hello, resp->reply);
    auto a = p2p_hybrid_finish_initiator(init, resp->reply, transcript, true);
    auto b = p2p_hybrid_finish_responder(*resp, init.hello, transcript, true);
    ASSERT_TRUE(a);
    ASSERT_TRUE(b);
    EXPECT_EQ(a->send, b->recv);
    EXPECT_EQ(a->recv, b->send);
    EXPECT_EQ(a->session_id, b->session_id);
    EXPECT_NE(a->send, a->recv);

    auto bad_reply = resp->reply;
    bad_reply[40] ^= 0x01;
    auto bad_transcript = p2p_handshake_transcript(magic(), v1, v2, init.hello, bad_reply);
    auto tampered = p2p_hybrid_finish_initiator(init, bad_reply, bad_transcript, true);
    ASSERT_TRUE(tampered);  // ML-KEM decapsulation is implicit-reject; keys must not match
    EXPECT_NE(tampered->send, b->recv);

    auto downgrade = p2p_handshake_transcript(magic(), v1, std::vector<uint8_t>{4, 5, 7}, init.hello, resp->reply);
    auto down_keys = p2p_hybrid_finish_initiator(init, resp->reply, downgrade, true);
    ASSERT_TRUE(down_keys);
    EXPECT_NE(down_keys->session_id, b->session_id);
}

TEST(P2pCrypto, FramingRejectsOversizeTruncationBitflipAndReplay) {
    std::array<uint8_t, 32> key{};
    key[0] = 7;
    auto inner = plain_frame("ping", {1, 2, 3, 4, 5, 6, 7, 8});
    auto boxed = p2p_aead_seal(key, 0, inner.data(), inner.size());
    std::vector<uint8_t> rec;
    append_u32(rec, static_cast<uint32_t>(boxed.size()));
    rec.insert(rec.end(), boxed.begin(), boxed.end());

    auto ok = p2p_decode_encrypted_frame(rec.data(), rec.size(), key, 0, magic());
    ASSERT_EQ(ok.status, P2pFrameStatus::Ok);
    EXPECT_EQ(ok.command, "ping");

    auto trunc = p2p_decode_encrypted_frame(rec.data(), rec.size() - 3, key, 0, magic());
    EXPECT_EQ(trunc.status, P2pFrameStatus::Truncated);

    auto flip = rec;
    flip.back() ^= 0x01;
    auto flipped = p2p_decode_encrypted_frame(flip.data(), flip.size(), key, 0, magic());
    EXPECT_EQ(flipped.status, P2pFrameStatus::DecryptFailed);

    auto replay = p2p_decode_encrypted_frame(rec.data(), rec.size(), key, 1, magic());
    EXPECT_EQ(replay.status, P2pFrameStatus::DecryptFailed);

    std::vector<uint8_t> huge(4);
    huge[0] = 0xff;
    huge[1] = 0xff;
    huge[2] = 0xff;
    huge[3] = 0x7f;
    auto over = p2p_decode_encrypted_frame(huge.data(), huge.size(), key, 0, magic());
    EXPECT_EQ(over.status, P2pFrameStatus::Oversized);

    auto plain_over = inner;
    plain_over[16] = 0xff;
    plain_over[17] = 0xff;
    plain_over[18] = 0xff;
    plain_over[19] = 0x7f;
    auto p_over = p2p_decode_plain_frame(plain_over.data(), plain_over.size(), magic());
    EXPECT_EQ(p_over.status, P2pFrameStatus::Oversized);
}

TEST(P2pCrypto, ThreeNodeEncryptedFallbackAndSync) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-enc-a";
    auto db = std::filesystem::temp_directory_path() / "tch-enc-b";
    auto dc = std::filesystem::temp_directory_path() / "tch-enc-c";
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
    std::filesystem::remove_all(dc);

    auto A = start(enc_leader(seq, prover, da.string(), "prefer"));
    A.testing_force_mine(1700000000000ULL + 600000);
    ASSERT_EQ(A.tip().height, 1u);

    auto bc = enc_leader(seq, prover, db.string(), "prefer");
    bc.mode = "follower";
    bc.keys = {};
    bc.connect_peers = {A.p2p_bound()};
    auto B = start(bc);

    auto cc = enc_leader(seq, prover, dc.string(), "off");
    cc.mode = "follower";
    cc.keys = {};
    cc.connect_peers = {A.p2p_bound()};
    auto C = start(cc);

    ASSERT_TRUE(wait_for([&] { return B.tip().hash() == A.tip().hash(); }, 8000)) << B.head().height;
    ASSERT_TRUE(wait_for([&] { return C.tip().hash() == A.tip().hash(); }, 8000)) << C.head().height;

    auto bp = l2_call(B.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    ASSERT_GE(bp["count"].get<uint64_t>(), 1u);
    EXPECT_EQ(bp["peers"][0]["encrypted"], true);
    EXPECT_FALSE(bp["peers"][0]["session_id"].get<std::string>().empty());

    auto cp = l2_call(C.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    ASSERT_GE(cp["count"].get<uint64_t>(), 1u);
    EXPECT_EQ(cp["peers"][0]["encrypted"], false);

    A.testing_force_mine(1700000000000ULL + 1200000);
    ASSERT_TRUE(wait_for([&] { return B.tip().hash() == A.tip().hash() && C.tip().hash() == A.tip().hash(); }, 8000));
    EXPECT_EQ(B.head().height, 2u);
    EXPECT_EQ(C.head().height, 2u);

    A.stop();
    B.stop();
    C.stop();
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
    std::filesystem::remove_all(dc);
}

TEST(P2pCrypto, RequireRejectsPlaintextPeer) {
    auto seq = Keypair::generate();
    auto prover = Keypair::generate();
    auto da = std::filesystem::temp_directory_path() / "tch-enc-req-a";
    auto db = std::filesystem::temp_directory_path() / "tch-enc-req-b";
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
    auto ac = enc_leader(seq, prover, da.string(), "require");
    auto A = start(ac);
    auto bc = enc_leader(seq, prover, db.string(), "off");
    bc.mode = "follower";
    bc.keys = {};
    bc.connect_peers = {A.p2p_bound()};
    auto B = start(bc);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    auto bp = l2_call(B.rpc_url(), "tachyoncoin_getPeerInfo", nlohmann::json::object());
    bool ready = false;
    for (const auto& p : bp["peers"])
        if (p["ready"] == true) ready = true;
    EXPECT_FALSE(ready);
    A.stop();
    B.stop();
    std::filesystem::remove_all(da);
    std::filesystem::remove_all(db);
}
