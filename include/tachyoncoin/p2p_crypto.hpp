#pragma once

#include "tachyoncoin/common.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tachyoncoin {

inline constexpr uint32_t kP2pFeatureEncrypt = 1u;
inline constexpr uint8_t kP2pEncOff = 0;
inline constexpr uint8_t kP2pEncPrefer = 1;
inline constexpr uint8_t kP2pEncRequire = 2;

inline constexpr size_t kMlKem768PublicKeyBytes = 1184;
inline constexpr size_t kMlKem768SecretKeyBytes = 2400;
inline constexpr size_t kMlKem768CiphertextBytes = 1088;
inline constexpr size_t kMlKem768SharedBytes = 32;
inline constexpr size_t kP2pEncTagBytes = 16;
inline constexpr size_t kP2pMaxPlainFrame = 24 + 2'000'000;
inline constexpr size_t kP2pMaxEncPayload = kP2pMaxPlainFrame + kP2pEncTagBytes;
inline constexpr uint64_t kP2pRekeyMessages = 1ull << 20;
inline constexpr uint64_t kP2pRekeyBytes = 1ull << 30;
inline constexpr int kP2pHandshakeTimeoutMs = 10000;
inline constexpr int kP2pMaxConcurrentHandshakes = 8;

enum class P2pEncryptionMode { Prefer, Require, Off };

P2pEncryptionMode parse_p2p_encryption(std::string_view text);
const char* p2p_encryption_name(P2pEncryptionMode mode);
uint8_t p2p_encryption_code(P2pEncryptionMode mode);

struct P2pIdentity {
    std::array<uint8_t, 32> seed{};
    Pubkey public_key{};
    static P2pIdentity generate();
    static P2pIdentity from_seed(const std::array<uint8_t, 32>& seed);
    static P2pIdentity load_or_create(const std::string& path);
    Sig sign(const Hash& hash) const;
};

struct P2pVersionAd {
    uint32_t version = 0;
    uint64_t services = 0;
    uint64_t time = 0;
    uint64_t height = 0;
    uint32_t features = 0;
    uint64_t nonce = 0;
    uint8_t enc_mode = kP2pEncOff;
    Pubkey identity{};
    Sig signature{};
    Hash genesis{};
    std::vector<uint8_t> raw;
    bool v4 = false;
    bool encrypt = false;
};

std::vector<uint8_t> encode_p2p_version(const P2pVersionAd& ad, const std::array<uint8_t, 4>& magic,
                                        const P2pIdentity* identity);
std::optional<P2pVersionAd> decode_p2p_version(const std::vector<uint8_t>& payload,
                                               const std::array<uint8_t, 4>& magic);

struct P2pHybridKeys {
    std::array<uint8_t, 32> send{};
    std::array<uint8_t, 32> recv{};
    Hash session_id{};
};

struct P2pHybridInitiator {
    std::array<uint8_t, 32> x_sk{};
    std::array<uint8_t, 32> x_pk{};
    std::vector<uint8_t> kem_pk;
    std::vector<uint8_t> kem_sk;
    std::vector<uint8_t> hello;  // x_pk || kem_pk
};

struct P2pHybridResponder {
    std::array<uint8_t, 32> x_sk{};
    std::array<uint8_t, 32> x_pk{};
    std::vector<uint8_t> kem_ct;
    std::vector<uint8_t> reply;  // x_pk || kem_ct
    std::array<uint8_t, 32> x_ss{};
    std::array<uint8_t, 32> kem_ss{};
};

P2pHybridInitiator p2p_hybrid_begin();
std::optional<P2pHybridResponder> p2p_hybrid_respond(const std::vector<uint8_t>& hello);
std::optional<P2pHybridKeys> p2p_hybrid_finish_initiator(const P2pHybridInitiator& init,
                                                         const std::vector<uint8_t>& reply,
                                                         const std::vector<uint8_t>& transcript,
                                                         bool initiator_sends_first);
std::optional<P2pHybridKeys> p2p_hybrid_finish_responder(const P2pHybridResponder& resp,
                                                         const std::vector<uint8_t>& hello,
                                                         const std::vector<uint8_t>& transcript,
                                                         bool initiator_sends_first);

std::vector<uint8_t> p2p_handshake_transcript(const std::array<uint8_t, 4>& magic,
                                              const std::vector<uint8_t>& initiator_version,
                                              const std::vector<uint8_t>& responder_version,
                                              const std::vector<uint8_t>& hello,
                                              const std::vector<uint8_t>& reply);

std::vector<uint8_t> p2p_aead_seal(const std::array<uint8_t, 32>& key, uint64_t nonce,
                                   const uint8_t* plain, size_t n);
std::optional<std::vector<uint8_t>> p2p_aead_open(const std::array<uint8_t, 32>& key, uint64_t nonce,
                                                 const uint8_t* boxed, size_t n);
void p2p_rekey(std::array<uint8_t, 32>& key, uint64_t counter);

// Length-prefixed encrypted record. Rejects oversize lengths before any allocation
// beyond the 4-byte header. `max_payload` is the largest accepted ciphertext size.
enum class P2pFrameStatus { Ok, Truncated, Oversized, BadMagic, BadChecksum, DecryptFailed };

struct P2pDecodedFrame {
    P2pFrameStatus status = P2pFrameStatus::Truncated;
    std::string command;
    std::vector<uint8_t> payload;
    size_t consumed = 0;
};

P2pDecodedFrame p2p_decode_plain_frame(const uint8_t* data, size_t n, const std::array<uint8_t, 4>& magic,
                                       size_t max_payload = 2'000'000);
P2pDecodedFrame p2p_decode_encrypted_frame(const uint8_t* data, size_t n, const std::array<uint8_t, 32>& key,
                                           uint64_t nonce, const std::array<uint8_t, 4>& magic,
                                           size_t max_payload = kP2pMaxEncPayload);

bool p2p_const_equal(const uint8_t* a, const uint8_t* b, size_t n);

}  // namespace tachyoncoin
