#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tachyoncoin {

using Hash = std::array<uint8_t, 32>;
using Pubkey = Hash;
using Sig = std::array<uint8_t, 64>;
using Id20 = std::array<uint8_t, 20>;
using u128 = unsigned __int128;

inline constexpr uint64_t kDecimals = 100'000'000;
inline constexpr uint8_t kAssetTch = 0;
inline constexpr uint8_t kAssetXsat = 1;
inline constexpr char kAddressPrefix[] = "tch1";
inline constexpr char kPqAddressPrefix[] = "tchq1";
inline constexpr char kVaultIdPrefix[] = "tchv1";
inline constexpr char kTokenCaPrefix[] = "tcht1";
inline constexpr char kPoolIdPrefix[] = "tchp1";
inline constexpr char kRollupIdPrefix[] = "tchr1";
inline constexpr size_t kPqSeedBytes = 32;
inline constexpr size_t kPqPubkeyBytes = 1312;
inline constexpr size_t kPqSecretKeyBytes = 2560;
inline constexpr size_t kPqSigBytes = 2420;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

Hash sha256(const uint8_t* data, size_t n);
Hash sha256(const std::vector<uint8_t>& data);
Hash sha256(std::string_view data);
Hash sha256d(const uint8_t* data, size_t n);
// SHA-256 of the 76-byte sparse-Merkle node image "TACH.node.v1" || left || right.
Hash sha256_node(const Hash& left, const Hash& right);
void ripemd160(const uint8_t* data, size_t n, uint8_t out[20]);

std::string hex_encode(const uint8_t* data, size_t n);
std::string hex_encode(const Hash& h);
std::vector<uint8_t> hex_decode(std::string_view s);
Hash parse_hash(std::string_view s);

std::string format_amount(uint64_t base);
uint64_t parse_decimal_amount(std::string_view s);

void append_u16(std::vector<uint8_t>& out, uint16_t v);
void append_u32(std::vector<uint8_t>& out, uint32_t v);
void append_u64(std::vector<uint8_t>& out, uint64_t v);
void append_str(std::vector<uint8_t>& out, std::string_view s);

class Reader {
public:
    explicit Reader(const uint8_t* data, size_t n) : data_(data), n_(n) {}
    explicit Reader(const std::vector<uint8_t>& v) : Reader(v.data(), v.size()) {}
    void expect(std::string_view magic);
    bool done() const { return i_ == n_; }
    uint8_t u8();
    uint16_t u16();
    uint32_t u32();
    uint64_t u64();
    Id20 arr20();
    Hash arr32();
    Sig arr64();
    std::string str();
    std::vector<uint8_t> bytes(size_t n);

private:
    const uint8_t* take(size_t n);
    const uint8_t* data_;
    size_t n_;
    size_t i_ = 0;
};

struct Keypair {
    std::array<uint8_t, 32> secret{};
    Pubkey public_key{};
    static Keypair generate();
    static Keypair from_secret(const std::array<uint8_t, 32>& secret);
    static Keypair from_secret_hex(std::string_view hex);
    Sig sign_hash(const Hash& hash) const;
    std::string address() const;
};

void verify_hash(const Pubkey& pub, const Hash& hash, const Sig& sig);
// Drops remembered successful verifications. The next check of a transaction
// runs Ed25519 again. Inclusion after a preconfirmation does not need this.
void clear_signature_cache();
struct PqKeypair {
    std::array<uint8_t, kPqSeedBytes> seed{};
    std::vector<uint8_t> public_key;
    std::vector<uint8_t> secret_key;
    Pubkey account_id{};
    static PqKeypair generate();
    static PqKeypair from_seed(const std::array<uint8_t, kPqSeedBytes>& seed);
    static PqKeypair from_seed_hex(std::string_view hex);
    std::vector<uint8_t> sign_hash(const Hash& hash) const;
    std::vector<uint8_t> sign_hash(const Hash& hash, std::string_view ctx) const;
    std::string address() const;
};

void verify_pq_hash(const std::vector<uint8_t>& pq_pubkey, const Hash& hash,
                    const std::vector<uint8_t>& pq_sig);
void verify_pq_hash(const std::vector<uint8_t>& pq_pubkey, const Hash& hash,
                    const std::vector<uint8_t>& pq_sig, std::string_view ctx);
bool ed25519_point_ok(const Pubkey& pub);
bool ed25519_on_curve(const Pubkey& pub);
bool is_pq_account(const Pubkey& id);
Pubkey pq_account_id(const std::vector<uint8_t>& pq_pubkey);
std::string encode_address(const Pubkey& pub);
Pubkey decode_address(std::string_view s);

std::string encode_id20(std::string_view prefix, const Id20& id);
Id20 decode_id20(std::string_view prefix, std::string_view s);
Id20 derive_id20(std::string_view domain, const uint8_t* data, size_t n);
std::string encode_vault_id(const Id20& id);
Id20 decode_vault_id(std::string_view s);
std::string encode_token_ca(const Id20& id);
Id20 decode_token_ca(std::string_view s);
std::string encode_pool_id(const Id20& id);
Id20 decode_pool_id(std::string_view s);
std::string encode_rollup_id(const Id20& id);
Id20 decode_rollup_id(std::string_view s);
uint64_t isqrt_u128(u128 x);

uint64_t now_ms();
void log_line(const char* level, const std::string& msg);

}  // namespace tachyoncoin
