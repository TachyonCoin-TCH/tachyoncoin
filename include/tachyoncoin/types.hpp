#pragma once

#include "tachyoncoin/common.hpp"
#include "tachyoncoin/stark.hpp"

#include <optional>

namespace tachyoncoin {

inline constexpr uint64_t kMaxSupplyTch = 30'000'000;
inline constexpr uint64_t kMaxSupplyBase = kMaxSupplyTch * kDecimals;
inline constexpr uint64_t kHalvingInterval = 300'000;
inline constexpr uint64_t kInitialSubsidy = 5'000'000'000ULL;
inline constexpr u128 kScheduledSupplyBase = static_cast<u128>(2'999'999'996'700'000ULL);

inline constexpr uint64_t kRetargetInterval = 2016;
// Consensus hardening (security update Dec 2026).
// Mainnet activated fork1 at 6048: the live node was built with 6048 and its chain uses fork1 tx_roots
// from block 6048 on. Do not change this; any other value rejects the live chain ("tx merkle root mismatch").
inline constexpr uint64_t kFork1Height = 6048;
// Post-quantum (NIST FIPS 204 ML-DSA-44, tchq1...) consensus activation height on mainnet.
// Before this height, PQ transactions and tchq1... addresses are rejected by consensus.
inline constexpr uint64_t kPqActivationHeight = 12300;
// Native covenants, native tokens (tcht1...), and built-in constant-product DEX (tchp1...) activation height.
// Before this height, TACH.tx.v4 transactions are rejected by consensus.
inline constexpr uint64_t kDefiActivationHeight = 12300;
// Phase 2 (RandomX PoW + dynamic fee market) lives in randomx.hpp / fees.hpp.
// kRandomXActivationHeight defaults to 14700 on mainnet and testnet.
// Phase 3 (native hash-based zk-STARK verifier, rollups, shielded pool) lives in stark.hpp.
// kStarkActivationHeight defaults to 14700, the same mainnet fork block as Phase 2.
// Nodes also honor consensus.stark_activation_height.
//
// Activation height for the STARK public-input v2 rules and the non-empty
// ML-DSA-44 transaction context. Mainnet tip was 124106 at 17:03 EST on
// 2026-12-28, with recent spacing near 2.4 seconds per block. 160000 is
// about 35900 blocks ahead (~1 day). Nodes also honor
// consensus.stark_pi_mldsa_ctx_activation_height.
inline constexpr uint64_t kStarkPiMldsaCtxActivationHeight = 160000;
// FIPS 204 context string used for ML-DSA-44 transaction signatures at and
// after kStarkPiMldsaCtxActivationHeight. Empty context remains valid before
// that height so historical signatures keep verifying.
inline constexpr char kPqTxCtxV2[] = "TachyonCoin/tx/v6";
inline constexpr uint64_t kTokenCreateBurnBase = 10 * kDecimals;
inline constexpr uint64_t kDexMinLiquidity = 1000;
inline constexpr uint64_t kDexFeeBps = 30;
inline constexpr size_t kMaxMultisigSigners = 10;
inline constexpr size_t kMaxDefiDataBytes = 4096;
inline constexpr uint64_t kMaxReorgDepth = 100;     // refuse reorgs deeper than this once synced (H-3/H-4)

inline constexpr uint64_t kTargetSpacingSecs = 600;
// Genesis and blocks 1..2015 used the easier launch bits. The shipped mainnet
// config sets the retarget ceiling to 0x1e00fff0 (503382000). Built-in defaults
// match that ceiling so a node started without the template agrees with mainnet.
inline constexpr uint32_t kMainnetGenesisBits = 0x1e0ffff0;
inline constexpr uint32_t kMainnetPowLimitBits = 0x1e00fff0;
inline constexpr uint32_t kRegtestPowLimitBits = 0x207fffff;
inline constexpr size_t kHeaderLen = 184;
inline constexpr size_t kNonceOffset = 180;

struct EmissionParams {
    uint64_t max_supply = kMaxSupplyBase;
    uint64_t initial_subsidy = kInitialSubsidy;
    uint64_t halving_interval = kHalvingInterval;
    static EmissionParams production() { return {}; }
    uint64_t subsidy_at(uint64_t height) const;
    uint64_t allowed_subsidy(uint64_t height, uint64_t already_minted) const;
    uint64_t next_halving_height(uint64_t height) const;
    u128 scheduled_supply() const;
};
u128 shift_sum(uint64_t reward);
uint64_t minted_amount(uint64_t coinbase, uint64_t fees);

struct PowParams {
    uint64_t retarget_interval = kRetargetInterval;
    uint64_t target_spacing_secs = kTargetSpacingSecs;
    uint32_t pow_limit_bits = kRegtestPowLimitBits;
    uint64_t target_timespan() const { return retarget_interval * target_spacing_secs; }
};

Hash compact_to_target(uint32_t bits);
uint32_t target_to_compact(const Hash& target);
bool hash_meets_target(const Hash& hash_raw, const Hash& target);
bool header_meets(const uint8_t* header, size_t n, uint32_t bits);
uint32_t retarget_bits(uint32_t previous_bits, int64_t actual_timespan, const PowParams& params);
uint32_t scale_bits(uint32_t bits, uint64_t mul, uint64_t div, uint32_t pow_limit_bits);
Hash block_work(uint32_t bits);
Hash add_work(const Hash& a, const Hash& b);
std::optional<uint32_t> mine_nonce(uint8_t* header, size_t n, uint32_t bits);

enum class TxKind : uint8_t { Transfer = 1, Withdraw = 2, Deposit = 3, Defi = 4, Stark = 5 };
enum class StarkOp : uint8_t {
    None = 0,
    RollupRegister = 1,
    RollupBatch = 2,
    RollupDeposit = 3,
    RollupWithdraw = 4,
    Shield = 5,
    ShieldedTransfer = 6,
    Unshield = 7,
};
const char* stark_op_str(StarkOp op);
bool is_valid_stark_op(uint8_t op);
enum class DefiOp : uint8_t {
    None = 0,
    CovInheritCreate = 1,
    CovInheritPing = 2,
    CovInheritWithdraw = 3,
    CovInheritClaim = 4,
    CovClawbackCreate = 10,
    CovClawbackInitiate = 11,
    CovClawbackFinalize = 12,
    CovClawbackSweep = 13,
    CovMultisigCreate = 20,
    CovMultisigDeposit = 21,
    CovMultisigPropose = 22,
    CovMultisigApprove = 23,
    CovHtlcCreate = 30,
    CovHtlcClaim = 31,
    CovHtlcRefund = 32,
    TokenCreate = 40,
    TokenTransfer = 41,
    TokenMint = 42,
    TokenBurn = 43,
    DexCreatePool = 50,
    DexAddLiquidity = 51,
    DexRemoveLiquidity = 52,
    DexSwap = 53,
};
const char* defi_op_str(DefiOp op);
bool is_valid_defi_op(uint8_t op);
enum class SigScheme : uint8_t { Ed25519 = 0, MlDsa44 = 1 };
const char* sig_scheme_str(SigScheme s);
const char* kind_str(TxKind k);

struct Transaction {
    TxKind kind = TxKind::Transfer;
    uint8_t asset = kAssetTch;
    Pubkey sender{};
    Pubkey receiver{};
    uint64_t amount = 0;
    uint64_t fee = 0;
    uint64_t nonce = 0;
    std::string chain_id;
    std::vector<Pubkey> locks;
    std::optional<Hash> btc_txid;
    std::string btc_address;
    Sig signature{};
    SigScheme sig_scheme = SigScheme::Ed25519;
    std::vector<uint8_t> pq_pubkey;
    std::vector<uint8_t> pq_signature;
    DefiOp defi_op = DefiOp::None;
    std::vector<uint8_t> defi_data;
    StarkOp stark_op = StarkOp::None;
    std::vector<uint8_t> stark_data;

    static Transaction transfer(Pubkey sender, Pubkey receiver, uint64_t amount, uint64_t fee, uint64_t nonce,
                                std::string chain_id);
    static Transaction withdraw(Pubkey sender, uint64_t amount, uint64_t fee, uint64_t nonce, std::string chain_id,
                                std::string btc_address);
    static Transaction deposit(Pubkey federation, Pubkey receiver, uint64_t amount, uint64_t nonce, std::string chain_id,
                               Hash btc_txid);
    // Phase 1: Native Covenants (TACH.tx.v4)
    static Transaction cov_inherit_create(Pubkey owner, Pubkey beneficiary, uint64_t amount, uint64_t inactivity_blocks,
                                          uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction cov_inherit_ping(Pubkey owner, Id20 vault_id, uint64_t deposit_amount, uint64_t fee,
                                        uint64_t nonce, std::string chain_id);
    static Transaction cov_inherit_withdraw(Pubkey owner, Id20 vault_id, uint64_t amount, uint64_t fee,
                                            uint64_t nonce, std::string chain_id);
    static Transaction cov_inherit_claim(Pubkey beneficiary, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                         std::string chain_id);
    static Transaction cov_clawback_create(Pubkey owner, Pubkey recovery_address, uint64_t amount,
                                           uint64_t delay_blocks, uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction cov_clawback_initiate(Pubkey owner, Id20 vault_id, Pubkey destination, uint64_t amount,
                                             uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction cov_clawback_finalize(Pubkey caller, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                             std::string chain_id);
    static Transaction cov_clawback_sweep(Pubkey recovery_address, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                          std::string chain_id);
    static Transaction cov_multisig_create(Pubkey creator, uint64_t amount, uint8_t threshold,
                                           std::vector<Pubkey> signers, uint64_t fee, uint64_t nonce,
                                           std::string chain_id);
    static Transaction cov_multisig_deposit(Pubkey sender, Id20 vault_id, uint64_t amount, uint64_t fee,
                                            uint64_t nonce, std::string chain_id);
    static Transaction cov_multisig_propose(Pubkey signer, Id20 vault_id, Pubkey recipient, uint64_t amount,
                                            uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction cov_multisig_approve(Pubkey signer, Id20 vault_id, uint64_t proposal_id, uint64_t fee,
                                            uint64_t nonce, std::string chain_id);
    static Transaction cov_htlc_create(Pubkey sender, Pubkey recipient, uint64_t amount, Hash hashlock,
                                       uint64_t timelock_height, uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction cov_htlc_claim(Pubkey recipient, Id20 vault_id, std::vector<uint8_t> preimage, uint64_t fee,
                                      uint64_t nonce, std::string chain_id);
    static Transaction cov_htlc_refund(Pubkey sender, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                       std::string chain_id);
    // Phase 2: Native Tokens (tcht1...) & Built-in Constant-Product DEX (tchp1...)
    static Transaction token_create(Pubkey creator, std::string name, std::string symbol, uint8_t decimals,
                                    uint64_t initial_supply, uint64_t max_supply, bool mintable, uint64_t fee,
                                    uint64_t nonce, std::string chain_id);
    static Transaction token_transfer(Pubkey sender, Id20 token_ca, Pubkey recipient, uint64_t amount, uint64_t fee,
                                      uint64_t nonce, std::string chain_id);
    static Transaction token_mint(Pubkey creator, Id20 token_ca, Pubkey recipient, uint64_t amount, uint64_t fee,
                                  uint64_t nonce, std::string chain_id);
    static Transaction token_burn(Pubkey holder, Id20 token_ca, uint64_t amount, uint64_t fee, uint64_t nonce,
                                  std::string chain_id);
    static Transaction dex_create_pool(Pubkey creator, Id20 token_ca, uint64_t tch_amount, uint64_t token_amount,
                                       uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction dex_add_liquidity(Pubkey provider, Id20 token_ca, uint64_t tch_amount, uint64_t token_amount,
                                         uint64_t min_lp_shares, uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction dex_remove_liquidity(Pubkey provider, Id20 token_ca, uint64_t lp_shares, uint64_t min_tch_out,
                                            uint64_t min_token_out, uint64_t fee, uint64_t nonce, std::string chain_id);
    static Transaction dex_swap(Pubkey trader, Id20 token_ca, uint8_t direction, uint64_t amount_in,
                                uint64_t min_amount_out, uint64_t fee, uint64_t nonce, std::string chain_id);
    std::vector<Pubkey> required_locks() const;
    std::vector<uint8_t> signing_preimage() const;
    Hash hash() const;
    bool is_pq() const;
    bool is_defi() const { return kind == TxKind::Defi; }
    bool is_stark() const { return kind == TxKind::Stark; }
    static Transaction stark_tx(Pubkey sender, StarkOp op, std::vector<uint8_t> data, uint64_t fee, uint64_t nonce,
                                std::string chain_id, Pubkey receiver = {});
    void sign(const Keypair& key);
    void sign_pq(const PqKeypair& key);
    void sign_pq(const PqKeypair& key, bool domain_ctx);
    void verify_signature() const;
    void verify_signature(bool domain_ctx) const;
    std::vector<uint8_t> to_bytes() const;
    static Transaction from_bytes(const std::vector<uint8_t>& bytes);
};

struct Block {
    std::string chain_id;
    uint64_t height = 0;
    Hash parent{};
    uint64_t slot = 0;
    uint64_t timestamp_ms = 0;
    Hash state_root{};
    Hash tx_root{};
    uint32_t waves = 0;
    uint64_t coinbase = 0;
    uint32_t bits = 0;
    uint32_t nonce = 0;
    Pubkey miner{};
    std::vector<Transaction> txs;
    std::string coinbase_message;
    Sig signature{};
    // Post-DAG parents. Empty before dag_activation_height so historical hashes stay unchanged.
    std::vector<Hash> parent_hashes;

    std::vector<uint8_t> signing_preimage() const;
    Hash content_hash() const;
    std::array<uint8_t, kHeaderLen> pow_header() const;
    std::vector<uint8_t> pow_preimage() const;
    Hash hash() const;
    bool meets_pow() const;
    void sign(const Keypair& key);
    void verify_signature(const Pubkey& sequencer) const;
    std::vector<uint8_t> to_bytes() const;
    static Block from_bytes(const std::vector<uint8_t>& bytes);
};

// Merkle root of the tx hashes. If 'mutated' is given it is set when two real (not padding) siblings
// are identical at any level: that is the CVE-2012-2459 shape, where duplicating the last tx(s) of an
// odd-sized level keeps the same root. Such a block can never be valid (the repeated tx fails its
// nonce), so a mutated body is rejected without ever being remembered as "bad" (the real block has
// the same hash). The returned root is the same with or without the flag.
Hash merkle_root(const std::vector<Hash>& hashes, bool* mutated = nullptr);
// Fork1 (C-2): binds all non-PoW-committed header fields into tx_root, which is inside the
// PoW header, so post-fork blocks commit height/slot/waves/timestamp/coinbase_message in the hash.
Hash fork1_tx_root(const Block& b, const std::vector<Hash>& tx_hashes, bool* mutated = nullptr);
Hash dag_tx_root(const Block& b, const std::vector<Hash>& tx_hashes, bool* mutated = nullptr);
Hash dag_parents_commitment(const std::vector<Hash>& parents);

// The block body (txs) does not match what the header commits to. 'mutated' is true for the
// duplicate-sibling shape, false for a plain tx_root mismatch. Either way the block HASH may still
// belong to a perfectly good block, so callers must never remember the hash as invalid.
struct BlockBodyError : Error {
    BlockBodyError(const std::string& what, bool is_mutated) : Error(what), mutated(is_mutated) {}
    bool mutated;
};
// Context-free body check, run before every other block check (Bitcoin's CheckBlock merkle step):
// computes the tx hashes (returned through 'tx_hashes' when given), the mutated flag, and compares
// the root with block.tx_root using the rule for the block's height (fork1 binds header fields).
// Throws BlockBodyError. It needs no chain state, so it also runs on side-branch blocks before they
// are stored.
void check_block_body(const Block& b, uint64_t fork1_height, std::vector<Hash>* tx_hashes = nullptr,
                      uint64_t dag_activation_height = ~uint64_t{0});

struct BatchHeader {
    std::string chain_id;
    uint64_t number = 0;
    uint64_t first_height = 0;
    uint64_t last_height = 0;
    Hash prev_root{};
    Hash new_root{};
    Hash tx_root{};
    Hash da_commitment{};
    Hash batch_hash() const;
};

struct AccountSnap {
    Pubkey address{};
    uint64_t balance = 0;
    uint64_t xsat = 0;
    uint64_t nonce = 0;
};

struct DaBlob {
    std::string chain_id;
    uint64_t batch_number = 0;
    uint64_t first_height = 0;
    uint64_t last_height = 0;
    uint64_t tch_minted = 0;
    std::vector<Hash> tx_hashes;
    std::vector<AccountSnap> accounts;
    std::vector<Hash> deposits;
    std::vector<uint8_t> to_bytes() const;
    Hash commitment() const { return sha256(to_bytes()); }
};

enum class Finality { Soft, Proven, Broadcast, Anchored, Finalized };
const char* finality_str(Finality f);
Finality finality_from(std::string_view s);

struct Preconfirmation {
    Hash tx_hash{};
    Hash block_hash{};
    uint64_t block_height = 0;
    Hash state_root{};
    Sig signature{};
    static Hash message(const Hash& tx, const Hash& block, const Hash& root, uint64_t height);
    static Preconfirmation sign(const Keypair& key, Hash tx, Hash block, Hash root, uint64_t height);
    void verify(const Pubkey& sequencer) const;
};

struct Statement {
    Hash prev_root{};
    Hash new_root{};
    Hash batch_hash{};
    Hash da_commitment{};
    Hash signing_hash() const;
};

struct Proof {
    Pubkey prover_pubkey{};
    Sig signature{};
};

void prove_statement(const Keypair& key, const Statement& statement, Proof& out);
void verify_with_key(const Statement& statement, const Proof& proof, const Pubkey& expected);

}  // namespace tachyoncoin
