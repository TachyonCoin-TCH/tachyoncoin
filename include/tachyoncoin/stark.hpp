#pragma once

#include "tachyoncoin/common.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace tachyoncoin {

// Phase 3 native hash-based zk-STARK. Goldilocks field, SHA-256 Merkle
// commitments, Fiat-Shamir, AIR, DEEP, and FRI. No trusted setup.
//
// Mainnet/testnet activation is the same fork block as Phase 2 RandomX and the
// dynamic fee market. Nodes also honor consensus.stark_activation_height.
inline constexpr uint64_t kStarkActivationHeight = 14700;
inline constexpr uint64_t kStarkNever = ~uint64_t{0};

inline constexpr uint64_t kGoldilocksModulus = 0xFFFFFFFF00000001ULL;  // 2^64 - 2^32 + 1
inline constexpr uint32_t kStarkBlowup = 8;
inline constexpr uint32_t kStarkShieldedBlowup = 16;
inline constexpr uint32_t kStarkFriQueries = 32;
inline constexpr uint32_t kStarkTraceLen = 32;
inline constexpr uint32_t kStarkShieldedTraceLen = 256;
inline constexpr uint32_t kShieldedTreeDepth = 16;
inline constexpr size_t kMaxStarkProofBytes = 768 * 1024;
inline constexpr size_t kMaxStarkDataBytes = 800 * 1024;

// Query soundness is about kStarkFriQueries * log2(blowup) bits before grinding:
// 32 * 3 = 96 bits at blowup 8, 32 * 4 = 128 bits at blowup 16. SHA-256
// commitments give 128-bit post-quantum collision resistance.
inline constexpr uint32_t kStarkSecurityBits = 96;

// STARK public-input rule versions. V1 is the pre-activation layout (truncated
// hash_to_field values). V2 binds full 256-bit hashes as four Goldilocks limbs,
// the rollup id, and this rule version next to the AIR type.
inline constexpr uint64_t kStarkPublicInputRuleV1 = 1;
inline constexpr uint64_t kStarkPublicInputRuleV2 = 2;
inline constexpr size_t kStarkMaxPublicInputs = 32;
inline constexpr size_t kRollupBatchPublicInputsV1 = 4;
inline constexpr size_t kRollupBatchPublicInputsV2 = 17;
inline constexpr size_t kRollupWithdrawPublicInputsV1 = 5;
inline constexpr size_t kRollupWithdrawPublicInputsV2 = 15;
inline constexpr size_t kShieldedSpendPublicInputsV1 = 8;
inline constexpr size_t kShieldedSpendPublicInputsV2 = 13;

enum class AirKind : uint8_t {
    Fibonacci = 1,
    RollupBatch = 2,
    RollupWithdraw = 3,
    ShieldedSpend = 4,
};

const char* air_kind_str(AirKind k);
bool is_valid_air_kind(uint8_t k);
Hash stark_vk_commitment(AirKind air);

uint64_t goldilocks_reduce(uint64_t x);
uint64_t goldilocks_add(uint64_t a, uint64_t b);
uint64_t goldilocks_sub(uint64_t a, uint64_t b);
uint64_t goldilocks_mul(uint64_t a, uint64_t b);
uint64_t goldilocks_inv(uint64_t a);
uint64_t goldilocks_pow(uint64_t a, uint64_t e);
uint64_t hash_to_field(const Hash& h);
uint64_t rescue_hash2(uint64_t a, uint64_t b);
uint64_t rescue_hash_u64s(const uint64_t* vals, size_t n);
Hash field_to_hash(uint64_t a, uint64_t b, uint64_t c, uint64_t d);
void hash_to_limbs(const Hash& h, uint64_t out[4]);
void id20_to_limbs(const Id20& id, uint64_t out[3]);
bool stark_public_inputs_are_v2(AirKind air, const std::vector<uint64_t>& pub);
std::vector<uint64_t> stark_air_constraint_inputs(AirKind air, const std::vector<uint64_t>& pub);

struct FibonacciWitness {
    uint64_t a0 = 1;
    uint64_t a1 = 1;
};

struct RollupBatchWitness {
    uint64_t old_acc = 0;
    uint64_t da_mix = 0;
    std::vector<uint64_t> steps;  // length kStarkTraceLen - 1
};

struct RollupWithdrawWitness {
    uint64_t state_acc = 0;
    uint64_t recipient_acc = 0;
    uint64_t amount = 0;
    uint64_t secret = 0;
    uint64_t nonce = 0;
};

struct ShieldedSpendWitness {
    uint64_t sk = 0;
    uint64_t amount_in = 0;
    uint64_t blinding_in = 0;
    uint64_t leaf_index = 0;
    std::vector<uint64_t> siblings;  // kShieldedTreeDepth
    uint64_t amount_out0 = 0;
    uint64_t blinding_out0 = 0;
    uint64_t owner_out0 = 0;
    uint64_t amount_out1 = 0;
    uint64_t blinding_out1 = 0;
    uint64_t owner_out1 = 0;
    uint64_t fee = 0;
    uint64_t withdraw_amount = 0;
    uint64_t receiver_field = 0;
    uint64_t domain_tag = 0;
};

struct StarkProof {
    AirKind air = AirKind::Fibonacci;
    std::vector<uint64_t> public_inputs;
    std::vector<uint8_t> bytes;
};

std::vector<uint64_t> fibonacci_public_inputs(uint64_t a0, uint64_t a1);
std::vector<uint64_t> rollup_batch_public_inputs(uint64_t old_acc, uint64_t new_acc, uint64_t da_mix,
                                                 uint64_t tx_count);
std::vector<uint64_t> rollup_withdraw_public_inputs(uint64_t state_acc, uint64_t recipient_acc, uint64_t amount,
                                                    uint64_t authority, uint64_t nullifier);
std::vector<uint64_t> shielded_spend_public_inputs(uint64_t merkle_root, uint64_t nullifier, uint64_t commit_out0,
                                                   uint64_t commit_out1, uint64_t fee, uint64_t withdraw_amount,
                                                   uint64_t receiver_field = 0, uint64_t domain_tag = 0);
std::vector<uint64_t> rollup_batch_public_inputs_v2(const Hash& old_root, const Hash& new_root, const Hash& da,
                                                    uint64_t tx_count, const Id20& rollup_id);
std::vector<uint64_t> rollup_withdraw_public_inputs_v2(const Hash& state_root, const Hash& recipient, uint64_t amount,
                                                       uint64_t authority, uint64_t nullifier, const Id20& rollup_id);
std::vector<uint64_t> shielded_spend_public_inputs_v2(uint64_t merkle_root, uint64_t nullifier, uint64_t commit_out0,
                                                      uint64_t commit_out1, uint64_t fee, uint64_t withdraw_amount,
                                                      const Hash& receiver, uint64_t domain_tag);

uint64_t shielded_domain_tag(std::string_view chain_id, bool is_unshield);
uint64_t rollup_withdraw_nullifier(uint64_t state_acc, uint64_t recipient_acc, uint64_t amount, uint64_t secret,
                                   uint64_t nonce);
uint64_t rollup_fold_batch(uint64_t old_acc, uint64_t da_mix, const std::vector<uint64_t>& steps,
                           uint64_t tx_count = 0);
uint64_t note_commitment(uint64_t owner, uint64_t amount, uint64_t blinding);
uint64_t note_nullifier(uint64_t sk, uint64_t commitment, uint64_t leaf_index);
uint64_t owner_from_sk(uint64_t sk);

StarkProof stark_prove_fibonacci(const FibonacciWitness& w);
StarkProof stark_prove_rollup_batch(const RollupBatchWitness& w, uint64_t tx_count);
StarkProof stark_prove_rollup_withdraw(const RollupWithdrawWitness& w);
StarkProof stark_prove_shielded_spend(const ShieldedSpendWitness& w, uint64_t merkle_root);
StarkProof stark_prove_rollup_batch_v2(const RollupBatchWitness& w, uint64_t tx_count, const Hash& old_root,
                                       const Hash& new_root, const Hash& da, const Id20& rollup_id);
StarkProof stark_prove_rollup_withdraw_v2(const RollupWithdrawWitness& w, const Hash& state_root, const Hash& recipient,
                                          const Id20& rollup_id);
StarkProof stark_prove_shielded_spend_v2(const ShieldedSpendWitness& w, uint64_t merkle_root, const Hash& receiver);

// Returns true only when field arithmetic, Fiat-Shamir, Merkle paths, AIR
// constraints, DEEP evaluation, and FRI folding all accept.
bool stark_verify(AirKind air, const std::vector<uint64_t>& public_inputs, const std::vector<uint8_t>& proof,
                  std::string* error = nullptr);

std::vector<uint8_t> stark_proof_to_bytes(const StarkProof& proof);
StarkProof stark_proof_from_bytes(const std::vector<uint8_t>& bytes);
// Test-only: generate a raw STARK proof from an arbitrary trace without self-verify so tests can
// verify that forged/malicious traces are rejected by stark_verify.
StarkProof testing_stark_prove_raw(AirKind air, const std::vector<uint64_t>& pub,
                                   const std::vector<std::vector<uint64_t>>& trace);

class ShieldedTree {
public:
    ShieldedTree();
    uint64_t root() const { return root_; }
    uint64_t next_index() const { return next_index_; }
    const std::vector<uint64_t>& leaves() const { return leaves_; }
    void append(uint64_t commitment);
    void restore(std::vector<uint64_t> leaves);
    std::vector<uint64_t> path(uint64_t index) const;
    static uint64_t empty_root();

private:
    void rebuild();
    std::vector<uint64_t> leaves_;
    std::vector<std::vector<uint64_t>> levels_;
    uint64_t next_index_ = 0;
    uint64_t root_ = 0;
};

}  // namespace tachyoncoin
