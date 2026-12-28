#pragma once

#include "tachyoncoin/stark.hpp"
#include "tachyoncoin/types.hpp"

#include <map>
#include <set>

namespace tachyoncoin {

inline const Pubkey kSystemDepositsKey = {0x54, 0x41, 0x43, 0x48, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                           0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
inline const Pubkey kSystemDefiKey = {0x54, 0x41, 0x43, 0x48, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                      0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
inline const Pubkey kSystemStarkKey = {0x54, 0x41, 0x43, 0x48, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                       0,    0,    0,    0,    0,    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

inline constexpr size_t kMaxMultisigProposalsPerVault = 64;
inline constexpr size_t kMaxMultisigProposalsGlobal = 1000;

enum class CovenantKind : uint8_t { Inherit = 1, Clawback = 2, Multisig = 3, Htlc = 4 };
const char* covenant_kind_str(CovenantKind k);

struct MultisigProposal {
    uint64_t id = 0;
    Pubkey recipient{};
    uint64_t amount = 0;
    std::set<Pubkey> approvals;
    bool executed = false;
};

struct Covenant {
    Id20 id{};
    CovenantKind kind = CovenantKind::Inherit;
    Pubkey owner{};
    uint64_t balance = 0;
    uint64_t created_height = 0;
    bool closed = false;

    // Inherit (Dead-Man's Switch)
    Pubkey beneficiary{};
    uint64_t inactivity_blocks = 0;
    uint64_t last_active_height = 0;

    // Clawback Security Vault
    Pubkey recovery_address{};
    uint64_t delay_blocks = 0;
    bool pending_spend = false;
    Pubkey pending_destination{};
    uint64_t pending_amount = 0;
    uint64_t pending_unlock_height = 0;

    // Native M-of-N Multisig
    uint8_t threshold = 0;
    std::vector<Pubkey> signers;
    uint64_t next_proposal_id = 1;
    std::map<uint64_t, MultisigProposal> proposals;

    // Native HTLC
    Pubkey htlc_recipient{};
    Hash hashlock{};
    uint64_t timelock_height = 0;
};

struct Token {
    Id20 ca{};
    std::string name;
    std::string symbol;
    uint8_t decimals = 8;
    Pubkey creator{};
    uint64_t total_supply = 0;
    uint64_t max_supply = 0;
    bool mintable = false;
    uint64_t created_height = 0;
};

struct DexPool {
    Id20 pool_id{};
    Id20 token_ca{};
    uint64_t tch_reserve = 0;
    uint64_t token_reserve = 0;
    uint64_t total_lp_shares = 0;
    uint64_t created_height = 0;
};

struct DexSwapQuote {
    uint64_t amount_in = 0;
    uint64_t amount_out = 0;
    uint64_t reserve_in = 0;
    uint64_t reserve_out = 0;
    uint64_t new_reserve_in = 0;
    uint64_t new_reserve_out = 0;
    uint64_t fee_bps = kDexFeeBps;
    uint64_t price_impact_bps = 0;
};

struct RollupInstance {
    Id20 id{};
    Pubkey operator_pk{};
    Hash state_root{};
    Hash vk{};
    Hash da_commitment{};
    uint64_t authority = 0;
    uint64_t escrow = 0;
    uint64_t batches = 0;
    uint64_t last_tx_count = 0;
    uint64_t created_height = 0;
};

struct Account {
    uint64_t balance = 0;
    uint64_t xsat = 0;
    uint64_t nonce = 0;
    bool empty() const { return balance == 0 && xsat == 0 && nonce == 0; }
    bool operator==(const Account& o) const { return balance == o.balance && xsat == o.xsat && nonce == o.nonce; }
};

struct MerkleProof {
    Pubkey address{};
    uint64_t balance = 0;
    uint64_t xsat = 0;
    uint64_t nonce = 0;
    Hash leaf{};
    std::array<Hash, 256> siblings{};
    Hash root{};
    bool verify() const;
};

Hash account_leaf(const Pubkey& addr, uint64_t balance, uint64_t xsat, uint64_t nonce);
Hash deposits_leaf(const std::set<Hash>& deposits, uint64_t tch_minted);
struct State;
Hash defi_leaf(const State& state);
Hash stark_leaf(const State& state);

struct State {
    std::map<Pubkey, Account> accounts;
    std::set<Hash> deposits;
    uint64_t tch_minted = 0;
    uint64_t tch_burned = 0;
    std::map<Id20, Covenant> covenants;
    std::map<Id20, Token> tokens;
    std::map<std::pair<Id20, Pubkey>, uint64_t> token_balances;
    std::map<Id20, DexPool> dex_pools;
    std::map<std::pair<Id20, Pubkey>, uint64_t> lp_balances;
    std::map<Id20, RollupInstance> rollups;
    std::set<std::pair<Id20, uint64_t>> rollup_nullifiers;
    ShieldedTree shielded_tree;
    std::set<uint64_t> shielded_roots;
    std::set<uint64_t> shielded_nullifiers;
    uint64_t shielded_escrow = 0;

    static State apply_genesis(const std::vector<std::pair<Pubkey, uint64_t>>& allocations);
    Account account(const Pubkey& addr) const;
    bool has_defi_state() const;
    bool has_stark_state() const;
    uint64_t rollup_escrow_total() const;
    uint64_t token_balance(const Id20& token_ca, const Pubkey& owner) const;
    uint64_t lp_balance(const Id20& pool_id, const Pubkey& owner) const;
    DexSwapQuote quote_dex_swap(const Id20& token_ca, uint8_t direction, uint64_t amount_in) const;
    Hash root() const;
    std::map<Pubkey, Hash> leaves() const;
    MerkleProof prove(const Pubkey& addr) const;
    std::vector<uint8_t> to_bytes() const;
    static State from_bytes(const std::vector<uint8_t>& bytes);

private:
    // Leaf hashes are the whole input to the root. A second root() on the same
    // accounts, deposits, and minted supply returns this instead of walking.
    mutable bool root_memo_ok_ = false;
    mutable Hash root_memo_{};
    mutable std::map<Pubkey, Hash> root_leaves_;
};

struct BatchPolicy {
    uint64_t max_blocks = 30;
    uint64_t max_txs = 4096;
    uint64_t max_interval_ms = 60000;
};
bool should_seal(uint64_t blocks, uint64_t txs, uint64_t elapsed_ms, const BatchPolicy& policy);

void static_check(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation, bool pq_active = true, bool defi_active = true, bool stark_active = true, bool rules_v3 = false);
// Same structural checks as static_check, without signature verification.
// Mempool admission runs this before the expensive signature and STARK proof checks.
void static_check_cheap(const Transaction& tx, const std::string& chain_id, uint64_t min_fee, const Pubkey& federation, bool pq_active = true, bool defi_active = true, bool stark_active = true);
// TCH / xSAT the sender must cover if this transaction is applied. Used only by mempool admission.
uint64_t tx_tch_debit(const Transaction& tx);
uint64_t tx_xsat_debit(const Transaction& tx);
// True for stark ops whose payload carries a STARK proof that admission verifies.
bool stark_op_carries_proof(StarkOp op);
// Cheap structural STARK checks for mempool admission: payload shape, proof size
// against the mempool cap, deserialize, AIR kind, and public-input binding.
// Does not run FRI. Admission only; consensus apply is unchanged.
void admission_check_stark_structure(const Transaction& tx, bool rules_v3 = false,
                                     size_t max_proof_bytes = kMaxStarkProofBytes);
// Fully verify a v5 STARK proof (and reject a malformed stark payload). Admission only;
// block execution still verifies proofs in apply. Does not change consensus validity.
void admission_verify_stark_proof(const Transaction& tx, bool rules_v3 = false,
                                  size_t max_proof_bytes = kMaxStarkProofBytes);

struct Schedule {
    std::vector<std::vector<Transaction>> waves;
    std::vector<std::pair<Transaction, std::string>> rejected;
    std::vector<Transaction> deferred;
};
Schedule schedule(const State& state, std::vector<Transaction> txs, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active = true, bool defi_active = true, bool stark_active = true,
                  bool rules_v3 = false);

struct ExecResult {
    State state;
    uint32_t waves = 0;
};
ExecResult execute(const State& state, const std::vector<Transaction>& txs, const std::string& chain_id,
                   uint64_t min_fee, const Pubkey& federation, bool pq_active = true, bool defi_active = true,
                   uint64_t block_height = 0, bool stark_active = true, bool rules_v3 = false);
// Apply `txs` one at a time, in the order given. Used to check that the
// parallel wave executor reaches the same state.
ExecResult execute_sequential(const State& state, const std::vector<Transaction>& txs, const std::string& chain_id,
                              uint64_t min_fee, const Pubkey& federation, bool pq_active = true,
                              bool defi_active = true, uint64_t block_height = 0, bool stark_active = true,
                              bool rules_v3 = false);

State apply_coinbase(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t height,
                     const EmissionParams& emission);
State apply_coinbase_subsidy(State state, const Pubkey& miner, uint64_t coinbase, uint64_t fees, uint64_t subsidy,
                             uint64_t max_supply);
uint64_t subsidy_coinbase(const State& state, uint64_t fees, uint64_t height, const EmissionParams& emission);
// Apply one transaction; returns false and leaves state unchanged on conflict.
bool try_apply_tx(State& state, const Transaction& tx, const std::string& chain_id, uint64_t min_fee,
                  const Pubkey& federation, bool pq_active, bool defi_active, uint64_t block_height, bool stark_active,
                  bool rules_v3 = false);

struct PreparedBlock {
    std::vector<Transaction> txs;
    State state;
    uint32_t waves = 0;
    std::vector<std::pair<Hash, std::string>> rejected;
    std::vector<Transaction> deferred;
};
PreparedBlock prepare_block(const State& state, std::vector<Transaction> pool, const std::string& chain_id,
                            uint64_t min_fee, const Pubkey& federation, size_t max_txs, bool pq_active = true,
                            bool defi_active = true, uint64_t block_height = 0, uint64_t max_weight = 0,
                            bool fee_rate_order = false, bool stark_active = true, bool rules_v3 = false);

}  // namespace tachyoncoin
