#include "tachyoncoin/types.hpp"
#include "tachyoncoin/dag.hpp"

#include <algorithm>
#include <cstring>

namespace tachyoncoin {
namespace {

void sort_unique(std::vector<Pubkey>& locks) {
    std::sort(locks.begin(), locks.end());
    locks.erase(std::unique(locks.begin(), locks.end()), locks.end());
}

}  // namespace

const char* sig_scheme_str(SigScheme s) {
    switch (s) {
        case SigScheme::Ed25519:
            return "ed25519";
        case SigScheme::MlDsa44:
            return "ml-dsa-44";
    }
    return "unknown";
}

const char* kind_str(TxKind k) {
    switch (k) {
        case TxKind::Transfer:
            return "transfer";
        case TxKind::Withdraw:
            return "withdraw";
        case TxKind::Deposit:
            return "deposit";
        case TxKind::Defi:
            return "defi";
        case TxKind::Stark:
            return "stark";
    }
    return "unknown";
}

const char* stark_op_str(StarkOp op) {
    switch (op) {
        case StarkOp::None: return "none";
        case StarkOp::RollupRegister: return "rollup_register";
        case StarkOp::RollupBatch: return "rollup_batch";
        case StarkOp::RollupDeposit: return "rollup_deposit";
        case StarkOp::RollupWithdraw: return "rollup_withdraw";
        case StarkOp::Shield: return "shield";
        case StarkOp::ShieldedTransfer: return "shielded_transfer";
        case StarkOp::Unshield: return "unshield";
    }
    return "unknown";
}

bool is_valid_stark_op(uint8_t op) {
    return op >= 1 && op <= 7;
}

const char* defi_op_str(DefiOp op) {
    switch (op) {
        case DefiOp::None: return "none";
        case DefiOp::CovInheritCreate: return "cov_inherit_create";
        case DefiOp::CovInheritPing: return "cov_inherit_ping";
        case DefiOp::CovInheritWithdraw: return "cov_inherit_withdraw";
        case DefiOp::CovInheritClaim: return "cov_inherit_claim";
        case DefiOp::CovClawbackCreate: return "cov_clawback_create";
        case DefiOp::CovClawbackInitiate: return "cov_clawback_initiate";
        case DefiOp::CovClawbackFinalize: return "cov_clawback_finalize";
        case DefiOp::CovClawbackSweep: return "cov_clawback_sweep";
        case DefiOp::CovMultisigCreate: return "cov_multisig_create";
        case DefiOp::CovMultisigDeposit: return "cov_multisig_deposit";
        case DefiOp::CovMultisigPropose: return "cov_multisig_propose";
        case DefiOp::CovMultisigApprove: return "cov_multisig_approve";
        case DefiOp::CovHtlcCreate: return "cov_htlc_create";
        case DefiOp::CovHtlcClaim: return "cov_htlc_claim";
        case DefiOp::CovHtlcRefund: return "cov_htlc_refund";
        case DefiOp::TokenCreate: return "token_create";
        case DefiOp::TokenTransfer: return "token_transfer";
        case DefiOp::TokenMint: return "token_mint";
        case DefiOp::TokenBurn: return "token_burn";
        case DefiOp::DexCreatePool: return "dex_create_pool";
        case DefiOp::DexAddLiquidity: return "dex_add_liquidity";
        case DefiOp::DexRemoveLiquidity: return "dex_remove_liquidity";
        case DefiOp::DexSwap: return "dex_swap";
    }
    return "unknown";
}

bool is_valid_defi_op(uint8_t op) {
    switch (static_cast<DefiOp>(op)) {
        case DefiOp::CovInheritCreate:
        case DefiOp::CovInheritPing:
        case DefiOp::CovInheritWithdraw:
        case DefiOp::CovInheritClaim:
        case DefiOp::CovClawbackCreate:
        case DefiOp::CovClawbackInitiate:
        case DefiOp::CovClawbackFinalize:
        case DefiOp::CovClawbackSweep:
        case DefiOp::CovMultisigCreate:
        case DefiOp::CovMultisigDeposit:
        case DefiOp::CovMultisigPropose:
        case DefiOp::CovMultisigApprove:
        case DefiOp::CovHtlcCreate:
        case DefiOp::CovHtlcClaim:
        case DefiOp::CovHtlcRefund:
        case DefiOp::TokenCreate:
        case DefiOp::TokenTransfer:
        case DefiOp::TokenMint:
        case DefiOp::TokenBurn:
        case DefiOp::DexCreatePool:
        case DefiOp::DexAddLiquidity:
        case DefiOp::DexRemoveLiquidity:
        case DefiOp::DexSwap:
            return true;
        default:
            return false;
    }
}

Transaction Transaction::transfer(Pubkey sender, Pubkey receiver, uint64_t amount, uint64_t fee, uint64_t nonce,
                                  std::string chain_id) {
    Transaction tx;
    tx.kind = TxKind::Transfer;
    tx.asset = kAssetTch;
    tx.sender = sender;
    tx.receiver = receiver;
    tx.amount = amount;
    tx.fee = fee;
    tx.nonce = nonce;
    tx.chain_id = std::move(chain_id);
    tx.locks = {sender, receiver};
    sort_unique(tx.locks);
    return tx;
}
Transaction Transaction::withdraw(Pubkey sender, uint64_t amount, uint64_t fee, uint64_t nonce, std::string chain_id,
                                  std::string btc_address) {
    Transaction tx;
    tx.kind = TxKind::Withdraw;
    tx.asset = kAssetXsat;
    tx.sender = sender;
    tx.receiver = sender;
    tx.amount = amount;
    tx.fee = fee;
    tx.nonce = nonce;
    tx.chain_id = std::move(chain_id);
    tx.locks = {sender};
    tx.btc_address = std::move(btc_address);
    return tx;
}
Transaction Transaction::deposit(Pubkey federation, Pubkey receiver, uint64_t amount, uint64_t nonce,
                                 std::string chain_id, Hash btc_txid) {
    Transaction tx;
    tx.kind = TxKind::Deposit;
    tx.asset = kAssetXsat;
    tx.sender = federation;
    tx.receiver = receiver;
    tx.amount = amount;
    tx.fee = 0;
    tx.nonce = nonce;
    tx.chain_id = std::move(chain_id);
    tx.locks = {federation, receiver};
    sort_unique(tx.locks);
    tx.btc_txid = btc_txid;
    return tx;
}
namespace {
Transaction make_defi_tx(Pubkey sender, DefiOp op, std::vector<uint8_t> data, uint64_t fee, uint64_t nonce,
                         std::string chain_id) {
    Transaction tx;
    tx.kind = TxKind::Defi;
    tx.asset = kAssetTch;
    tx.sender = sender;
    tx.receiver = sender;
    tx.amount = 0;
    tx.fee = fee;
    tx.nonce = nonce;
    tx.chain_id = std::move(chain_id);
    tx.locks = {sender};
    tx.defi_op = op;
    tx.defi_data = std::move(data);
    return tx;
}
void append_id20(std::vector<uint8_t>& out, const Id20& id) {
    out.insert(out.end(), id.begin(), id.end());
}
void append_pk(std::vector<uint8_t>& out, const Pubkey& pk) {
    out.insert(out.end(), pk.begin(), pk.end());
}
}  // namespace

Transaction Transaction::cov_inherit_create(Pubkey owner, Pubkey beneficiary, uint64_t amount,
                                            uint64_t inactivity_blocks, uint64_t fee, uint64_t nonce,
                                            std::string chain_id) {
    std::vector<uint8_t> d;
    append_pk(d, beneficiary);
    append_u64(d, amount);
    append_u64(d, inactivity_blocks);
    return make_defi_tx(owner, DefiOp::CovInheritCreate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_inherit_ping(Pubkey owner, Id20 vault_id, uint64_t deposit_amount, uint64_t fee,
                                          uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_u64(d, deposit_amount);
    return make_defi_tx(owner, DefiOp::CovInheritPing, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_inherit_withdraw(Pubkey owner, Id20 vault_id, uint64_t amount, uint64_t fee,
                                              uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_u64(d, amount);
    return make_defi_tx(owner, DefiOp::CovInheritWithdraw, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_inherit_claim(Pubkey beneficiary, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                           std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    return make_defi_tx(beneficiary, DefiOp::CovInheritClaim, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_clawback_create(Pubkey owner, Pubkey recovery_address, uint64_t amount,
                                             uint64_t delay_blocks, uint64_t fee, uint64_t nonce,
                                             std::string chain_id) {
    std::vector<uint8_t> d;
    append_pk(d, recovery_address);
    append_u64(d, amount);
    append_u64(d, delay_blocks);
    return make_defi_tx(owner, DefiOp::CovClawbackCreate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_clawback_initiate(Pubkey owner, Id20 vault_id, Pubkey destination, uint64_t amount,
                                               uint64_t fee, uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_pk(d, destination);
    append_u64(d, amount);
    return make_defi_tx(owner, DefiOp::CovClawbackInitiate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_clawback_finalize(Pubkey caller, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                               std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    return make_defi_tx(caller, DefiOp::CovClawbackFinalize, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_clawback_sweep(Pubkey recovery_address, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                            std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    return make_defi_tx(recovery_address, DefiOp::CovClawbackSweep, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_multisig_create(Pubkey creator, uint64_t amount, uint8_t threshold,
                                             std::vector<Pubkey> signers, uint64_t fee, uint64_t nonce,
                                             std::string chain_id) {
    std::vector<uint8_t> d;
    append_u64(d, amount);
    d.push_back(threshold);
    d.push_back(static_cast<uint8_t>(signers.size()));
    for (const auto& s : signers) append_pk(d, s);
    return make_defi_tx(creator, DefiOp::CovMultisigCreate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_multisig_deposit(Pubkey sender, Id20 vault_id, uint64_t amount, uint64_t fee,
                                              uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_u64(d, amount);
    return make_defi_tx(sender, DefiOp::CovMultisigDeposit, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_multisig_propose(Pubkey signer, Id20 vault_id, Pubkey recipient, uint64_t amount,
                                              uint64_t fee, uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_pk(d, recipient);
    append_u64(d, amount);
    return make_defi_tx(signer, DefiOp::CovMultisigPropose, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_multisig_approve(Pubkey signer, Id20 vault_id, uint64_t proposal_id, uint64_t fee,
                                              uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_u64(d, proposal_id);
    return make_defi_tx(signer, DefiOp::CovMultisigApprove, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_htlc_create(Pubkey sender, Pubkey recipient, uint64_t amount, Hash hashlock,
                                         uint64_t timelock_height, uint64_t fee, uint64_t nonce,
                                         std::string chain_id) {
    std::vector<uint8_t> d;
    append_pk(d, recipient);
    append_u64(d, amount);
    d.insert(d.end(), hashlock.begin(), hashlock.end());
    append_u64(d, timelock_height);
    return make_defi_tx(sender, DefiOp::CovHtlcCreate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_htlc_claim(Pubkey recipient, Id20 vault_id, std::vector<uint8_t> preimage, uint64_t fee,
                                        uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    append_u16(d, static_cast<uint16_t>(preimage.size()));
    d.insert(d.end(), preimage.begin(), preimage.end());
    return make_defi_tx(recipient, DefiOp::CovHtlcClaim, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::cov_htlc_refund(Pubkey sender, Id20 vault_id, uint64_t fee, uint64_t nonce,
                                         std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, vault_id);
    return make_defi_tx(sender, DefiOp::CovHtlcRefund, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::token_create(Pubkey creator, std::string name, std::string symbol, uint8_t decimals,
                                      uint64_t initial_supply, uint64_t max_supply, bool mintable, uint64_t fee,
                                      uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_str(d, name);
    append_str(d, symbol);
    d.push_back(decimals);
    append_u64(d, initial_supply);
    append_u64(d, max_supply);
    d.push_back(mintable ? 1 : 0);
    return make_defi_tx(creator, DefiOp::TokenCreate, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::token_transfer(Pubkey sender, Id20 token_ca, Pubkey recipient, uint64_t amount, uint64_t fee,
                                        uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_pk(d, recipient);
    append_u64(d, amount);
    return make_defi_tx(sender, DefiOp::TokenTransfer, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::token_mint(Pubkey creator, Id20 token_ca, Pubkey recipient, uint64_t amount, uint64_t fee,
                                    uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_pk(d, recipient);
    append_u64(d, amount);
    return make_defi_tx(creator, DefiOp::TokenMint, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::token_burn(Pubkey holder, Id20 token_ca, uint64_t amount, uint64_t fee, uint64_t nonce,
                                    std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_u64(d, amount);
    return make_defi_tx(holder, DefiOp::TokenBurn, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::dex_create_pool(Pubkey creator, Id20 token_ca, uint64_t tch_amount, uint64_t token_amount,
                                         uint64_t fee, uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_u64(d, tch_amount);
    append_u64(d, token_amount);
    return make_defi_tx(creator, DefiOp::DexCreatePool, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::dex_add_liquidity(Pubkey provider, Id20 token_ca, uint64_t tch_amount, uint64_t token_amount,
                                           uint64_t min_lp_shares, uint64_t fee, uint64_t nonce,
                                           std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_u64(d, tch_amount);
    append_u64(d, token_amount);
    append_u64(d, min_lp_shares);
    return make_defi_tx(provider, DefiOp::DexAddLiquidity, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::dex_remove_liquidity(Pubkey provider, Id20 token_ca, uint64_t lp_shares, uint64_t min_tch_out,
                                              uint64_t min_token_out, uint64_t fee, uint64_t nonce,
                                              std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    append_u64(d, lp_shares);
    append_u64(d, min_tch_out);
    append_u64(d, min_token_out);
    return make_defi_tx(provider, DefiOp::DexRemoveLiquidity, std::move(d), fee, nonce, std::move(chain_id));
}
Transaction Transaction::dex_swap(Pubkey trader, Id20 token_ca, uint8_t direction, uint64_t amount_in,
                                  uint64_t min_amount_out, uint64_t fee, uint64_t nonce, std::string chain_id) {
    std::vector<uint8_t> d;
    append_id20(d, token_ca);
    d.push_back(direction);
    append_u64(d, amount_in);
    append_u64(d, min_amount_out);
    return make_defi_tx(trader, DefiOp::DexSwap, std::move(d), fee, nonce, std::move(chain_id));
}

Transaction Transaction::stark_tx(Pubkey sender, StarkOp op, std::vector<uint8_t> data, uint64_t fee, uint64_t nonce,
                                 std::string chain_id, Pubkey receiver) {
    Transaction tx;
    tx.kind = TxKind::Stark;
    tx.asset = kAssetTch;
    tx.sender = sender;
    tx.receiver = receiver == Pubkey{} ? sender : receiver;
    tx.fee = fee;
    tx.nonce = nonce;
    tx.chain_id = std::move(chain_id);
    tx.stark_op = op;
    tx.stark_data = std::move(data);
    tx.locks = {sender};
    if (tx.receiver != sender) tx.locks.push_back(tx.receiver);
    sort_unique(tx.locks);
    return tx;
}

std::vector<Pubkey> Transaction::required_locks() const {
    if (kind == TxKind::Withdraw || kind == TxKind::Defi) return {sender};
    if (kind == TxKind::Stark) {
        if (receiver != sender) {
            std::vector<Pubkey> v{sender, receiver};
            sort_unique(v);
            return v;
        }
        return {sender};
    }
    std::vector<Pubkey> v{sender, receiver};
    sort_unique(v);
    return v;
}
bool Transaction::is_pq() const {
    if (sig_scheme == SigScheme::MlDsa44 || is_pq_account(sender) || is_pq_account(receiver)) return true;
    if (kind == TxKind::Defi) {
        try {
            Reader r(defi_data);
            switch (defi_op) {
                case DefiOp::CovInheritCreate:
                case DefiOp::CovClawbackCreate:
                case DefiOp::CovHtlcCreate:
                    return is_pq_account(r.arr32());
                case DefiOp::CovClawbackInitiate:
                case DefiOp::CovMultisigPropose:
                case DefiOp::TokenTransfer:
                case DefiOp::TokenMint:
                    r.arr20();
                    return is_pq_account(r.arr32());
                case DefiOp::CovMultisigCreate: {
                    r.u64();
                    r.u8();
                    uint8_t n = r.u8();
                    for (uint8_t i = 0; i < n; ++i) {
                        if (is_pq_account(r.arr32())) return true;
                    }
                    return false;
                }
                default:
                    return false;
            }
        } catch (...) {
            return false;
        }
    }
    return false;
}

std::vector<uint8_t> Transaction::signing_preimage() const {
    if (kind == TxKind::Stark) {
        std::vector<uint8_t> out;
        out.reserve(96 + chain_id.size() + locks.size() * 32 + stark_data.size());
        out.insert(out.end(), {'T', 'A', 'C', 'H', '.', 't', 'x', '.', 'v', '5'});
        out.push_back(static_cast<uint8_t>(sig_scheme));
        append_str(out, chain_id);
        out.push_back(static_cast<uint8_t>(kind));
        out.insert(out.end(), sender.begin(), sender.end());
        out.insert(out.end(), receiver.begin(), receiver.end());
        append_u64(out, fee);
        append_u64(out, nonce);
        append_u16(out, static_cast<uint16_t>(locks.size()));
        for (const auto& lock : locks) out.insert(out.end(), lock.begin(), lock.end());
        out.push_back(static_cast<uint8_t>(stark_op));
        append_u32(out, static_cast<uint32_t>(stark_data.size()));
        out.insert(out.end(), stark_data.begin(), stark_data.end());
        return out;
    }
    if (kind == TxKind::Defi) {
        std::vector<uint8_t> out;
        out.reserve(96 + chain_id.size() + locks.size() * 32 + defi_data.size());
        out.insert(out.end(), {'T', 'A', 'C', 'H', '.', 't', 'x', '.', 'v', '4'});
        out.push_back(static_cast<uint8_t>(sig_scheme));
        append_str(out, chain_id);
        out.push_back(static_cast<uint8_t>(kind));
        out.insert(out.end(), sender.begin(), sender.end());
        append_u64(out, fee);
        append_u64(out, nonce);
        append_u16(out, static_cast<uint16_t>(locks.size()));
        for (const auto& lock : locks) out.insert(out.end(), lock.begin(), lock.end());
        out.push_back(static_cast<uint8_t>(defi_op));
        append_u16(out, static_cast<uint16_t>(defi_data.size()));
        out.insert(out.end(), defi_data.begin(), defi_data.end());
        return out;
    }
    std::vector<uint8_t> out;
    out.reserve(194 + chain_id.size() + btc_address.size() + locks.size() * 32);
    if (sig_scheme == SigScheme::MlDsa44) {
        out.insert(out.end(), {'T', 'A', 'C', 'H', '.', 't', 'x', '.', 'v', '3'});
        out.push_back(static_cast<uint8_t>(sig_scheme));
    } else {
        out.insert(out.end(), {'T', 'A', 'C', 'H', '.', 't', 'x', '.', 'v', '2'});
    }
    append_str(out, chain_id);
    out.push_back(static_cast<uint8_t>(kind));
    out.push_back(asset);
    out.insert(out.end(), sender.begin(), sender.end());
    out.insert(out.end(), receiver.begin(), receiver.end());
    append_u64(out, amount);
    append_u64(out, fee);
    append_u64(out, nonce);
    append_u16(out, static_cast<uint16_t>(locks.size()));
    for (const auto& lock : locks) out.insert(out.end(), lock.begin(), lock.end());
    if (btc_txid) {
        out.push_back(1);
        out.insert(out.end(), btc_txid->begin(), btc_txid->end());
    } else {
        out.push_back(0);
    }
    append_str(out, btc_address);
    return out;
}
Hash Transaction::hash() const { return sha256(signing_preimage()); }
void Transaction::sign(const Keypair& key) {
    if (key.public_key != sender) throw Error("signer must be the sender");
    sig_scheme = SigScheme::Ed25519;
    pq_pubkey.clear();
    pq_signature.clear();
    signature = key.sign_hash(hash());
}
void Transaction::sign_pq(const PqKeypair& key) { sign_pq(key, false); }
void Transaction::sign_pq(const PqKeypair& key, bool domain_ctx) {
    if (key.account_id != sender) throw Error("signer must be the sender");
    sig_scheme = SigScheme::MlDsa44;
    signature = {};
    pq_pubkey = key.public_key;
    pq_signature = domain_ctx ? key.sign_hash(hash(), kPqTxCtxV2) : key.sign_hash(hash());
}
void Transaction::verify_signature() const { verify_signature(false); }
void Transaction::verify_signature(bool domain_ctx) const {
    if (sig_scheme == SigScheme::MlDsa44) {
        if (pq_pubkey.size() != kPqPubkeyBytes || pq_signature.size() != kPqSigBytes) {
            throw Error("bad signature");
        }
        if (pq_account_id(pq_pubkey) != sender) {
            throw Error("bad signature");
        }
        if (domain_ctx) verify_pq_hash(pq_pubkey, hash(), pq_signature, kPqTxCtxV2);
        else verify_pq_hash(pq_pubkey, hash(), pq_signature);
        return;
    }
    if (!ed25519_point_ok(sender)) throw Error("bad signature");
    verify_hash(sender, hash(), signature);
}
std::vector<uint8_t> Transaction::to_bytes() const {
    auto out = signing_preimage();
    if (sig_scheme == SigScheme::MlDsa44) {
        if (pq_pubkey.size() != kPqPubkeyBytes || pq_signature.size() != kPqSigBytes) {
            throw Error("malformed pq transaction witness");
        }
        append_u16(out, static_cast<uint16_t>(pq_pubkey.size()));
        out.insert(out.end(), pq_pubkey.begin(), pq_pubkey.end());
        append_u16(out, static_cast<uint16_t>(pq_signature.size()));
        out.insert(out.end(), pq_signature.begin(), pq_signature.end());
    } else {
        out.insert(out.end(), signature.begin(), signature.end());
    }
    return out;
}
Transaction Transaction::from_bytes(const std::vector<uint8_t>& bytes) {
    if (bytes.size() >= 10 && std::memcmp(bytes.data(), "TACH.tx.v5", 10) == 0) {
        Reader r(bytes);
        r.expect("TACH.tx.v5");
        Transaction tx;
        uint8_t scheme = r.u8();
        if (scheme == static_cast<uint8_t>(SigScheme::Ed25519)) tx.sig_scheme = SigScheme::Ed25519;
        else if (scheme == static_cast<uint8_t>(SigScheme::MlDsa44)) tx.sig_scheme = SigScheme::MlDsa44;
        else throw Error("malformed bytes: unsupported sig scheme");
        tx.chain_id = r.str();
        uint8_t kind = r.u8();
        if (kind != static_cast<uint8_t>(TxKind::Stark)) throw Error("malformed bytes: v5 tx kind");
        tx.kind = TxKind::Stark;
        tx.asset = kAssetTch;
        tx.sender = r.arr32();
        tx.receiver = r.arr32();
        tx.fee = r.u64();
        tx.nonce = r.u64();
        auto nlocks = r.u16();
        if (nlocks > 16) throw Error("malformed bytes: too many locks");
        for (int i = 0; i < nlocks; ++i) tx.locks.push_back(r.arr32());
        uint8_t op = r.u8();
        if (!is_valid_stark_op(op)) throw Error("malformed bytes: unknown stark op");
        tx.stark_op = static_cast<StarkOp>(op);
        uint32_t dlen = r.u32();
        if (dlen > kMaxStarkDataBytes) throw Error("malformed bytes: stark payload too large");
        tx.stark_data = r.bytes(dlen);
        if (tx.sig_scheme == SigScheme::MlDsa44) {
            uint16_t pk_len = r.u16();
            if (pk_len != kPqPubkeyBytes) throw Error("malformed bytes: pq pubkey length");
            tx.pq_pubkey = r.bytes(pk_len);
            uint16_t sig_len = r.u16();
            if (sig_len != kPqSigBytes) throw Error("malformed bytes: pq sig length");
            tx.pq_signature = r.bytes(sig_len);
        } else {
            tx.signature = r.arr64();
        }
        if (!r.done()) throw Error("malformed bytes: trailing tx bytes");
        return tx;
    }
    if (bytes.size() >= 10 && std::memcmp(bytes.data(), "TACH.tx.v4", 10) == 0) {
        Reader r(bytes);
        r.expect("TACH.tx.v4");
        Transaction tx;
        uint8_t scheme = r.u8();
        if (scheme == static_cast<uint8_t>(SigScheme::Ed25519)) {
            tx.sig_scheme = SigScheme::Ed25519;
        } else if (scheme == static_cast<uint8_t>(SigScheme::MlDsa44)) {
            tx.sig_scheme = SigScheme::MlDsa44;
        } else {
            throw Error("malformed bytes: unsupported sig scheme");
        }
        tx.chain_id = r.str();
        uint8_t kind = r.u8();
        if (kind != static_cast<uint8_t>(TxKind::Defi)) throw Error("malformed bytes: v4 tx kind");
        tx.kind = TxKind::Defi;
        tx.asset = kAssetTch;
        tx.sender = r.arr32();
        tx.receiver = tx.sender;
        tx.fee = r.u64();
        tx.nonce = r.u64();
        auto nlocks = r.u16();
        if (nlocks > 16) throw Error("malformed bytes: too many locks");
        for (int i = 0; i < nlocks; ++i) tx.locks.push_back(r.arr32());
        uint8_t op = r.u8();
        if (!is_valid_defi_op(op)) throw Error("malformed bytes: unknown defi op");
        tx.defi_op = static_cast<DefiOp>(op);
        uint16_t dlen = r.u16();
        if (dlen > kMaxDefiDataBytes) throw Error("malformed bytes: defi payload too large");
        tx.defi_data = r.bytes(dlen);
        if (tx.sig_scheme == SigScheme::MlDsa44) {
            uint16_t pk_len = r.u16();
            if (pk_len != kPqPubkeyBytes) throw Error("malformed bytes: pq pubkey length");
            tx.pq_pubkey = r.bytes(pk_len);
            uint16_t sig_len = r.u16();
            if (sig_len != kPqSigBytes) throw Error("malformed bytes: pq sig length");
            tx.pq_signature = r.bytes(sig_len);
        } else {
            tx.signature = r.arr64();
        }
        if (!r.done()) throw Error("malformed bytes: trailing tx bytes");
        return tx;
    }
    bool v3 = bytes.size() >= 10 && std::memcmp(bytes.data(), "TACH.tx.v3", 10) == 0;
    Reader r(bytes);
    r.expect(v3 ? "TACH.tx.v3" : "TACH.tx.v2");
    Transaction tx;
    if (v3) {
        uint8_t scheme = r.u8();
        if (scheme != static_cast<uint8_t>(SigScheme::MlDsa44)) {
            throw Error("malformed bytes: unsupported sig scheme");
        }
        tx.sig_scheme = SigScheme::MlDsa44;
    }
    tx.chain_id = r.str();
    uint8_t kind = r.u8();
    if (kind < 1 || kind > 3) throw Error("malformed bytes: tx kind");
    tx.kind = static_cast<TxKind>(kind);
    tx.asset = r.u8();
    if (tx.asset != kAssetTch && tx.asset != kAssetXsat) throw Error("malformed bytes: asset");
    tx.sender = r.arr32();
    tx.receiver = r.arr32();
    tx.amount = r.u64();
    tx.fee = r.u64();
    tx.nonce = r.u64();
    auto nlocks = r.u16();
    if (nlocks > 8) throw Error("malformed bytes: too many locks");
    for (int i = 0; i < nlocks; ++i) tx.locks.push_back(r.arr32());
    auto flag = r.u8();
    if (flag == 1) tx.btc_txid = r.arr32();
    else if (flag != 0) throw Error("malformed bytes: txid flag");
    tx.btc_address = r.str();
    if (v3) {
        uint16_t pk_len = r.u16();
        if (pk_len != kPqPubkeyBytes) throw Error("malformed bytes: pq pubkey length");
        tx.pq_pubkey = r.bytes(pk_len);
        uint16_t sig_len = r.u16();
        if (sig_len != kPqSigBytes) throw Error("malformed bytes: pq sig length");
        tx.pq_signature = r.bytes(sig_len);
    } else {
        tx.signature = r.arr64();
    }
    if (!r.done()) throw Error("malformed bytes: trailing tx bytes");
    return tx;
}

std::vector<uint8_t> Block::signing_preimage() const {
    const bool dag = !parent_hashes.empty();
    const char* magic = dag ? "TACH.block.v4" : (coinbase_message.empty() ? "TACH.block.v2" : "TACH.block.v3");
    std::vector<uint8_t> out(magic, magic + 13);
    append_str(out, chain_id);
    append_u64(out, height);
    out.insert(out.end(), parent.begin(), parent.end());
    append_u64(out, slot);
    append_u64(out, timestamp_ms);
    out.insert(out.end(), state_root.begin(), state_root.end());
    out.insert(out.end(), tx_root.begin(), tx_root.end());
    append_u32(out, waves);
    append_u64(out, coinbase);
    append_u32(out, bits);
    append_u32(out, nonce);
    out.insert(out.end(), miner.begin(), miner.end());
    append_u32(out, static_cast<uint32_t>(txs.size()));
    for (const auto& tx : txs) {
        auto raw = tx.to_bytes();
        append_u32(out, static_cast<uint32_t>(raw.size()));
        out.insert(out.end(), raw.begin(), raw.end());
    }
    if (dag || !coinbase_message.empty()) append_str(out, coinbase_message);
    if (dag) {
        if (parent_hashes.size() > 10) throw Error("too many DAG parents");
        append_u32(out, static_cast<uint32_t>(parent_hashes.size()));
        for (const auto& p : parent_hashes) out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}
Hash Block::content_hash() const { return sha256(signing_preimage()); }
std::array<uint8_t, kHeaderLen> Block::pow_header() const {
    std::array<uint8_t, kHeaderLen> out{};
    auto put32 = [&](size_t at, uint32_t v) {
        out[at] = static_cast<uint8_t>(v);
        out[at + 1] = static_cast<uint8_t>(v >> 8);
        out[at + 2] = static_cast<uint8_t>(v >> 16);
        out[at + 3] = static_cast<uint8_t>(v >> 24);
    };
    auto put64 = [&](size_t at, uint64_t v) {
        for (int i = 0; i < 8; ++i) out[at + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    put32(0, 1);
    Hash chain = sha256(chain_id);
    std::memcpy(out.data() + 4, chain.data(), 32);
    std::memcpy(out.data() + 36, parent.data(), 32);
    std::memcpy(out.data() + 68, tx_root.data(), 32);
    std::memcpy(out.data() + 100, state_root.data(), 32);
    std::memcpy(out.data() + 132, miner.data(), 32);
    put64(164, coinbase);
    put32(172, static_cast<uint32_t>(timestamp_ms / 1000));
    put32(176, bits);
    put32(180, nonce);
    return out;
}
std::vector<uint8_t> Block::pow_preimage() const {
    auto header = pow_header();
    std::vector<uint8_t> out(header.begin(), header.end());
    if (!parent_hashes.empty()) {
        Hash commit = dag_parents_commitment(parent_hashes);
        out.insert(out.end(), commit.begin(), commit.end());
    }
    return out;
}
Hash Block::hash() const {
    auto pre = pow_preimage();
    return sha256d(pre.data(), pre.size());
}
bool Block::meets_pow() const {
    auto pre = pow_preimage();
    return header_meets(pre.data(), pre.size(), bits);
}
void Block::sign(const Keypair& key) { signature = key.sign_hash(content_hash()); }
void Block::verify_signature(const Pubkey& sequencer) const { verify_hash(sequencer, content_hash(), signature); }
std::vector<uint8_t> Block::to_bytes() const {
    auto out = signing_preimage();
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}
Block Block::from_bytes(const std::vector<uint8_t>& bytes) {
    bool v4 = bytes.size() >= 13 && std::memcmp(bytes.data(), "TACH.block.v4", 13) == 0;
    bool v3 = bytes.size() >= 13 && std::memcmp(bytes.data(), "TACH.block.v3", 13) == 0;
    Reader r(bytes);
    r.expect(v4 ? "TACH.block.v4" : (v3 ? "TACH.block.v3" : "TACH.block.v2"));
    Block b;
    b.chain_id = r.str();
    b.height = r.u64();
    b.parent = r.arr32();
    b.slot = r.u64();
    b.timestamp_ms = r.u64();
    b.state_root = r.arr32();
    b.tx_root = r.arr32();
    b.waves = r.u32();
    b.coinbase = r.u64();
    b.bits = r.u32();
    b.nonce = r.u32();
    b.miner = r.arr32();
    auto ntx = r.u32();
    if (ntx > 10000) throw Error("malformed bytes: too many txs");
    for (uint32_t i = 0; i < ntx; ++i) {
        auto len = r.u32();
        if (len > 1'000'000) throw Error("malformed bytes: tx too large");
        b.txs.push_back(Transaction::from_bytes(r.bytes(len)));
    }
    if (v3 || v4) b.coinbase_message = r.str();
    if (v4) {
        auto np = r.u32();
        if (np == 0 || np > 10) throw Error("malformed bytes: DAG parent count");
        for (uint32_t i = 0; i < np; ++i) b.parent_hashes.push_back(r.arr32());
    }
    b.signature = r.arr64();
    if (!r.done()) throw Error("malformed bytes: trailing block bytes");
    return b;
}

Hash merkle_root(const std::vector<Hash>& hashes, bool* mutated) {
    if (mutated) *mutated = false;
    if (hashes.empty()) return sha256(std::string_view("TACH.merkle.empty"));
    std::vector<Hash> level = hashes;
    while (level.size() > 1) {
        // Look for identical real siblings BEFORE the odd-level padding is added (CVE-2012-2459).
        if (mutated)
            for (size_t i = 0; i + 1 < level.size(); i += 2)
                if (level[i] == level[i + 1]) *mutated = true;
        if (level.size() % 2 == 1) level.push_back(level.back());
        std::vector<Hash> next;
        next.reserve(level.size() / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'm', 'e', 'r', 'k', 'l', 'e', '.', 'v', '1'};
            buf.insert(buf.end(), level[i].begin(), level[i].end());
            buf.insert(buf.end(), level[i + 1].begin(), level[i + 1].end());
            next.push_back(sha256(buf));
        }
        level = std::move(next);
    }
    return level[0];
}

Hash fork1_tx_root(const Block& b, const std::vector<Hash>& tx_hashes, bool* mutated) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'h', 'd', 'r', 'b', 'i', 'n', 'd', '.', 'v', '1'};
    Hash m = merkle_root(tx_hashes, mutated);
    buf.insert(buf.end(), m.begin(), m.end());
    append_u64(buf, b.height);
    append_u64(buf, b.slot);
    append_u32(buf, b.waves);
    append_u64(buf, b.timestamp_ms);
    append_str(buf, b.coinbase_message);
    return sha256(buf);
}

void check_block_body(const Block& b, uint64_t fork1_height, std::vector<Hash>* tx_hashes,
                      uint64_t dag_activation_height) {
    std::vector<Hash> hashes;
    hashes.reserve(b.txs.size());
    for (const auto& tx : b.txs) hashes.push_back(tx.hash());
    bool mutated = false;
    Hash expected;
    if (b.height >= dag_activation_height) expected = dag_tx_root(b, hashes, &mutated);
    else if (b.height >= fork1_height) expected = fork1_tx_root(b, hashes, &mutated);
    else expected = merkle_root(hashes, &mutated);
    // Mutation first: a mutated body has the SAME root as the real block, so the root comparison
    // alone would pass it on to the later (state-dependent) checks.
    if (mutated) throw BlockBodyError("block has a mutated merkle tree (duplicate transactions)", true);
    if (expected != b.tx_root) throw BlockBodyError("tx merkle root mismatch", false);
    if (tx_hashes) *tx_hashes = std::move(hashes);
}

Hash BatchHeader::batch_hash() const {
    std::vector<uint8_t> body{'T', 'A', 'C', 'H', '.', 'b', 'a', 't', 'c', 'h', '.', 'v', '1'};
    append_str(body, chain_id);
    append_u64(body, number);
    append_u64(body, first_height);
    append_u64(body, last_height);
    body.insert(body.end(), prev_root.begin(), prev_root.end());
    body.insert(body.end(), new_root.begin(), new_root.end());
    body.insert(body.end(), tx_root.begin(), tx_root.end());
    body.insert(body.end(), da_commitment.begin(), da_commitment.end());
    return sha256(body);
}

std::vector<uint8_t> DaBlob::to_bytes() const {
    std::vector<uint8_t> out{'T', 'A', 'C', 'H', '.', 'b', 'l', 'o', 'b', '.', 'v', '2'};
    append_str(out, chain_id);
    append_u64(out, batch_number);
    append_u64(out, first_height);
    append_u64(out, last_height);
    append_u64(out, tch_minted);
    append_u32(out, static_cast<uint32_t>(tx_hashes.size()));
    for (const auto& h : tx_hashes) out.insert(out.end(), h.begin(), h.end());
    append_u32(out, static_cast<uint32_t>(accounts.size()));
    for (const auto& a : accounts) {
        out.insert(out.end(), a.address.begin(), a.address.end());
        append_u64(out, a.balance);
        append_u64(out, a.xsat);
        append_u64(out, a.nonce);
    }
    append_u32(out, static_cast<uint32_t>(deposits.size()));
    for (const auto& d : deposits) out.insert(out.end(), d.begin(), d.end());
    return out;
}

const char* finality_str(Finality f) {
    switch (f) {
        case Finality::Soft:
            return "soft";
        case Finality::Proven:
            return "proven";
        case Finality::Broadcast:
            return "broadcast";
        case Finality::Anchored:
            return "anchored";
        case Finality::Finalized:
            return "finalized";
    }
    return "soft";
}
Finality finality_from(std::string_view s) {
    if (s == "proven") return Finality::Proven;
    if (s == "broadcast") return Finality::Broadcast;
    if (s == "anchored") return Finality::Anchored;
    if (s == "finalized") return Finality::Finalized;
    return Finality::Soft;
}

Hash Preconfirmation::message(const Hash& tx, const Hash& block, const Hash& root, uint64_t height) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'p', 'r', 'e', 'c', 'o', 'n', 'f', '.', 'v', '1'};
    buf.insert(buf.end(), tx.begin(), tx.end());
    buf.insert(buf.end(), block.begin(), block.end());
    buf.insert(buf.end(), root.begin(), root.end());
    append_u64(buf, height);
    return sha256(buf);
}
Preconfirmation Preconfirmation::sign(const Keypair& key, Hash tx, Hash block, Hash root, uint64_t height) {
    Preconfirmation p;
    p.tx_hash = tx;
    p.block_hash = block;
    p.state_root = root;
    p.block_height = height;
    p.signature = key.sign_hash(message(tx, block, root, height));
    return p;
}
void Preconfirmation::verify(const Pubkey& sequencer) const {
    verify_hash(sequencer, message(tx_hash, block_hash, state_root, block_height), signature);
}

Hash Statement::signing_hash() const {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 's', 't', 'a', 't', 'e', 'm', 'e', 'n', 't', '.', 'v', '1'};
    buf.insert(buf.end(), prev_root.begin(), prev_root.end());
    buf.insert(buf.end(), new_root.begin(), new_root.end());
    buf.insert(buf.end(), batch_hash.begin(), batch_hash.end());
    buf.insert(buf.end(), da_commitment.begin(), da_commitment.end());
    return sha256(buf);
}
void prove_statement(const Keypair& key, const Statement& statement, Proof& out) {
    out.prover_pubkey = key.public_key;
    out.signature = key.sign_hash(statement.signing_hash());
}
void verify_with_key(const Statement& statement, const Proof& proof, const Pubkey& expected) {
    if (proof.prover_pubkey != expected) throw Error("prover key does not match the configured key");
    try {
        verify_hash(proof.prover_pubkey, statement.signing_hash(), proof.signature);
    } catch (...) {
        throw Error("proof verification failed");
    }
}

}  // namespace tachyoncoin
