#include "tachyoncoin/types.hpp"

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
    }
    return "unknown";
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
std::vector<Pubkey> Transaction::required_locks() const {
    if (kind == TxKind::Withdraw) return {sender};
    std::vector<Pubkey> v{sender, receiver};
    sort_unique(v);
    return v;
}
bool Transaction::is_pq() const {
    return sig_scheme == SigScheme::MlDsa44 || is_pq_account(sender) || is_pq_account(receiver);
}

std::vector<uint8_t> Transaction::signing_preimage() const {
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
void Transaction::sign_pq(const PqKeypair& key) {
    if (key.account_id != sender) throw Error("signer must be the sender");
    sig_scheme = SigScheme::MlDsa44;
    signature = {};
    pq_pubkey = key.public_key;
    pq_signature = key.sign_hash(hash());
}
void Transaction::verify_signature() const {
    if (sig_scheme == SigScheme::MlDsa44) {
        if (pq_pubkey.size() != kPqPubkeyBytes || pq_signature.size() != kPqSigBytes) {
            throw Error("bad signature");
        }
        if (pq_account_id(pq_pubkey) != sender) {
            throw Error("bad signature");
        }
        verify_pq_hash(pq_pubkey, hash(), pq_signature);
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
    const char* magic = coinbase_message.empty() ? "TACH.block.v2" : "TACH.block.v3";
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
    if (!coinbase_message.empty()) append_str(out, coinbase_message);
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
Hash Block::hash() const {
    auto h = pow_header();
    return sha256d(h.data(), h.size());
}
bool Block::meets_pow() const {
    auto h = pow_header();
    return header_meets(h.data(), h.size(), bits);
}
void Block::sign(const Keypair& key) { signature = key.sign_hash(content_hash()); }
void Block::verify_signature(const Pubkey& sequencer) const { verify_hash(sequencer, content_hash(), signature); }
std::vector<uint8_t> Block::to_bytes() const {
    auto out = signing_preimage();
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}
Block Block::from_bytes(const std::vector<uint8_t>& bytes) {
    bool v3 = bytes.size() >= 13 && std::memcmp(bytes.data(), "TACH.block.v3", 13) == 0;
    Reader r(bytes);
    r.expect(v3 ? "TACH.block.v3" : "TACH.block.v2");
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
    if (v3) b.coinbase_message = r.str();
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

void check_block_body(const Block& b, uint64_t fork1_height, std::vector<Hash>* tx_hashes) {
    std::vector<Hash> hashes;
    hashes.reserve(b.txs.size());
    for (const auto& tx : b.txs) hashes.push_back(tx.hash());
    bool mutated = false;
    Hash expected = b.height >= fork1_height ? fork1_tx_root(b, hashes, &mutated) : merkle_root(hashes, &mutated);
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
