#pragma once

#include "tachyoncoin/common.hpp"

#include <optional>

namespace tachyoncoin {

class Store {
public:
    explicit Store(const std::string& path);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    std::optional<uint64_t> tip() const;
    std::optional<std::vector<uint8_t>> get_block(uint64_t height) const;
    void commit_block(uint64_t height, const std::vector<uint8_t>& bytes, const std::vector<Hash>& drop_mempool);
    // Atomically write selected-chain bodies, drop leftover heights, and set `m:tip`.
    void commit_chain_index(uint64_t tip, const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>& puts,
                            const std::vector<uint64_t>& deletes, const std::vector<Hash>& drop_mempool);
    void delete_block(uint64_t height);
    void put_batch(uint64_t number, const std::vector<uint8_t>& bytes);
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> batches() const;
    void put_payout(const Hash& tx_hash, const std::string& btc_txid);
    std::vector<std::pair<Hash, std::string>> payouts() const;
    void put_mempool(const Hash& hash, const std::vector<uint8_t>& bytes);
    void delete_mempool(const Hash& hash);
    std::vector<std::vector<uint8_t>> mempool() const;
    void put_dag_block(const Hash& hash, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_dag_block(const Hash& hash) const;
    std::vector<std::pair<Hash, std::vector<uint8_t>>> dag_blocks() const;
    void put_ghostdag(const Hash& hash, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_ghostdag(const Hash& hash) const;
    void put_dag_tips(const std::vector<Hash>& tips);
    std::vector<Hash> dag_tips() const;
    void put_undo(const Hash& hash, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_undo(const Hash& hash) const;
    void delete_undo(const Hash& hash);
    void delete_batch(uint64_t number);
    void put_snapshot(uint64_t height, const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> get_snapshot(uint64_t height) const;
    std::vector<uint64_t> snapshot_heights() const;
    void delete_snapshot(uint64_t height);
    void put_snapshot_tip(uint64_t height);
    std::optional<uint64_t> snapshot_tip() const;
    void put_snapshot_meta(const std::vector<uint8_t>& bytes);
    std::optional<std::vector<uint8_t>> snapshot_meta() const;
    void put_block(uint64_t height, const std::vector<uint8_t>& bytes);
    void put_backfill_floor(uint64_t height);
    std::optional<uint64_t> backfill_floor() const;

private:
    struct Impl;
    Impl* impl_;
};

class BlobStore {
public:
    explicit BlobStore(std::string dir);
    Hash put(const std::vector<uint8_t>& bytes);
    std::vector<uint8_t> get(const Hash& commitment) const;

private:
    std::string dir_;
};

}  // namespace tachyoncoin
