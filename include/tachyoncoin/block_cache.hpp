#pragma once

#include "tachyoncoin/store.hpp"
#include "tachyoncoin/types.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <utility>

namespace tachyoncoin {

// In-memory window of block bodies. A miss reloads the body from LevelDB.
// The known-hash set stays complete so callers can ask whether a block exists
// without keeping every historical body in RAM.
class BlockBodyCache {
public:
    using Map = std::map<Hash, Block>;
    using iterator = Map::iterator;
    using const_iterator = Map::const_iterator;

    void bind(const Store* store) { store_ = store; }

    void note(const Hash& hash, uint64_t height) { known_[hash] = height; }

    bool known(const Hash& hash) const { return known_.count(hash) != 0; }

    std::optional<uint64_t> known_height(const Hash& hash) const {
        auto it = known_.find(hash);
        if (it == known_.end()) return std::nullopt;
        return it->second;
    }

    size_t known_size() const { return known_.size(); }
    size_t size() const { return ram_.size(); }
    bool empty() const { return ram_.empty(); }

    iterator begin() { return ram_.begin(); }
    iterator end() { return ram_.end(); }
    const_iterator begin() const { return ram_.begin(); }
    const_iterator end() const { return ram_.end(); }

    iterator find(const Hash& hash) {
        load(hash);
        return ram_.find(hash);
    }
    const_iterator find(const Hash& hash) const {
        load(hash);
        return ram_.find(hash);
    }

    size_t count(const Hash& hash) const {
        if (ram_.count(hash) || known_.count(hash)) return 1;
        return load(hash) ? 1 : 0;
    }

    Block& at(const Hash& hash) {
        if (!load(hash)) throw std::out_of_range("block body is not stored");
        return ram_.at(hash);
    }
    const Block& at(const Hash& hash) const {
        if (!load(hash)) throw std::out_of_range("block body is not stored");
        return ram_.at(hash);
    }

    Block& operator[](const Hash& hash) { return ram_[hash]; }

    void clear() {
        ram_.clear();
        known_.clear();
    }

    void drop_body(const Hash& hash) { ram_.erase(hash); }

    Map& ram() { return ram_; }
    const Map& ram() const { return ram_; }

private:
    bool load(const Hash& hash) const {
        if (ram_.count(hash)) return true;
        if (!store_) return false;
        auto raw = store_->get_dag_block(hash);
        if (!raw) {
            auto height = known_.find(hash);
            if (height != known_.end()) raw = store_->get_block(height->second);
        }
        if (!raw) return false;
        try {
            Block block = Block::from_bytes(*raw);
            if (block.hash() != hash) return false;
            known_[hash] = block.height;
            ram_.emplace(hash, std::move(block));
            return true;
        } catch (...) {
            return false;
        }
    }

    mutable Map ram_;
    mutable std::map<Hash, uint64_t> known_;
    const Store* store_ = nullptr;
};

// Selected-chain bodies keyed by height. Old heights reload from `b:<height>`.
class SelectedChainCache {
public:
    using Map = std::map<uint64_t, Block>;
    using iterator = Map::iterator;
    using const_iterator = Map::const_iterator;
    using reverse_iterator = Map::reverse_iterator;
    using const_reverse_iterator = Map::const_reverse_iterator;

    void bind(const Store* store) { store_ = store; }

    size_t size() const { return ram_.size(); }
    bool empty() const { return !have_tip_ && ram_.empty(); }

    iterator begin() { return ram_.begin(); }
    iterator end() { return ram_.end(); }
    const_iterator begin() const { return ram_.begin(); }
    const_iterator end() const { return ram_.end(); }
    reverse_iterator rbegin() {
        ensure_tip();
        return ram_.rbegin();
    }
    const_reverse_iterator rbegin() const {
        ensure_tip();
        return ram_.rbegin();
    }

    iterator find(uint64_t height) {
        load(height);
        return ram_.find(height);
    }
    const_iterator find(uint64_t height) const {
        load(height);
        return ram_.find(height);
    }

    size_t count(uint64_t height) const { return find(height) == ram_.end() ? 0 : 1; }

    Block& at(uint64_t height) {
        if (!load(height)) throw std::out_of_range("selected-chain block is not stored");
        return ram_.at(height);
    }
    const Block& at(uint64_t height) const {
        if (!load(height)) throw std::out_of_range("selected-chain block is not stored");
        return ram_.at(height);
    }

    Block& operator[](uint64_t height) {
        have_tip_ = true;
        if (height >= tip_height_) tip_height_ = height;
        return ram_[height];
    }

    void erase(uint64_t height) {
        ram_.erase(height);
        if (have_tip_ && height == tip_height_) {
            if (tip_height_ == 0) have_tip_ = !ram_.empty();
            else --tip_height_;
        }
    }

    void clear() {
        ram_.clear();
        tip_height_ = 0;
        have_tip_ = false;
    }

    void drop_body(uint64_t height) {
        if (have_tip_ && height == tip_height_) return;
        if (height == 0) return;
        ram_.erase(height);
    }

    uint64_t tip_height() const { return tip_height_; }

    Map& ram() { return ram_; }
    const Map& ram() const { return ram_; }

    SelectedChainCache() = default;
    SelectedChainCache(const SelectedChainCache& other)
        : ram_(other.ram_), store_(other.store_), tip_height_(other.tip_height_), have_tip_(other.have_tip_) {}
    SelectedChainCache& operator=(const SelectedChainCache& other) {
        if (this == &other) return *this;
        ram_ = other.ram_;
        store_ = other.store_;
        tip_height_ = other.tip_height_;
        have_tip_ = other.have_tip_;
        return *this;
    }
    SelectedChainCache(SelectedChainCache&& other) noexcept
        : ram_(std::move(other.ram_)),
          store_(other.store_),
          tip_height_(other.tip_height_),
          have_tip_(other.have_tip_) {
        other.store_ = nullptr;
        other.tip_height_ = 0;
        other.have_tip_ = false;
    }
    SelectedChainCache& operator=(SelectedChainCache&& other) noexcept {
        if (this == &other) return *this;
        ram_ = std::move(other.ram_);
        store_ = other.store_;
        tip_height_ = other.tip_height_;
        have_tip_ = other.have_tip_;
        other.store_ = nullptr;
        other.tip_height_ = 0;
        other.have_tip_ = false;
        return *this;
    }

private:
    bool load(uint64_t height) const {
        if (ram_.count(height)) return true;
        if (!store_) return false;
        if (have_tip_ && height > tip_height_) return false;
        auto raw = store_->get_block(height);
        if (!raw) return false;
        try {
            Block block = Block::from_bytes(*raw);
            if (block.height != height) return false;
            ram_.emplace(height, std::move(block));
            return true;
        } catch (...) {
            return false;
        }
    }

    void ensure_tip() const {
        if (have_tip_) load(tip_height_);
    }

    mutable Map ram_;
    const Store* store_ = nullptr;
    uint64_t tip_height_ = 0;
    bool have_tip_ = false;
};

}  // namespace tachyoncoin
