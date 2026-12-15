#include "tachyoncoin/store.hpp"

#include <leveldb/db.h>
#include <leveldb/write_batch.h>

#include <filesystem>
#include <fstream>

namespace tachyoncoin {
namespace {

std::string key_tip() { return "m:tip"; }
std::string key_block(uint64_t h) {
    std::string k = "b:";
    for (int i = 7; i >= 0; --i) k.push_back(static_cast<char>((h >> (8 * i)) & 0xff));
    return k;
}
std::string key_batch(uint64_t n) {
    std::string k = "c:";
    for (int i = 7; i >= 0; --i) k.push_back(static_cast<char>((n >> (8 * i)) & 0xff));
    return k;
}
std::string key_payout(const Hash& h) { return std::string("p:") + std::string(reinterpret_cast<const char*>(h.data()), 32); }
std::string key_pool(const Hash& h) { return std::string("o:") + std::string(reinterpret_cast<const char*>(h.data()), 32); }

uint64_t be64(std::string_view s) {
    uint64_t v = 0;
    for (unsigned char c : s) v = (v << 8) | c;
    return v;
}

}  // namespace

struct Store::Impl {
    leveldb::DB* db = nullptr;
    ~Impl() { delete db; }
};

Store::Store(const std::string& path) : impl_(new Impl) {
    std::filesystem::create_directories(std::filesystem::path(path).parent_path());
    leveldb::Options opt;
    opt.create_if_missing = true;
    auto status = leveldb::DB::Open(opt, path, &impl_->db);
    if (!status.ok()) throw Error(status.ToString());
}
Store::~Store() { delete impl_; }

std::optional<uint64_t> Store::tip() const {
    std::string v;
    auto s = impl_->db->Get(leveldb::ReadOptions(), key_tip(), &v);
    if (s.IsNotFound() || v.size() != 8) return std::nullopt;
    uint64_t h = 0;
    for (int i = 0; i < 8; ++i) h |= static_cast<uint64_t>(static_cast<uint8_t>(v[i])) << (8 * i);
    return h;
}
std::optional<std::vector<uint8_t>> Store::get_block(uint64_t height) const {
    std::string v;
    auto s = impl_->db->Get(leveldb::ReadOptions(), key_block(height), &v);
    if (s.IsNotFound()) return std::nullopt;
    if (!s.ok()) throw Error(s.ToString());
    return std::vector<uint8_t>(v.begin(), v.end());
}
void Store::commit_block(uint64_t height, const std::vector<uint8_t>& bytes, const std::vector<Hash>& drop) {
    leveldb::WriteBatch batch;
    batch.Put(key_block(height), leveldb::Slice(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    for (const auto& h : drop) batch.Delete(key_pool(h));
    std::string tip(8, '\0');
    for (int i = 0; i < 8; ++i) tip[i] = static_cast<char>((height >> (8 * i)) & 0xff);
    batch.Put(key_tip(), tip);
    auto s = impl_->db->Write(leveldb::WriteOptions(), &batch);
    if (!s.ok()) throw Error(s.ToString());
}
void Store::put_batch(uint64_t number, const std::vector<uint8_t>& bytes) {
    auto s = impl_->db->Put(leveldb::WriteOptions(), key_batch(number),
                            leveldb::Slice(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!s.ok()) throw Error(s.ToString());
}
std::vector<std::pair<uint64_t, std::vector<uint8_t>>> Store::batches() const {
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> out;
    std::unique_ptr<leveldb::Iterator> it(impl_->db->NewIterator(leveldb::ReadOptions()));
    for (it->Seek("c:"); it->Valid() && it->key().ToString().rfind("c:", 0) == 0; it->Next()) {
        auto k = it->key().ToString();
        uint64_t n = be64(std::string_view(k).substr(2));
        auto v = it->value();
        out.emplace_back(n, std::vector<uint8_t>(v.data(), v.data() + v.size()));
    }
    return out;
}
void Store::put_payout(const Hash& tx_hash, const std::string& btc_txid) {
    impl_->db->Put(leveldb::WriteOptions(), key_payout(tx_hash), btc_txid);
}
std::vector<std::pair<Hash, std::string>> Store::payouts() const {
    std::vector<std::pair<Hash, std::string>> out;
    std::unique_ptr<leveldb::Iterator> it(impl_->db->NewIterator(leveldb::ReadOptions()));
    for (it->Seek("p:"); it->Valid() && it->key().ToString().rfind("p:", 0) == 0; it->Next()) {
        Hash h{};
        auto k = it->key().ToString();
        if (k.size() >= 34) std::memcpy(h.data(), k.data() + 2, 32);
        out.emplace_back(h, it->value().ToString());
    }
    return out;
}
void Store::put_mempool(const Hash& hash, const std::vector<uint8_t>& bytes) {
    impl_->db->Put(leveldb::WriteOptions(), key_pool(hash),
                   leveldb::Slice(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}
void Store::delete_mempool(const Hash& hash) { impl_->db->Delete(leveldb::WriteOptions(), key_pool(hash)); }
std::vector<std::vector<uint8_t>> Store::mempool() const {
    std::vector<std::vector<uint8_t>> out;
    std::unique_ptr<leveldb::Iterator> it(impl_->db->NewIterator(leveldb::ReadOptions()));
    for (it->Seek("o:"); it->Valid() && it->key().ToString().rfind("o:", 0) == 0; it->Next()) {
        auto v = it->value();
        out.emplace_back(v.data(), v.data() + v.size());
    }
    return out;
}

BlobStore::BlobStore(std::string dir) : dir_(std::move(dir)) { std::filesystem::create_directories(dir_); }
Hash BlobStore::put(const std::vector<uint8_t>& bytes) {
    Hash c = sha256(bytes);
    auto path = std::filesystem::path(dir_) / hex_encode(c);
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return c;
}
std::vector<uint8_t> BlobStore::get(const Hash& commitment) const {
    auto path = std::filesystem::path(dir_) / hex_encode(commitment);
    std::ifstream in(path, std::ios::binary);
    if (!in) throw Error("missing blob");
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), {});
}

}  // namespace tachyoncoin
