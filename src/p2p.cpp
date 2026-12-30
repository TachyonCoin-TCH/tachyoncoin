#include "tachyoncoin/netcompat.hpp"
#include "tachyoncoin/p2p.hpp"
#include "tachyoncoin/p2p_crypto.hpp"
#include "tachyoncoin/types.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <future>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <thread>

namespace tachyoncoin {
namespace {

uint32_t read_u32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}
bool write_all(int fd, const uint8_t* p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = ::send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) return false;
        off += static_cast<size_t>(w);
    }
    return true;
}
bool read_all(int fd, uint8_t* p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = ::recv(fd, p + off, n - off, 0);
        if (r <= 0) return false;
        off += static_cast<size_t>(r);
    }
    return true;
}

std::vector<uint8_t> frame(const std::array<uint8_t, 4>& magic, const char* cmd, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out(magic.begin(), magic.end());
    for (int i = 0; i < 12; ++i) out.push_back(i < (int)std::strlen(cmd) ? static_cast<uint8_t>(cmd[i]) : 0);
    append_u32(out, static_cast<uint32_t>(payload.size()));
    Hash sum = sha256d(payload.data(), payload.size());
    out.insert(out.end(), sum.begin(), sum.begin() + 4);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

int64_t mono_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

struct Endpoint {
    std::string host;
    uint16_t port = 0;
    std::string str() const { return host + ":" + std::to_string(port); }
};

std::optional<Endpoint> parse_endpoint(std::string_view text, uint16_t default_port) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) text.remove_suffix(1);
    if (text.empty()) return std::nullopt;
    auto colon = text.rfind(':');
    Endpoint ep;
    if (colon == std::string_view::npos) {
        ep.host = std::string(text);
        ep.port = default_port;
    } else {
        ep.host = std::string(text.substr(0, colon));
        try {
            int port = std::stoi(std::string(text.substr(colon + 1)));
            if (port <= 0 || port > 65535) return std::nullopt;
            ep.port = static_cast<uint16_t>(port);
        } catch (...) {
            return std::nullopt;
        }
    }
    if (ep.host.empty() || ep.port == 0 || ep.host.size() > 253) return std::nullopt;
    return ep;
}

int connect_endpoint(const Endpoint& ep) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(ep.host.c_str(), std::to_string(ep.port).c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (auto* it = res; it; it = it->ai_next) {
        fd = ::socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        tachyoncoin::set_nosigpipe(fd);
        timeval tv{};
        tv.tv_sec = 5;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

// Every IPv4 address a DNS seed name resolves to.
std::vector<std::string> resolve_all(const std::string& host) {
    std::vector<std::string> out;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0) return out;
    for (auto* it = res; it && out.size() < 64; it = it->ai_next) {
        char ip[64];
        auto* sin = reinterpret_cast<sockaddr_in*>(it->ai_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
            std::string s(ip);
            if (std::find(out.begin(), out.end(), s) == out.end()) out.push_back(s);
        }
    }
    freeaddrinfo(res);
    return out;
}

uint64_t rotl64(uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }
void sip_round(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) {
    v0 += v1;
    v1 = rotl64(v1, 13);
    v1 ^= v0;
    v0 = rotl64(v0, 32);
    v2 += v3;
    v3 = rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl64(v1, 17);
    v1 ^= v2;
    v2 = rotl64(v2, 32);
}
uint64_t siphash24(uint64_t k0, uint64_t k1, const uint8_t* data, size_t n) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t m = 0;
        for (int b = 0; b < 8; ++b) m |= static_cast<uint64_t>(data[i + b]) << (8 * b);
        v3 ^= m;
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t last = static_cast<uint64_t>(n) << 56;
    for (size_t b = 0; i + b < n; ++b) last |= static_cast<uint64_t>(data[i + b]) << (8 * b);
    v3 ^= last;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    v0 ^= last;
    v2 ^= 0xff;
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    sip_round(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}
std::pair<uint64_t, uint64_t> compact_keys(const Hash& block_hash) {
    std::vector<uint8_t> buf{'T', 'A', 'C', 'H', '.', 'c', 'm', 'p', 'c', 't', '.', 'v', '1'};
    buf.insert(buf.end(), block_hash.begin(), block_hash.end());
    Hash h = sha256(buf);
    uint64_t k0 = 0, k1 = 0;
    for (int i = 0; i < 8; ++i) k0 |= static_cast<uint64_t>(h[i]) << (8 * i);
    for (int i = 0; i < 8; ++i) k1 |= static_cast<uint64_t>(h[8 + i]) << (8 * i);
    return {k0, k1};
}
std::array<uint8_t, 6> short_txid(uint64_t k0, uint64_t k1, const Hash& txid) {
    uint64_t s = siphash24(k0, k1, txid.data(), txid.size());
    std::array<uint8_t, 6> out{};
    for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>((s >> (8 * i)) & 0xff);
    return out;
}

std::vector<uint8_t> encode_compact_block(const Block& block) {
    Block header = block;
    header.txs.clear();
    auto header_bytes = header.to_bytes();
    auto [k0, k1] = compact_keys(block.hash());
    std::vector<uint8_t> out;
    append_u32(out, static_cast<uint32_t>(header_bytes.size()));
    out.insert(out.end(), header_bytes.begin(), header_bytes.end());
    append_u64(out, k0);
    append_u64(out, k1);
    append_u32(out, static_cast<uint32_t>(block.txs.size()));
    std::set<uint32_t> prefill;
    for (uint32_t i = 0; i < block.txs.size(); ++i) {
        if (prefill.count(i)) {
            std::array<uint8_t, 6> z{};
            out.insert(out.end(), z.begin(), z.end());
        } else {
            auto sid = short_txid(k0, k1, block.txs[i].hash());
            out.insert(out.end(), sid.begin(), sid.end());
        }
    }
    append_u32(out, static_cast<uint32_t>(prefill.size()));
    for (uint32_t i : prefill) {
        append_u32(out, i);
        auto raw = block.txs[i].to_bytes();
        append_u32(out, static_cast<uint32_t>(raw.size()));
        out.insert(out.end(), raw.begin(), raw.end());
    }
    return out;
}

struct CompactView {
    Block header;
    uint64_t k0 = 0, k1 = 0;
    std::vector<std::array<uint8_t, 6>> shorts;
    std::map<uint32_t, Transaction> prefilled;
};
CompactView decode_compact_block(const std::vector<uint8_t>& payload) {
    Reader r(payload);
    auto hlen = r.u32();
    if (hlen > 2'000'000) throw Error("compact header too large");
    CompactView v;
    v.header = Block::from_bytes(r.bytes(hlen));
    v.k0 = r.u64();
    v.k1 = r.u64();
    auto n = r.u32();
    if (n > 10000) throw Error("compact block has too many txs");
    for (uint32_t i = 0; i < n; ++i) {
        auto raw = r.bytes(6);
        std::array<uint8_t, 6> sid{};
        std::memcpy(sid.data(), raw.data(), 6);
        v.shorts.push_back(sid);
    }
    auto np = r.u32();
    if (np > n) throw Error("compact prefill overflow");
    for (uint32_t i = 0; i < np; ++i) {
        auto idx = r.u32();
        auto len = r.u32();
        if (idx >= n || len > 1'000'000) throw Error("bad compact prefill");
        v.prefilled[idx] = Transaction::from_bytes(r.bytes(len));
    }
    if (!r.done()) throw Error("trailing compact block bytes");
    return v;
}

std::string ip_of(const std::string& peer_name) {
    auto colon = peer_name.rfind(':');
    return colon == std::string::npos ? peer_name : peer_name.substr(0, colon);
}

// IPv4 literal -> host-order integer. Gossiped addresses must be literals (never hostnames).
std::optional<uint32_t> ipv4_of(const std::string& host) {
    in_addr a{};
    if (inet_pton(AF_INET, host.c_str(), &a) != 1) return std::nullopt;
    return ntohl(a.s_addr);
}
bool is_local_or_private(uint32_t ip) {
    uint8_t a = ip >> 24, b = (ip >> 16) & 0xff;
    return a == 10 || a == 127 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ||
           (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
}
bool is_never_dialable(uint32_t ip) {
    uint8_t a = ip >> 24;
    return a == 0 || a >= 224;  // "this network", multicast, reserved, broadcast
}
bool is_loopback_host(const std::string& host) {
    if (host == "::1" || host == "localhost" || host == "::ffff:127.0.0.1") return true;
    auto v = ipv4_of(host);
    return v && ((*v >> 24) == 127);
}

}  // namespace

struct P2pNode::Impl {
    // Connection caps (C-1).
    static constexpr int kMaxInbound = 64;
    static constexpr int kMaxOutbound = 16;
    static constexpr int kMaxPerIp = 4;
    static constexpr size_t kMaxBlockTxnBytes = 2'000'000;
    static constexpr int kMaxPerLoopback = 16;    // several local nodes on one machine (dev / tests)
    static constexpr size_t kMaxKnown = 1024;      // address book cap (I-6)
    static constexpr size_t kMaxAddrEntries = 64;  // entries honored per addr message (I-6)
    static constexpr size_t kAddrReply = 32;
    static constexpr int kIdleSeconds = 45;        // we keep sessions alive with getblocks every 15 s
    static constexpr uint32_t kMaxTxInv = 1000;
    static constexpr size_t kKnownPerPeer = 8000;
    static constexpr size_t kRecentMax = 20000;
    static constexpr size_t kMempoolSyncMax = 5000;
    static constexpr size_t kV1PushMax = 200;
    static constexpr size_t kMaxTxBytes = 100000;
    static constexpr int kBanThreshold = 100;
    static constexpr int64_t kBanMs = 24LL * 3600 * 1000;
    static constexpr int kMaxDialing = 4;

    struct Peer {
        uint64_t id = 0;
        int fd = -1;
        std::string name;
        std::string ip;
        std::string dialed;  // endpoint id for outbound sessions
        bool inbound = false;
        int64_t connected_ms = 0;
        std::atomic<uint32_t> version{0};
        std::atomic<bool> ready{false};
        std::atomic<bool> hello{false};
        std::atomic<uint16_t> listen_port{0};
        std::atomic<uint64_t> txs{0}, blocks{0};
        std::atomic<uint64_t> est_height{0};  // v1 peers: best guess of their height (version + what they fetched)
        std::atomic<uint64_t> earliest_height{0};  // lowest block height this peer serves (0 = archive)
        std::atomic<bool> has_snapadv{false};
        std::mutex smu;
        std::vector<SnapshotAdEntry> advertised_snapshots;
        std::atomic<bool> encrypted{false};
        std::string session_id;
        std::string peer_identity;
        std::array<uint8_t, 32> send_key{};
        std::array<uint8_t, 32> recv_key{};
        uint64_t send_nonce = 0;
        uint64_t recv_nonce = 0;
        uint64_t send_bytes = 0;
        uint64_t recv_bytes = 0;
        std::vector<uint8_t> local_version;
        std::vector<uint8_t> remote_version;
        std::mutex wmu;  // serializes writes and guards fd against close/reuse
        std::mutex kmu;
        std::set<Hash> known;
        std::deque<Hash> known_order;
        // session-thread-only state
        std::atomic<int64_t> cursor{-1};  // getblocks pagination cursor
        std::atomic<int64_t> cursor_ms{0};
        std::atomic<int64_t> paused_cursor{-1};  // next getblocks height waiting for local height to catch up
        std::atomic<bool> awaiting_inv{false};  // true after we send getblocks, until the inv reply
        // True while this peer is answering our getblocks pages with blocks we still need.
        // Live tip gossip during that catch-up is expected to look like orphans.
        std::atomic<bool> catching_up{false};
        std::atomic<int64_t> last_ibd_progress_ms{0};
        int64_t last_orphan_ask = 0;
        int64_t last_orphan_log_ms = 0;
        int64_t last_addr = 0;
        int64_t last_getaddr_reply = 0;
        double tx_tokens = 5000, inv_tokens = 10000;
        double orphan_tokens = 24;
        int64_t tokens_ms = 0;
        int64_t orphan_tokens_ms = 0;
        uint64_t dropped = 0;
        uint64_t orphan_dropped = 0;

        bool knows(const Hash& h) {
            std::lock_guard lock(kmu);
            return known.count(h) != 0;
        }
        void remember(const Hash& h) {
            std::lock_guard lock(kmu);
            if (!known.insert(h).second) return;
            known_order.push_back(h);
            while (known_order.size() > kKnownPerPeer) {
                known.erase(known_order.front());
                known_order.pop_front();
            }
        }
        void refill(int64_t now) {
            if (tokens_ms == 0) tokens_ms = now;
            double dt = static_cast<double>(now - tokens_ms) / 1000.0;
            tokens_ms = now;
            tx_tokens = std::min(5000.0, tx_tokens + dt * 50.0);
            inv_tokens = std::min(10000.0, inv_tokens + dt * 500.0);
        }
        void refill_orphans(int64_t now) {
            if (orphan_tokens_ms == 0) orphan_tokens_ms = now;
            double dt = static_cast<double>(now - orphan_tokens_ms) / 1000.0;
            orphan_tokens_ms = now;
            orphan_tokens = std::min(24.0, orphan_tokens + dt * 2.0);
        }
    };
    struct Addr {
        Endpoint ep;
        int64_t last_success = 0;  // wall-clock ms
        int64_t next_try = 0;      // monotonic ms
        int fails = 0;
        bool configured = false;
        bool self = false;
    };
    struct Score {
        int score = 0;
        int64_t updated = 0;       // wall ms
        int64_t banned_until = 0;  // wall ms
    };

    P2pConfig cfg;
    std::atomic<bool> stop{false};
    std::atomic<bool> hold_sync{false};
    int listen_fd = -1;
    std::string bound;
    mutable std::mutex mu;
    std::map<uint64_t, std::shared_ptr<Peer>> peers;
    uint64_t next_peer_id = 1;
    std::set<std::string> connected;
    std::map<std::string, Addr> addrs;
    std::map<std::string, int> per_ip;
    std::map<std::string, Score> scores;
    std::set<std::string> ban_exempt_hosts;  // loopback + configured/static/seed peer hosts and IPs
    std::vector<std::thread> threads;
    std::atomic<int> inbound{0};
    std::atomic<int> outbound{0};
    std::atomic<int> dialing{0};
    std::atomic<int> sessions{0};
    uint64_t local_nonce = 0;
    int64_t last_dns = 0;
    std::atomic<bool> dirty{false};  // address book changed since the last save
    P2pIdentity identity{};
    std::atomic<int> handshakes{0};

    struct PowTask {
        std::vector<uint8_t> raw;
        std::shared_ptr<std::promise<void>> done;
    };
    std::mutex pow_mu;
    std::condition_variable pow_cv;
    std::deque<PowTask> pow_queue;

    void pow_worker_loop() {
        while (!stop.load()) {
            PowTask task;
            {
                std::unique_lock lk(pow_mu);
                pow_cv.wait(lk, [&] { return stop.load() || !pow_queue.empty(); });
                if (stop.load()) break;
                task = std::move(pow_queue.front());
                pow_queue.pop_front();
            }
            try {
                if (cfg.preverify_block) cfg.preverify_block(task.raw);
            } catch (...) {
            }
            if (task.done) task.done->set_value();
        }
        std::deque<PowTask> leftover;
        {
            std::lock_guard lk(pow_mu);
            leftover.swap(pow_queue);
        }
        for (auto& t : leftover) {
            if (t.done) t.done->set_value();
        }
    }

    std::future<void> submit_pow_preverify(const std::vector<uint8_t>& raw) {
        auto prom = std::make_shared<std::promise<void>>();
        auto fut = prom->get_future();
        {
            std::lock_guard lk(pow_mu);
            if (stop.load() || pow_queue.size() >= 256) {
                prom->set_value();
                return fut;
            }
            pow_queue.push_back(PowTask{raw, prom});
        }
        pow_cv.notify_one();
        return fut;
    }

    std::mutex qmu;
    std::condition_variable qcv;
    std::deque<std::pair<Hash, uint64_t>> queue;
    std::deque<uint64_t> sync_jobs;
    std::atomic<bool> rebroadcast_now{false};

    std::mutex rmu;
    std::map<Hash, int64_t> recent_bad;
    std::deque<Hash> recent_order;
    // gettx requests in flight: who announced the hash, who we asked, when. A request that is not
    // answered within kGetTxTimeoutMs is retried from another peer that announced the same hash.
    struct Want {
        int64_t requested_ms = 0;
        int64_t created_ms = 0;
        uint64_t asked = 0;
        std::vector<uint64_t> announcers;
        std::set<uint64_t> tried;
    };
    static constexpr int64_t kGetTxTimeoutMs = 10000;
    static constexpr int64_t kWantGiveUpMs = 120000;
    std::map<Hash, Want> inflight;
    // Rebroadcast schedule with exponential backoff: hash -> (next due, current interval).
    std::map<Hash, std::pair<int64_t, int64_t>> rebroadcast_plan;
    std::atomic<uint64_t> compact_sent{0};
    std::atomic<uint64_t> compact_recv{0};
    std::atomic<uint64_t> mempool_hits{0};
    std::atomic<uint64_t> missing_recoveries{0};
    struct PendingCompact {
        CompactView view;
        std::vector<std::optional<Transaction>> slots;
        std::vector<uint32_t> missing;
        int64_t asked_ms = 0;
        uint64_t peer = 0;
    };
        std::map<std::pair<uint64_t, Hash>, PendingCompact> pending_compact;
    static constexpr size_t kMaxPendingCompact = 64;
    static constexpr int64_t kPendingCompactTtlMs = 15000;
    std::deque<Hash> block_announce;

    // Bounded DAG/linear orphan pool. A block whose parents are missing is stored here and the
    // missing parent hashes are requested with getdata. Caps keep a divergent-chain flood from
    // exhausting memory or spinning forever on parent walks.
    static constexpr size_t kMaxOrphans = 512;
    static constexpr size_t kMaxOrphanBytes = 64 * 1024 * 1024;
    static constexpr size_t kMaxOrphansIbd = 4096;
    static constexpr size_t kMaxOrphanBytesIbd = 128 * 1024 * 1024;
    static constexpr int kMaxParentFetchDepth = 96;  // one getblocks page plus overlap from a second peer
    static constexpr int kMaxParentFetchDepthIbd = 2048;  // allow deep historical side-DAG merges during IBD
    static constexpr size_t kMaxParentAsks = 1024;
    static constexpr size_t kMaxParentAsksIbd = 4096;
    static constexpr int64_t kParentAskTimeoutMs = 8000;
    static constexpr int64_t kParentAskGiveUpMs = 24000;  // three getdata retries, then stop
    static constexpr int64_t kFailedParentCooldownMs = 60000;
    static constexpr int64_t kOrphanLogIntervalMs = 1000;
    static constexpr int64_t kOrphanTtlMs = 60000;
    static constexpr int64_t kOrphanIbdTtlMs = 600000;  // keep a DAG IBD batch until parents arrive
    static constexpr int64_t kIbdCatchUpTtlMs = 120000;  // drop a stale catch-up flag if paging stalls
    static constexpr int64_t kBlockRequestTtlMs = 60000;
    static constexpr int64_t kBlockRequestIbdTtlMs = 600000;
    static constexpr int64_t kBlockRequestRetryMs = 8000;
    static constexpr size_t kMaxBlockRequests = 4096;
    static constexpr size_t kMaxBlockRequestsIbd = 16384;
    static constexpr uint64_t kLiveTipGossipWindow = 64;  // one getblocks page
    static constexpr uint64_t kIbdHeightTolerance = 2;
    static constexpr uint64_t kMaxSyncAhead = 512;        // max blocks getblocks may run ahead of local height
    static constexpr int64_t kSyncStallResetMs = 10000;   // rewind stalled IBD cursors after 10s without height advance
    struct OrphanEntry {
        std::vector<uint8_t> raw;
        Hash hash{};
        std::vector<Hash> parents;
        uint64_t from_peer = 0;
        int depth = 0;
        int64_t stored_ms = 0;
        bool scored_unresolved = false;
        bool solicited = false;
    };
    struct ParentAsk {
        int64_t asked_ms = 0;
        int64_t created_ms = 0;
        uint64_t asked_peer = 0;
        std::set<uint64_t> tried;
        int depth = 0;
    };
    std::mutex omu;
    std::map<Hash, OrphanEntry> orphans;
    std::map<Hash, std::set<Hash>> orphans_by_parent;
    std::deque<Hash> orphan_order;
    size_t orphan_bytes = 0;
    std::map<Hash, ParentAsk> parent_asks;
    std::map<Hash, int64_t> failed_parents;  // hashes that never arrived; cooldown before asking again
    struct BlockRequest {
        int64_t asked_ms = 0;
        uint64_t peer = 0;
    };
    std::map<Hash, BlockRequest> requested_blocks;
    int64_t last_req_prune_ms = 0;  // hashes we asked for with getdata
    std::atomic<int64_t> last_solicited_block_ms{0};

    Impl() {
        std::random_device rd;
        local_nonce = (static_cast<uint64_t>(rd()) << 32) ^ rd() ^ static_cast<uint64_t>(mono_ms());
        if (local_nonce == 0) local_nonce = 1;
    }

    // ---------- bookkeeping ----------
    void track(std::thread t) {
        std::lock_guard lock(mu);
        threads.push_back(std::move(t));
    }
    bool claim(const std::string& id) {
        std::lock_guard lock(mu);
        return connected.insert(id).second;
    }
    void release(const std::string& id) {
        std::lock_guard lock(mu);
        connected.erase(id);
    }
    bool reserve_ip(const std::string& ip) {
        std::lock_guard lock(mu);
        int cap = ip.rfind("127.", 0) == 0 ? kMaxPerLoopback : kMaxPerIp;
        if (per_ip[ip] >= cap) return false;
        ++per_ip[ip];
        return true;
    }
    void release_ip(const std::string& ip) {
        std::lock_guard lock(mu);
        auto it = per_ip.find(ip);
        if (it != per_ip.end() && --it->second <= 0) per_ip.erase(it);
    }
    bool ban_exempt_locked(const std::string& ip) const {
        if (ip.empty()) return false;
        if (is_loopback_host(ip)) return true;
        if (ban_exempt_hosts.count(ip)) return true;
        for (const auto& [id, a] : addrs) {
            if (a.configured && (a.ep.host == ip || id == ip)) return true;
        }
        return false;
    }
    void remember_ban_exempt(const std::string& host) {
        if (host.empty()) return;
        std::vector<std::string> resolved;
        if (ipv4_of(host) || is_loopback_host(host)) resolved.push_back(host);
        else resolved = resolve_all(host);
        std::lock_guard lock(mu);
        ban_exempt_hosts.insert(host);
        for (const auto& ip : resolved) {
            ban_exempt_hosts.insert(ip);
            auto it = scores.find(ip);
            if (it != scores.end() && it->second.banned_until != 0) {
                it->second.banned_until = 0;
                dirty = true;
            }
        }
        auto hit = scores.find(host);
        if (hit != scores.end() && hit->second.banned_until != 0) {
            hit->second.banned_until = 0;
            dirty = true;
        }
    }
    void remember_configured_exemptions() {
        std::vector<std::string> configured = cfg.connect;
        configured.insert(configured.end(), cfg.addnode.begin(), cfg.addnode.end());
        configured.insert(configured.end(), cfg.seed_nodes.begin(), cfg.seed_nodes.end());
        remember_ban_exempt("127.0.0.1");
        remember_ban_exempt("::1");
        for (const auto& raw : configured) {
            if (auto ep = parse_endpoint(raw, cfg.default_port)) remember_ban_exempt(ep->host);
        }
    }
    bool banned_locked(const std::string& ip) const {
        if (ban_exempt_locked(ip)) return false;
        auto it = scores.find(ip);
        return it != scores.end() && it->second.banned_until > static_cast<int64_t>(now_ms());
    }
    bool banned(const std::string& ip) const {
        std::lock_guard lock(mu);
        return banned_locked(ip);
    }
    int score_of_locked(const std::string& ip) const {
        auto it = scores.find(ip);
        return it == scores.end() ? 0 : it->second.score;
    }
    // Basic ban scoring: points decay 1 per minute; reaching 100 bans the IP for 24 h.
    // Loopback and explicitly configured/seed peers are scored and may be dropped, but
    // never receive a persisted 24 h ban (IONOS seed peers must not lock each other out).
    void misbehave(const std::shared_ptr<Peer>& p, int points, const std::string& why) {
        bool ban = false;
        bool drop = false;
        bool exempt = false;
        {
            std::lock_guard lock(mu);
            auto& s = scores[p->ip];
            int64_t now = static_cast<int64_t>(now_ms());
            if (s.updated) s.score = std::max<int64_t>(0, s.score - (now - s.updated) / 60000);
            s.updated = now;
            s.score += points;
            exempt = ban_exempt_locked(p->ip);
            if (s.score >= kBanThreshold) {
                drop = true;
                if (exempt) {
                    if (s.banned_until != 0) {
                        s.banned_until = 0;
                        dirty = true;
                    }
                } else if (s.banned_until <= now) {
                    s.banned_until = now + kBanMs;
                    ban = true;
                    dirty = true;
                }
            }
        }
        if (ban) {
            log_line("warn", "p2p: banned " + p->ip + " for 24h (" + why + ")");
        } else if (drop && exempt) {
            log_line("warn", "p2p: dropping exempt peer " + p->ip + " without a 24h ban (" + why + ")");
        }
        if (drop) {
            std::lock_guard w(p->wmu);
            if (p->fd >= 0) ::shutdown(p->fd, SHUT_RDWR);
        }
    }
    bool send(const std::shared_ptr<Peer>& p, const char* cmd, const std::vector<uint8_t>& payload) {
        auto bytes = frame(cfg.magic, cmd, payload);
        if (bytes.size() > 8 * 1024 * 1024) return false;  // bounded send: refuse oversized frames
        std::lock_guard lock(p->wmu);
        if (p->fd < 0) return false;
        if (p->encrypted.load()) {
            if (p->send_nonce == UINT64_MAX) return false;
            auto boxed = p2p_aead_seal(p->send_key, p->send_nonce, bytes.data(), bytes.size());
            std::vector<uint8_t> rec;
            append_u32(rec, static_cast<uint32_t>(boxed.size()));
            rec.insert(rec.end(), boxed.begin(), boxed.end());
            if (!write_all(p->fd, rec.data(), rec.size())) return false;
            p->send_bytes += bytes.size();
            ++p->send_nonce;
            if (p->send_nonce % kP2pRekeyMessages == 0 || p->send_bytes >= kP2pRekeyBytes) {
                p2p_rekey(p->send_key, p->send_nonce);
                p->send_bytes = 0;
            }
            return true;
        }
        return write_all(p->fd, bytes.data(), bytes.size());
    }
    std::vector<std::shared_ptr<Peer>> ready_peers() const {
        std::vector<std::shared_ptr<Peer>> out;
        std::lock_guard lock(mu);
        for (const auto& [id, p] : peers)
            if (p->ready.load()) out.push_back(p);
        return out;
    }
    bool is_recent_bad(const Hash& h) {
        std::lock_guard lock(rmu);
        return recent_bad.count(h) != 0;
    }
    void mark_bad(const Hash& h) {
        std::lock_guard lock(rmu);
        if (recent_bad.emplace(h, mono_ms()).second) recent_order.push_back(h);
        while (recent_order.size() > kRecentMax) {
            recent_bad.erase(recent_order.front());
            recent_order.pop_front();
        }
    }
    // Record that 'peer' announced h. Returns true if we should ask this peer for it now.
    bool claim_inflight(const Hash& h, uint64_t peer) {
        std::lock_guard lock(rmu);
        int64_t now = mono_ms();
        auto it = inflight.find(h);
        if (it == inflight.end()) {
            if (inflight.size() >= 50000) {
                for (auto i = inflight.begin(); i != inflight.end();)
                    i = (now - i->second.created_ms >= kWantGiveUpMs) ? inflight.erase(i) : std::next(i);
                if (inflight.size() >= 50000) return false;
            }
            Want w;
            w.created_ms = now;
            w.requested_ms = now;
            w.asked = peer;
            w.announcers.push_back(peer);
            w.tried.insert(peer);
            inflight.emplace(h, std::move(w));
            return true;
        }
        Want& w = it->second;
        if (w.announcers.size() < 16 && std::find(w.announcers.begin(), w.announcers.end(), peer) == w.announcers.end())
            w.announcers.push_back(peer);
        if (now - w.requested_ms < kGetTxTimeoutMs || w.tried.count(peer)) return false;
        w.requested_ms = now;
        w.asked = peer;
        w.tried.insert(peer);
        return true;
    }

    // Retry timed-out gettx requests from another announcer that is still connected.
    void retry_wants() {
        int64_t now = mono_ms();
        std::vector<std::pair<Hash, uint64_t>> asks;
        std::set<uint64_t> live;
        {
            std::lock_guard lock(mu);
            for (const auto& [id, p] : peers)
                if (p->ready.load()) live.insert(id);
        }
        std::vector<Hash> stale;
        {
            std::lock_guard lock(rmu);
            for (auto& [h, w] : inflight) {
                if (now - w.requested_ms < kGetTxTimeoutMs) continue;
                if (now - w.created_ms > kWantGiveUpMs) {
                    stale.push_back(h);
                    continue;
                }
                uint64_t next = 0;
                for (uint64_t a : w.announcers)
                    if (!w.tried.count(a) && live.count(a)) {
                        next = a;
                        break;
                    }
                if (!next) {
                    // Everyone was tried once: start another round with any live announcer.
                    for (uint64_t a : w.announcers)
                        if (live.count(a) && a != w.asked) {
                            next = a;
                            w.tried.clear();
                            break;
                        }
                }
                if (!next) continue;
                w.tried.insert(next);
                w.asked = next;
                w.requested_ms = now;
                asks.emplace_back(h, next);
            }
            for (const auto& h : stale) inflight.erase(h);
        }
        for (const auto& [h, peer_id] : asks) {
            if (cfg.have_tx && cfg.have_tx(h)) {
                done_inflight(h);
                continue;
            }
            std::shared_ptr<Peer> p;
            {
                std::lock_guard lock(mu);
                auto it = peers.find(peer_id);
                if (it != peers.end()) p = it->second;
            }
            if (p) send_hash_list(p, "gettx", {h}, 1);
        }
    }

    size_t inflight_count() {
        std::lock_guard lock(rmu);
        return inflight.size();
    }
    void done_inflight(const Hash& h) {
        std::lock_guard lock(rmu);
        inflight.erase(h);
    }

    // ---------- address book ----------
    int64_t backoff_ms(const Addr& a) const {
        int f = std::min(a.fails, a.configured ? 4 : 7);
        int64_t base = a.configured ? 5000 : 30000;
        int64_t cap = a.configured ? 60000 : 3600000;
        return std::min<int64_t>(base << f, cap);
    }
    void add_addr_locked(const Endpoint& ep, bool configured) {
        std::string id = ep.str();
        auto it = addrs.find(id);
        if (it != addrs.end()) {
            if (configured) it->second.configured = true;
            return;
        }
        if (addrs.size() >= kMaxKnown) {
            // Evict the worst gossiped entry: never succeeded, most failures.
            auto worst = addrs.end();
            for (auto i = addrs.begin(); i != addrs.end(); ++i) {
                if (i->second.configured || i->second.last_success) continue;
                if (worst == addrs.end() || i->second.fails > worst->second.fails) worst = i;
            }
            if (worst == addrs.end()) return;
            addrs.erase(worst);
        }
        Addr a;
        a.ep = ep;
        a.configured = configured;
        addrs.emplace(id, a);
        dirty = true;
    }
    void add_addr(const Endpoint& ep, bool configured) {
        std::lock_guard lock(mu);
        add_addr_locked(ep, configured);
    }
    void dial_failed(const std::string& id) {
        std::lock_guard lock(mu);
        auto it = addrs.find(id);
        if (it == addrs.end()) return;
        ++it->second.fails;
        it->second.next_try = mono_ms() + backoff_ms(it->second);
    }
    void dial_ok(const std::string& id) {
        dirty = true;
        std::lock_guard lock(mu);
        auto it = addrs.find(id);
        if (it == addrs.end()) return;
        it->second.fails = 0;
        it->second.last_success = static_cast<int64_t>(now_ms());
    }
    // A gossiped address is only accepted if it is an IPv4 literal that can be dialed.
    // Private/loopback addresses are only taken from peers that are themselves private/loopback.
    bool sane_gossip(const std::string& host, uint16_t port, const std::string& from_ip) const {
        if (port == 0) return false;
        auto ip = ipv4_of(host);
        if (!ip || is_never_dialable(*ip)) return false;
        if (is_local_or_private(*ip)) {
            auto src = ipv4_of(from_ip);
            if (!src || !is_local_or_private(*src)) return false;
        }
        return true;
    }

    void load_peers() {
        if (cfg.peers_file.empty()) return;
        std::ifstream in(cfg.peers_file);
        if (!in) return;
        try {
            std::string text((std::istreambuf_iterator<char>(in)), {});
            auto j = nlohmann::json::parse(text);
            std::lock_guard lock(mu);
            if (j.contains("peers") && j["peers"].is_array()) {
                for (const auto& e : j["peers"]) {
                    if (addrs.size() >= kMaxKnown) break;
                    if (!e.is_object() || !e.contains("addr") || !e["addr"].is_string()) continue;
                    auto ep = parse_endpoint(e["addr"].get<std::string>(), cfg.default_port);
                    if (!ep || !ipv4_of(ep->host)) continue;
                    add_addr_locked(*ep, false);
                    auto& a = addrs[ep->str()];
                    if (e.contains("last_success") && e["last_success"].is_number_integer()) a.last_success = e["last_success"].get<int64_t>();
                    if (e.contains("fails") && e["fails"].is_number_integer()) a.fails = std::clamp(e["fails"].get<int>(), 0, 1000);
                }
            }
            if (j.contains("banned") && j["banned"].is_array()) {
                int64_t now = static_cast<int64_t>(now_ms());
                for (const auto& e : j["banned"]) {
                    if (!e.is_object() || !e.contains("ip") || !e["ip"].is_string() || !e.contains("until") || !e["until"].is_number_integer()) continue;
                    int64_t until = e["until"].get<int64_t>();
                    auto ip = e["ip"].get<std::string>();
                    if (until > now && until < now + 2 * kBanMs && ipv4_of(ip) && !is_loopback_host(ip) &&
                        !ban_exempt_locked(ip))
                        scores[ip].banned_until = until;
                }
            }
        } catch (...) {
            log_line("warn", "p2p: ignoring unreadable peers file " + cfg.peers_file);
        }
    }
    void save_peers() {
        if (cfg.peers_file.empty()) return;
        nlohmann::json j = {{"version", 1}, {"peers", nlohmann::json::array()}, {"banned", nlohmann::json::array()}};
        {
            std::lock_guard lock(mu);
            int64_t now = static_cast<int64_t>(now_ms());
            for (const auto& [id, a] : addrs) {
                if (a.self || !ipv4_of(a.ep.host)) continue;
                if (!a.last_success && a.fails >= 10) continue;
                j["peers"].push_back({{"addr", id}, {"last_success", a.last_success}, {"fails", a.fails}});
            }
            for (const auto& [ip, s] : scores)
                if (s.banned_until > now && !ban_exempt_locked(ip))
                    j["banned"].push_back({{"ip", ip}, {"until", s.banned_until}});
        }
        try {
            std::string tmp = cfg.peers_file + ".tmp";
            {
                std::ofstream out(tmp, std::ios::trunc);
                if (!out) return;
                out << j.dump(1) << "\n";
            }
            std::filesystem::rename(tmp, cfg.peers_file);
        } catch (...) {
        }
    }

    // ---------- sessions ----------
    bool spawn_session(int fd, const std::string& peer_name, bool is_inbound, const std::string& dialed_id) {
        auto p = std::make_shared<Peer>();
        p->fd = fd;
        p->name = peer_name;
        p->ip = ip_of(peer_name);
        p->inbound = is_inbound;
        p->dialed = dialed_id;
        p->connected_ms = static_cast<int64_t>(now_ms());
        {
            std::lock_guard lock(mu);
            p->id = next_peer_id++;
            peers[p->id] = p;
        }
        if (is_inbound) ++inbound; else ++outbound;
        ++sessions;
        auto cleanup = [this, p, is_inbound] {
            clear_peer_block_requests(p->id);
            if (cfg.on_peer_disconnected) cfg.on_peer_disconnected(p->id);
            {
                std::lock_guard lock(mu);
                peers.erase(p->id);
            }
            {
                std::lock_guard w(p->wmu);
                if (p->fd >= 0) ::close(p->fd);
                p->fd = -1;
            }
            if (is_inbound) --inbound; else --outbound;
            release_ip(p->ip);
            release(p->name);
            --sessions;
        };
        try {
            std::thread([this, p, cleanup] {
                try {
                    session(p);
                } catch (...) {
                }
                cleanup();
            }).detach();
            return true;
        } catch (...) {
            cleanup();
            return false;
        }
    }

    bool peer_serves_height(const std::shared_ptr<Peer>& p, uint64_t height) const {
        if (!p) return false;
        uint64_t floor_h = p->earliest_height.load();
        return floor_h == 0 || height == 0 || height >= floor_h;
    }

    void send_snapadv(const std::shared_ptr<Peer>& p) {
        if (!p || !cfg.snapshot_advertisement) return;
        try {
            auto ad = cfg.snapshot_advertisement();
            send(p, "snapadv", ad.to_bytes());
        } catch (...) {
        }
    }

    void ask_blocks(const std::shared_ptr<Peer>& p, uint64_t from) {
        uint64_t first_needed = from + 1;
        if (!peer_serves_height(p, first_needed)) return;
        std::vector<uint8_t> ask;
        append_u64(ask, from);
        p->paused_cursor = -1;
        p->cursor = static_cast<int64_t>(from);
        p->cursor_ms = mono_ms();
        p->awaiting_inv = true;
        send(p, "getblocks", ask);
    }

    void resume_paused_peers() {
        if (hold_sync.load()) return;
        const uint64_t limit = local_height() + kMaxSyncAhead;
        for (const auto& p : ready_peers()) {
            int64_t next = p->paused_cursor.load();
            if (next < 0 || p->awaiting_inv.load()) continue;
            if (static_cast<uint64_t>(next) <= limit) {
                if (p->paused_cursor.compare_exchange_strong(next, -1)) {
                    ask_blocks(p, static_cast<uint64_t>(next));
                }
            }
        }
    }

    void send_hash_list(const std::shared_ptr<Peer>& p, const char* cmd, const std::vector<Hash>& hashes, size_t chunk) {
        for (size_t i = 0; i < hashes.size(); i += chunk) {
            size_t n = std::min(chunk, hashes.size() - i);
            std::vector<uint8_t> out;
            append_u32(out, static_cast<uint32_t>(n));
            for (size_t k = 0; k < n; ++k) out.insert(out.end(), hashes[i + k].begin(), hashes[i + k].end());
            if (!send(p, cmd, out)) return;
        }
    }

    void handle_tx(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& raw) {
        p->refill(mono_ms());
        if (raw.size() > kMaxTxBytes) {
            misbehave(p, 20, "oversized tx");
            return;
        }
        if (p->tx_tokens < 1.0) {  // per-peer tx rate limit
            if (++p->dropped % 100 == 0) misbehave(p, 5, "tx flood");
            return;
        }
        p->tx_tokens -= 1.0;
        ++p->txs;
        if (!cfg.on_tx) return;
        Hash h{};
        TxVerdict v = TxVerdict::Invalid;
        try {
            v = cfg.on_tx(raw, p->id, h);
        } catch (...) {
            v = TxVerdict::Invalid;
        }
        if (h != Hash{}) {
            p->remember(h);
            done_inflight(h);
        }
        switch (v) {
            case TxVerdict::Accepted:
            case TxVerdict::ConflictNew:
                announce(h, p->id);
                break;
            case TxVerdict::Known:
                break;
            case TxVerdict::Rejected:
                if (h != Hash{}) mark_bad(h);
                break;
            case TxVerdict::Deferred:
                break;
            case TxVerdict::Invalid:
                if (h != Hash{}) mark_bad(h);
                misbehave(p, 10, "invalid tx");
                break;
        }
    }

    void handle_txinv(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        if (payload.size() < 4) return;
        uint32_t n = read_u32(payload.data());
        if (n > kMaxTxInv || payload.size() != 4 + static_cast<size_t>(n) * 32) {
            misbehave(p, 20, "bad txinv");
            return;
        }
        p->refill(mono_ms());
        if (p->inv_tokens < n) {
            if (++p->dropped % 100 == 0) misbehave(p, 5, "txinv flood");
            return;
        }
        p->inv_tokens -= n;
        std::vector<Hash> want;
        for (uint32_t i = 0; i < n; ++i) {
            Hash h{};
            std::memcpy(h.data(), payload.data() + 4 + i * 32, 32);
            p->remember(h);
            if (cfg.tx_seen) cfg.tx_seen(h, p->id);
            if (is_recent_bad(h)) continue;
            if (cfg.have_tx && cfg.have_tx(h)) continue;
            if (!claim_inflight(h, p->id)) continue;
            want.push_back(h);
        }
        if (!want.empty()) send_hash_list(p, "gettx", want, kMaxTxInv);
    }

    void handle_gettx(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        if (payload.size() < 4) return;
        uint32_t n = read_u32(payload.data());
        if (n > kMaxTxInv || payload.size() != 4 + static_cast<size_t>(n) * 32) {
            misbehave(p, 20, "bad gettx");
            return;
        }
        for (uint32_t i = 0; i < n && !stop.load(); ++i) {
            Hash h{};
            std::memcpy(h.data(), payload.data() + 4 + i * 32, 32);
            if (!cfg.tx_bytes) break;
            if (auto raw = cfg.tx_bytes(h)) {
                p->remember(h);
                if (!send(p, "tx", *raw)) return;
            }
        }
    }

    bool finish_compact(const std::shared_ptr<Peer>& p, PendingCompact& pending) {
        Block block = pending.view.header;
        block.txs.clear();
        for (auto& slot : pending.slots) {
            if (!slot) return false;
            block.txs.push_back(*slot);
        }
        if (!cfg.on_block) return false;
        BlockVerdict v = handle_block_bytes(p, block.to_bytes(), true);
        return v == BlockVerdict::Ok || v == BlockVerdict::Orphan;
    }

    bool have_block(const Hash& h) const {
        if (cfg.have_block) return cfg.have_block(h);
        return cfg.block_bytes && cfg.block_bytes(h).has_value();
    }

    void prune_block_requests_locked(int64_t now, bool ibd, bool force = false) {
        const int64_t ttl = ibd ? kBlockRequestIbdTtlMs : kBlockRequestTtlMs;
        const size_t cap = ibd ? kMaxBlockRequestsIbd : kMaxBlockRequests;
        if (!force && requested_blocks.size() <= cap && now - last_req_prune_ms < 1000) return;
        last_req_prune_ms = now;
        for (auto it = requested_blocks.begin(); it != requested_blocks.end();) {
            if (now - it->second.asked_ms > ttl) it = requested_blocks.erase(it);
            else ++it;
        }
        while (requested_blocks.size() > cap) {
            auto oldest = requested_blocks.begin();
            for (auto it = requested_blocks.begin(); it != requested_blocks.end(); ++it)
                if (it->second.asked_ms < oldest->second.asked_ms) oldest = it;
            requested_blocks.erase(oldest);
        }
    }
    void clear_peer_block_requests(uint64_t peer_id) {
        std::lock_guard lock(omu);
        for (auto it = requested_blocks.begin(); it != requested_blocks.end();) {
            if (it->second.peer == peer_id) it = requested_blocks.erase(it);
            else ++it;
        }
    }
    void clear_stale_block_requests(int64_t now) {
        std::lock_guard lock(omu);
        for (auto it = requested_blocks.begin(); it != requested_blocks.end();) {
            if (now - it->second.asked_ms >= kBlockRequestRetryMs) it = requested_blocks.erase(it);
            else ++it;
        }
    }
    void note_block_requests(const std::vector<Hash>& hashes, uint64_t peer) {
        const bool ibd = ibd_sync_active();
        std::lock_guard lock(omu);
        int64_t now = mono_ms();
        for (const auto& h : hashes) requested_blocks[h] = BlockRequest{now, peer};
        prune_block_requests_locked(now, ibd);
    }
    bool block_request_in_flight(const Hash& h) {
        std::lock_guard lock(omu);
        int64_t now = mono_ms();
        auto it = requested_blocks.find(h);
        return it != requested_blocks.end() && now - it->second.asked_ms < kBlockRequestRetryMs;
    }
    bool take_block_request(const Hash& h) {
        if (h == Hash{}) return false;
        std::lock_guard lock(omu);
        return requested_blocks.erase(h) != 0;
    }
    bool node_in_ibd() {
        for (const auto& p : ready_peers())
            if (peer_in_ibd(p)) return true;
        return false;
    }
    std::optional<uint64_t> median_peer_height() const {
        std::vector<uint64_t> heights;
        for (const auto& p : ready_peers()) heights.push_back(p->est_height.load());
        if (heights.empty()) return std::nullopt;
        std::sort(heights.begin(), heights.end());
        return heights[(heights.size() - 1) / 2];
    }
    bool behind_median_peers() const {
        auto median = median_peer_height();
        return median && local_height() + kIbdHeightTolerance < *median;
    }
    // Honest IBD: we are behind the peer median and either paging or recently
    // received a block we asked for. A forked peer that only floods unsolicited
    // orphans never refreshes this, so synced-node scoring still applies after
    // catch-up stalls.
    bool ibd_sync_active() {
        if (node_in_ibd()) return true;
        if (!behind_median_peers()) return false;
        int64_t last = last_solicited_block_ms.load();
        return last != 0 && mono_ms() - last <= kIbdCatchUpTtlMs;
    }
    bool peer_ibd_sync(const std::shared_ptr<Peer>& p) {
        if (peer_in_ibd(p) || ibd_sync_active()) return true;
        return false;
    }
    void note_solicited_ibd_progress(const std::shared_ptr<Peer>& p) {
        int64_t now = mono_ms();
        last_solicited_block_ms = now;
        if (!behind_median_peers() && !p->catching_up.load()) return;
        p->catching_up = true;
        p->last_ibd_progress_ms = now;
    }
    static std::vector<Hash> parents_of_raw(const std::vector<uint8_t>& raw) {
        Block block = Block::from_bytes(raw);
        if (!block.parent_hashes.empty()) return block.parent_hashes;
        if (block.parent != Hash{}) return {block.parent};
        return {};
    }

    void note_peer_height(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& raw) {
        try {
            Block block = Block::from_bytes(raw);
            if (block.height > p->est_height.load()) p->est_height = block.height;
        } catch (...) {
        }
    }

    uint64_t local_height() const { return cfg.height ? cfg.height() : 0; }

    void note_ibd_progress(const std::shared_ptr<Peer>& p) {
        // Start catch-up on the first multi-hash inv of unknown blocks. Do not refresh
        // the timer merely because a peer keeps advertising hashes that never connect:
        // a forked miner answering getblocks would otherwise stay "in IBD" forever and
        // skip orphan scoring. Accepted blocks refresh the timer in handle_block_bytes.
        if (!p->catching_up.load()) {
            p->catching_up = true;
            p->last_ibd_progress_ms = mono_ms();
        }
    }

    bool peer_in_ibd(const std::shared_ptr<Peer>& p) {
        if (!p || !p->catching_up.load()) return false;
        int64_t last = p->last_ibd_progress_ms.load();
        if (last == 0 || mono_ms() - last > kIbdCatchUpTtlMs) {
            p->catching_up = false;
            return false;
        }
        return true;
    }

    bool peer_far_behind(const std::shared_ptr<Peer>& p, uint64_t tip_height) const {
        return p->est_height.load() + kLiveTipGossipWindow < tip_height;
    }

    bool far_ahead_of_local(const std::vector<uint8_t>& raw) const {
        try {
            return Block::from_bytes(raw).height > local_height() + static_cast<uint64_t>(kMaxParentFetchDepth);
        } catch (...) {
            return false;
        }
    }

    bool parent_recently_failed(const Hash& parent) {
        std::lock_guard lock(omu);
        auto it = failed_parents.find(parent);
        if (it == failed_parents.end()) return false;
        if (mono_ms() - it->second >= kFailedParentCooldownMs) {
            failed_parents.erase(it);
            return false;
        }
        return true;
    }

    void ask_parent(const std::shared_ptr<Peer>& preferred, const Hash& parent, int depth) {
        const bool ibd = ibd_sync_active();
        const int max_depth = ibd ? kMaxParentFetchDepthIbd : kMaxParentFetchDepth;
        if (have_block(parent) || depth > max_depth) return;
        if (!ibd && parent_recently_failed(parent)) return;
        std::shared_ptr<Peer> target = preferred;
        {
            std::lock_guard lock(omu);
            int64_t now = mono_ms();
            auto it = parent_asks.find(parent);
            if (it == parent_asks.end()) {
                const size_t cap = ibd ? kMaxParentAsksIbd : kMaxParentAsks;
                if (parent_asks.size() >= cap) return;
                it = parent_asks.emplace(parent, ParentAsk{}).first;
                it->second.created_ms = now;
            }
            auto& ask = it->second;
            if (ask.asked_ms && now - ask.asked_ms < kParentAskTimeoutMs) return;
            ask.asked_ms = now;
            ask.depth = std::max(ask.depth, depth);
            if (target) ask.tried.insert(target->id);
            ask.asked_peer = target ? target->id : 0;
        }
        if (!target) {
            uint64_t need_h = local_height() + 1;
            auto peers_now = ready_peers();
            for (const auto& cand : peers_now) {
                if (peer_serves_height(cand, need_h)) {
                    target = cand;
                    break;
                }
            }
        }
        if (!target) return;
        note_block_requests({parent}, target->id);
        send_hash_list(target, "getdata", {parent}, 1);
    }

    void drop_orphan_locked(const Hash& hash) {
        auto it = orphans.find(hash);
        if (it == orphans.end()) return;
        orphan_bytes -= std::min(orphan_bytes, it->second.raw.size());
        for (const auto& p : it->second.parents) {
            auto pit = orphans_by_parent.find(p);
            if (pit == orphans_by_parent.end()) continue;
            pit->second.erase(hash);
            if (pit->second.empty()) orphans_by_parent.erase(pit);
        }
        orphans.erase(it);
        while (!orphan_order.empty() && !orphans.count(orphan_order.front())) orphan_order.pop_front();
    }

    bool orphan_waiting_on_parent_ask_locked(const OrphanEntry& orphan) const {
        for (const auto& parent : orphan.parents) {
            if (parent_asks.count(parent)) return true;
        }
        return false;
    }

    void evict_orphans_locked(bool ibd) {
        int64_t now = mono_ms();
        const size_t max_n = ibd ? kMaxOrphansIbd : kMaxOrphans;
        const size_t max_b = ibd ? kMaxOrphanBytesIbd : kMaxOrphanBytes;
        const int64_t ttl = ibd ? kOrphanIbdTtlMs : kOrphanTtlMs;
        auto drop_one = [&](bool prefer_unsolicited, bool spare_waiting) {
            while (!orphan_order.empty() && !orphans.count(orphan_order.front())) orphan_order.pop_front();
            if (orphan_order.empty()) return false;
            Hash victim = orphan_order.front();
            if (prefer_unsolicited || spare_waiting) {
                bool found = false;
                for (const auto& hash : orphan_order) {
                    auto it = orphans.find(hash);
                    if (it == orphans.end()) continue;
                    if (prefer_unsolicited && it->second.solicited) continue;
                    if (spare_waiting && it->second.solicited && orphan_waiting_on_parent_ask_locked(it->second))
                        continue;
                    victim = hash;
                    found = true;
                    break;
                }
                if (!found) victim = orphan_order.front();
            }
            drop_orphan_locked(victim);
            return true;
        };
        while (!orphan_order.empty() && !orphans.count(orphan_order.front())) orphan_order.pop_front();
        while (!orphans.empty()) {
            while (!orphan_order.empty() && !orphans.count(orphan_order.front())) orphan_order.pop_front();
            bool over_cap = orphans.size() > max_n || orphan_bytes > max_b;
            bool expired = false;
            if (!orphan_order.empty()) {
                auto it = orphans.find(orphan_order.front());
                expired = it != orphans.end() && now - it->second.stored_ms > ttl;
            }
            if (!over_cap && !expired) break;
            if (expired && !over_cap) {
                drop_orphan_locked(orphan_order.front());
                continue;
            }
            if (!drop_one(true, ibd)) break;
        }
        const int64_t ask_ttl = ibd ? kOrphanIbdTtlMs : kOrphanTtlMs;
        for (auto it = parent_asks.begin(); it != parent_asks.end();) {
            if (now - it->second.created_ms > ask_ttl) it = parent_asks.erase(it);
            else ++it;
        }
        for (auto it = failed_parents.begin(); it != failed_parents.end();) {
            if (now - it->second >= kFailedParentCooldownMs) it = failed_parents.erase(it);
            else ++it;
        }
    }

    bool store_orphan(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& raw, int depth,
                      bool solicited = false) {
        const bool ibd = ibd_sync_active() || solicited;
        if (depth > kMaxParentFetchDepth && !ibd) return false;
        Block block;
        try {
            block = Block::from_bytes(raw);
        } catch (...) {
            return false;
        }
        Hash hash = block.hash();
        auto parents = parents_of_raw(raw);
        if (parents.empty()) return false;
        if (!ibd) {
            for (const auto& parent : parents) {
                if (!have_block(parent) && parent_recently_failed(parent)) return false;
            }
        }
        std::lock_guard lock(omu);
        if (orphans.count(hash)) return true;
        orphans[hash] = OrphanEntry{raw, hash, parents, p->id, depth, mono_ms(), false, solicited || ibd};
        orphan_order.push_back(hash);
        orphan_bytes += raw.size();
        for (const auto& parent : parents) orphans_by_parent[parent].insert(hash);
        evict_orphans_locked(ibd);
        if (orphans.count(hash) != 0) return true;
        // The new orphan lost a cap race. During IBD drop an unsolicited entry and keep this one
        // so a requested DAG parent cannot disappear before the rest of the batch arrives.
        if ((solicited || ibd) && !orphans.empty()) {
            evict_orphans_locked(true);
            if (!orphans.count(hash)) {
                orphans[hash] = OrphanEntry{raw, hash, parents, p->id, depth, mono_ms(), false, true};
                orphan_order.push_back(hash);
                orphan_bytes += raw.size();
                for (const auto& parent : parents) orphans_by_parent[parent].insert(hash);
                evict_orphans_locked(true);
            }
        }
        return orphans.count(hash) != 0;
    }

    void request_missing_parents(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& raw, int depth) {
        std::vector<Hash> parents;
        try {
            parents = parents_of_raw(raw);
        } catch (...) {
            return;
        }
        for (const auto& parent : parents) {
            if (!have_block(parent)) ask_parent(p, parent, depth + 1);
        }
    }

    void resolve_orphans_for(const Hash& parent) {
        std::vector<OrphanEntry> candidates;
        {
            std::lock_guard lock(omu);
            parent_asks.erase(parent);
            failed_parents.erase(parent);
            requested_blocks.erase(parent);
            auto it = orphans_by_parent.find(parent);
            if (it == orphans_by_parent.end()) return;
            std::vector<Hash> kids(it->second.begin(), it->second.end());
            for (const auto& kid : kids) {
                auto oit = orphans.find(kid);
                if (oit != orphans.end()) candidates.push_back(oit->second);
            }
        }
        std::vector<OrphanEntry> ready;
        for (auto& entry : candidates) {
            bool all = true;
            for (const auto& p : entry.parents)
                if (!have_block(p)) {
                    all = false;
                    break;
                }
            if (all) ready.push_back(std::move(entry));
        }
        for (auto& entry : ready) {
            {
                std::lock_guard lock(omu);
                drop_orphan_locked(entry.hash);
            }
            auto peer = peer_by_id(entry.from_peer);
            if (!peer) {
                auto live = ready_peers();
                if (!live.empty()) peer = live.front();
            }
            if (!peer || !cfg.on_block) continue;
            BlockVerdict v = BlockVerdict::Invalid;
            try {
                v = cfg.on_block(entry.raw);
            } catch (...) {
            }
            if (v == BlockVerdict::Ok) {
                Hash accepted{};
                try {
                    accepted = Block::from_bytes(entry.raw).hash();
                } catch (...) {
                }
                if (accepted != Hash{}) resolve_orphans_for(accepted);
            } else if (v == BlockVerdict::Orphan) {
                store_orphan(peer, entry.raw, entry.depth + 1, entry.solicited);
                request_missing_parents(peer, entry.raw, entry.depth + 1);
            } else if (v == BlockVerdict::Invalid) {
                misbehave(peer, 10, "invalid orphan block");
            } else if (v == BlockVerdict::BadBody) {
                misbehave(peer, 10, "orphan block body mismatch");
            }
        }
    }

    std::shared_ptr<Peer> peer_by_id(uint64_t id) {
        std::lock_guard lock(mu);
        auto it = peers.find(id);
        return it == peers.end() ? nullptr : it->second;
    }

    bool allow_orphan(const std::shared_ptr<Peer>& p) {
        p->refill_orphans(mono_ms());
        if (p->orphan_tokens >= 1.0) {
            p->orphan_tokens -= 1.0;
            return true;
        }
        if (++p->orphan_dropped % 10 == 0) misbehave(p, 5, "orphan block flood");
        return false;
    }

    BlockVerdict handle_block_bytes(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload,
                                    bool announced = false) {
        (void)announced;
        ++p->blocks;
        if (cfg.on_backfill_block && cfg.on_backfill_block(payload)) {
            return BlockVerdict::Ok;
        }
        Hash hash{};
        try {
            hash = Block::from_bytes(payload).hash();
        } catch (...) {
        }
        bool solicited = take_block_request(hash);
        if (solicited) note_solicited_ibd_progress(p);
        if (hash != Hash{} && have_block(hash)) return BlockVerdict::Ok;
        BlockVerdict v = BlockVerdict::Invalid;
        try {
            v = cfg.on_block(payload);
        } catch (...) {
        }
        if (v == BlockVerdict::Orphan) {
            bool catching_up = peer_ibd_sync(p);
            // Blocks we asked for (IBD pages, parent fetches, inv replies) are expected to
            // arrive out of order, especially with several peers paging at once. They must
            // not spend the unsolicited-orphan flood budget or be dropped mid-sync.
            // During honest IBD, live DAG tips and out-of-order parents are also expected:
            // selected-chain paging does not deliver merge parents, so those blocks look
            // like orphans until getdata fills the missing hashes.
            bool expected = solicited || catching_up;
            if (!expected && !allow_orphan(p)) return v;
            int depth = 0;
            if (hash != Hash{}) {
                std::lock_guard lock(omu);
                auto it = parent_asks.find(hash);
                if (it != parent_asks.end()) depth = it->second.depth;
            }
            // During IBD the peer's live tip is thousands of blocks ahead. Walking those
            // parents cannot connect until getblocks delivers the intervening chain.
            // Solicited blocks are kept: we already asked for them, and paging may have
            // moved on, so dropping them would stall catch-up.
            if (!solicited && catching_up && far_ahead_of_local(payload)) {
                log_line("info", "p2p: deferring far-ahead block from " + p->ip + " until IBD reaches it");
                return v;
            }
            bool already = false;
            if (hash != Hash{}) {
                std::lock_guard lock(omu);
                already = orphans.count(hash) != 0;
            }
            if (already) return v;
            if (store_orphan(p, payload, depth, solicited || catching_up)) request_missing_parents(p, payload, depth);
            else if (!catching_up) misbehave(p, 10, "unresolvable orphan block");
            int64_t now = mono_ms();
            if (now - p->last_orphan_log_ms >= kOrphanLogIntervalMs) {
                p->last_orphan_log_ms = now;
                log_line("info", "p2p: orphan block from " + p->ip + "; requesting missing DAG parents");
            }
        } else if (v == BlockVerdict::Ok) {
            note_peer_height(p, payload);
            if (hash != Hash{}) resolve_orphans_for(hash);
            resume_paused_peers();
            if (solicited) note_solicited_ibd_progress(p);
            else if (p->catching_up.load()) p->last_ibd_progress_ms = mono_ms();
        } else if (v == BlockVerdict::Invalid) {
            misbehave(p, 10, "invalid block");
        } else if (v == BlockVerdict::BadBody) {
            // Same price as an invalid block, but nothing is cached about the hash. The real block
            // will come from another peer through the normal inv/getblocks path.
            misbehave(p, 10, "block body does not match its header (mutated)");
        }
        return v;
    }

    void retry_parent_asks() {
        int64_t now = mono_ms();
        std::vector<std::pair<Hash, ParentAsk>> due;
        struct UnresolvedOrphan {
            Hash hash{};
            uint64_t from_peer = 0;
            std::vector<Hash> parents;
        };
        std::vector<UnresolvedOrphan> unresolved;
        const bool ibd = ibd_sync_active();
        {
            std::lock_guard lock(omu);
            evict_orphans_locked(ibd);
            for (auto& [hash, ask] : parent_asks) {
                if (now - ask.asked_ms < kParentAskTimeoutMs) continue;
                due.push_back({hash, ask});
            }
            for (auto& [hash, orphan] : orphans) {
                if (orphan.scored_unresolved) continue;
                if (now - orphan.stored_ms < kParentAskTimeoutMs * 2) continue;
                unresolved.push_back({hash, orphan.from_peer, orphan.parents});
                orphan.scored_unresolved = true;
            }
        }
        due.erase(std::remove_if(due.begin(), due.end(),
                                 [&](const auto& item) { return have_block(item.first); }),
                  due.end());
        {
            std::vector<UnresolvedOrphan> still;
            for (auto& item : unresolved) {
                bool missing = false;
                for (const auto& parent : item.parents)
                    if (!have_block(parent)) missing = true;
                if (missing) still.push_back(std::move(item));
            }
            unresolved.swap(still);
        }
        auto live = ready_peers();
        std::vector<Hash> give_up;
        for (auto& [hash, ask] : due) {
            const bool expired = ask.created_ms != 0 && now - ask.created_ms >= kParentAskGiveUpMs;
            std::shared_ptr<Peer> next;
            for (const auto& p : live) {
                if (ask.tried.count(p->id)) continue;
                next = p;
                break;
            }
            // During IBD keep asking: paging may still deliver the parent. A synced
            // node retries the same peer only until the give-up deadline.
            if (!next && !live.empty() && (ibd || !expired)) next = live.front();
            if (!next || (!ibd && expired)) {
                if (!ibd) give_up.push_back(hash);
                continue;
            }
            {
                std::lock_guard lock(omu);
                auto it = parent_asks.find(hash);
                if (it == parent_asks.end()) continue;
                it->second.asked_ms = now;
                it->second.tried.insert(next->id);
                it->second.asked_peer = next->id;
            }
            note_block_requests({hash}, next->id);
            send_hash_list(next, "getdata", {hash}, 1);
        }
        for (const auto& hash : give_up) {
            uint64_t from_peer = 0;
            std::vector<Hash> drop;
            {
                std::lock_guard lock(omu);
                auto ait = parent_asks.find(hash);
                if (ait != parent_asks.end()) {
                    from_peer = ait->second.asked_peer;
                    parent_asks.erase(ait);
                }
                failed_parents[hash] = now;
                requested_blocks.erase(hash);
                auto oit = orphans_by_parent.find(hash);
                if (oit != orphans_by_parent.end()) drop.assign(oit->second.begin(), oit->second.end());
                for (const auto& kid : drop) drop_orphan_locked(kid);
            }
            auto p = peer_by_id(from_peer);
            if (p && !peer_ibd_sync(p)) misbehave(p, 10, "requested DAG parent never arrived");
        }
        for (const auto& item : unresolved) {
            auto p = peer_by_id(item.from_peer);
            if (!p) continue;
            if (peer_ibd_sync(p)) {
                // Catch-up orphans stay unscored. Recheck after IBD so a later stall can still ban.
                std::lock_guard lock(omu);
                auto it = orphans.find(item.hash);
                if (it != orphans.end()) {
                    it->second.scored_unresolved = false;
                    it->second.stored_ms = now;
                }
                continue;
            }
            misbehave(p, 10, "orphan parents stayed unknown");
        }
    }

    void handle_cmpctblock(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        CompactView view;
        try {
            view = decode_compact_block(payload);
        } catch (...) {
            misbehave(p, 20, "bad cmpctblock");
            return;
        }
        ++compact_recv;
        Hash hash = view.header.hash();
        p->remember(hash);
        if (have_block(hash)) return;
        std::map<std::array<uint8_t, 6>, std::vector<Transaction>> pool;
        auto consider = [&](const Transaction& tx) {
            pool[short_txid(view.k0, view.k1, tx.hash())].push_back(tx);
        };
        if (cfg.mempool_txs)
            for (const auto& tx : cfg.mempool_txs()) consider(tx);
        PendingCompact pending;
        pending.view = view;
        pending.slots.resize(view.shorts.size());
        pending.peer = p->id;
        pending.asked_ms = mono_ms();
        for (uint32_t i = 0; i < view.shorts.size(); ++i) {
            if (auto it = view.prefilled.find(i); it != view.prefilled.end()) {
                pending.slots[i] = it->second;
                continue;
            }
            auto hit = pool.find(view.shorts[i]);
            if (hit != pool.end() && hit->second.size() == 1) pending.slots[i] = hit->second.front();
            else pending.missing.push_back(i);
        }
        if (pending.missing.empty()) {
            ++mempool_hits;
            finish_compact(p, pending);
            return;
        }
        std::vector<uint8_t> req;
        req.insert(req.end(), hash.begin(), hash.end());
        append_u32(req, static_cast<uint32_t>(pending.missing.size()));
        for (auto idx : pending.missing) append_u32(req, idx);
        {
            std::lock_guard lock(rmu);
            const int64_t now = mono_ms();
            for (auto it = pending_compact.begin(); it != pending_compact.end();) {
                if (now - it->second.asked_ms > kPendingCompactTtlMs) it = pending_compact.erase(it);
                else ++it;
            }
            while (pending_compact.size() >= kMaxPendingCompact) pending_compact.erase(pending_compact.begin());
            pending_compact[{p->id, hash}] = pending;
        }
        send(p, "getblocktxn", req);
    }

    void handle_getblocktxn(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        if (payload.size() < 36 || !cfg.block_bytes) return;
        Hash hash{};
        std::memcpy(hash.data(), payload.data(), 32);
        uint32_t n = read_u32(payload.data() + 32);
        if (n > 10000 || payload.size() != 36 + static_cast<size_t>(n) * 4) {
            misbehave(p, 20, "bad getblocktxn");
            return;
        }
        auto raw = cfg.block_bytes(hash);
        if (!raw) return;
        Block block;
        try {
            block = Block::from_bytes(*raw);
        } catch (...) {
            return;
        }
        if (n > block.txs.size()) {
            misbehave(p, 20, "getblocktxn count exceeds block tx count");
            return;
        }
        std::vector<uint8_t> out;
        out.reserve(std::min<size_t>(kMaxBlockTxnBytes, 36 + static_cast<size_t>(n) * 256));
        out.insert(out.end(), hash.begin(), hash.end());
        append_u32(out, n);
        uint32_t prev_idx = 0;
        for (uint32_t i = 0; i < n; ++i) {
            uint32_t idx = read_u32(payload.data() + 36 + i * 4);
            if (idx >= block.txs.size() || (i > 0 && idx <= prev_idx)) {
                misbehave(p, 20, "getblocktxn index invalid or duplicate");
                return;
            }
            prev_idx = idx;
            auto tx = block.txs[idx].to_bytes();
            if (out.size() + 8 + tx.size() > kMaxBlockTxnBytes) {
                misbehave(p, 20, "getblocktxn response exceeds 2MB cap");
                return;
            }
            append_u32(out, idx);
            append_u32(out, static_cast<uint32_t>(tx.size()));
            out.insert(out.end(), tx.begin(), tx.end());
        }
        send(p, "blocktxn", out);
    }

    void handle_blocktxn(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        if (payload.size() < 36) return;
        Hash hash{};
        std::memcpy(hash.data(), payload.data(), 32);
        PendingCompact pending;
        {
            std::lock_guard lock(rmu);
            auto it = pending_compact.find({p->id, hash});
            if (it == pending_compact.end()) return;
            pending = std::move(it->second);
            pending_compact.erase(it);
        }
        try {
            Reader r(payload.data() + 32, payload.size() - 32);
            auto n = r.u32();
            if (n > 10000) throw Error("bad blocktxn");
            for (uint32_t i = 0; i < n; ++i) {
                auto idx = r.u32();
                auto len = r.u32();
                if (idx >= pending.slots.size() || len > 1'000'000) throw Error("bad blocktxn index");
                pending.slots[idx] = Transaction::from_bytes(r.bytes(len));
            }
        } catch (...) {
            misbehave(p, 20, "bad blocktxn");
            return;
        }
        for (const auto& slot : pending.slots)
            if (!slot) {
                misbehave(p, 10, "incomplete blocktxn");
                return;
            }
        ++missing_recoveries;
        finish_compact(p, pending);
    }

    void send_compact_or_inv(const std::shared_ptr<Peer>& p, const Hash& hash) {
        if (p->version.load() >= 3 && cfg.block_bytes) {
            if (auto raw = cfg.block_bytes(hash)) {
                try {
                    Block block = Block::from_bytes(*raw);
                    if (send(p, "cmpctblock", encode_compact_block(block))) {
                        ++compact_sent;
                        p->remember(hash);
                        return;
                    }
                } catch (...) {
                }
            }
        }
        std::vector<uint8_t> inv;
        append_u32(inv, 1);
        inv.insert(inv.end(), hash.begin(), hash.end());
        send(p, "inv", inv);
    }

    void handle_addr(const std::shared_ptr<Peer>& p, const std::vector<uint8_t>& payload) {
        int64_t now = mono_ms();
        if (p->last_addr && now - p->last_addr < 10000) return;  // one addr message per 10 s per peer
        p->last_addr = now;
        size_t i = 4;
        size_t taken = 0;
        while (i < payload.size() && taken < kMaxAddrEntries) {
            auto start = payload.begin() + static_cast<std::ptrdiff_t>(i);
            auto zero = std::find(start, payload.end(), 0);
            if (zero == payload.end() || zero + 3 > payload.end()) break;
            std::string host(start, zero);
            size_t at = static_cast<size_t>(zero - payload.begin()) + 1;
            uint16_t port = payload[at] | (uint16_t(payload[at + 1]) << 8);
            i = at + 2;
            ++taken;
            if (host.size() > 64) continue;
            if (sane_gossip(host, port, p->ip)) add_addr({host, port}, false);
        }
    }

    void reply_addr(const std::shared_ptr<Peer>& p) {
        int64_t nowm = mono_ms();
        if (p->last_getaddr_reply && nowm - p->last_getaddr_reply < 60000) return;  // at most once a minute per peer
        p->last_getaddr_reply = nowm;
        std::vector<Endpoint> out;
        {
            std::lock_guard lock(mu);
            int64_t now = static_cast<int64_t>(now_ms());
            std::set<std::string> seen;
            auto push = [&](const Endpoint& ep) {
                if (out.size() >= kAddrReply) return;
                if (ep.host == p->ip && p->listen_port.load() == ep.port) return;  // do not echo the asker
                if (!ipv4_of(ep.host)) return;
                if (seen.insert(ep.str()).second) out.push_back(ep);
            };
            // Live peers first: outbound endpoints we reached, and inbound peers' advertised ports.
            for (const auto& [id, q] : peers) {
                if (!q->ready.load()) continue;
                if (!q->inbound) {
                    if (auto ep = parse_endpoint(q->dialed, cfg.default_port)) push(*ep);
                } else if (q->listen_port.load()) {
                    push({q->ip, q->listen_port.load()});
                }
            }
            for (const auto& [id, a] : addrs)
                if (!a.self && a.last_success && now - a.last_success < 24LL * 3600 * 1000) push(a.ep);
        }
        std::vector<uint8_t> addr;
        append_u32(addr, static_cast<uint32_t>(out.size()));
        for (const auto& ep : out) {
            addr.insert(addr.end(), ep.host.begin(), ep.host.end());
            addr.push_back(0);
            append_u16(addr, ep.port);
        }
        send(p, "addr", addr);
    }

    void queue_sync(uint64_t peer_id) {
        {
            std::lock_guard lock(qmu);
            sync_jobs.push_back(peer_id);
        }
        qcv.notify_one();
    }

    bool identity_pinned(const std::shared_ptr<Peer>& p, const Pubkey& id) const {
        if (cfg.identity_pins.empty()) return true;
        std::string hex = hex_encode(id);
        std::string ep = p->inbound ? p->name : p->dialed;
        bool any_for_peer = false;
        for (const auto& pin : cfg.identity_pins) {
            auto eq = pin.find('=');
            if (eq == std::string::npos) {
                if (pin == hex) return true;
                continue;
            }
            if (pin.substr(0, eq) == ep || pin.substr(0, eq) == p->ip) {
                any_for_peer = true;
                if (pin.substr(eq + 1) == hex) return true;
            }
        }
        // A bare identity pin list requires a match. host:port pins apply only to that peer.
        if (!any_for_peer) {
            for (const auto& pin : cfg.identity_pins)
                if (pin.find('=') == std::string::npos) return false;
            return true;
        }
        return false;
    }

    bool read_plain_frame(int fd, std::string& name, std::vector<uint8_t>& payload, const std::shared_ptr<Peer>& p) {
        uint8_t hdr[24];
        if (!read_all(fd, hdr, 24)) return false;
        if (!std::equal(cfg.magic.begin(), cfg.magic.end(), hdr)) return false;
        char cmd[13]{};
        std::memcpy(cmd, hdr + 4, 12);
        uint32_t len = read_u32(hdr + 16);
        if (len > 2'000'000) {
            misbehave(p, 20, "oversized message");
            return false;
        }
        payload.assign(len, 0);
        if (len && !read_all(fd, payload.data(), len)) return false;
        Hash sum = sha256d(payload.data(), payload.size());
        if (!p2p_const_equal(sum.data(), hdr + 20, 4)) {
            misbehave(p, 20, "bad checksum");
            return false;
        }
        name = cmd;
        return true;
    }

    bool read_encrypted_frame(int fd, std::string& name, std::vector<uint8_t>& payload, const std::shared_ptr<Peer>& p) {
        uint8_t lenb[4];
        if (!read_all(fd, lenb, 4)) return false;
        uint32_t len = read_u32(lenb);
        if (len > kP2pMaxEncPayload || len < kP2pEncTagBytes + 24) {
            misbehave(p, 20, "oversized encrypted frame");
            return false;
        }
        std::vector<uint8_t> boxed(len);
        if (!read_all(fd, boxed.data(), len)) return false;
        if (p->recv_nonce == UINT64_MAX) return false;
        auto plain = p2p_aead_open(p->recv_key, p->recv_nonce, boxed.data(), boxed.size());
        if (!plain) {
            misbehave(p, 20, "encrypted frame auth failed");
            return false;
        }
        ++p->recv_nonce;
        p->recv_bytes += plain->size();
        if ((p->recv_nonce % kP2pRekeyMessages) == 0 || p->recv_bytes >= kP2pRekeyBytes) {
            p2p_rekey(p->recv_key, p->recv_nonce);
            p->recv_bytes = 0;
        }
        auto decoded = p2p_decode_plain_frame(plain->data(), plain->size(), cfg.magic);
        if (decoded.status != P2pFrameStatus::Ok) {
            misbehave(p, 20, "bad encrypted inner frame");
            return false;
        }
        name = decoded.command;
        payload = std::move(decoded.payload);
        return true;
    }

    bool read_frame(int fd, std::string& name, std::vector<uint8_t>& payload, const std::shared_ptr<Peer>& p) {
        if (p->encrypted.load()) return read_encrypted_frame(fd, name, payload, p);
        return read_plain_frame(fd, name, payload, p);
    }

    bool run_handshake(const std::shared_ptr<Peer>& p) {
        if (handshakes.load() >= kP2pMaxConcurrentHandshakes) return false;
        ++handshakes;
        struct Guard {
            std::atomic<int>& n;
            ~Guard() { --n; }
        } guard{handshakes};
        int fd = p->fd;
        timeval tv{};
        tv.tv_sec = kP2pHandshakeTimeoutMs / 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        std::string name;
        std::vector<uint8_t> payload;
        std::vector<uint8_t> hello, reply;
        P2pHybridKeys keys;
        if (!p->inbound) {
            auto init = p2p_hybrid_begin();
            hello = init.hello;
            if (!send(p, "ekex1", hello)) return false;
            if (!read_plain_frame(fd, name, payload, p) || name != "ekex2") return false;
            reply = payload;
            auto transcript = p2p_handshake_transcript(cfg.magic, p->local_version, p->remote_version, hello, reply);
            auto derived = p2p_hybrid_finish_initiator(init, reply, transcript, true);
            if (!derived) return false;
            keys = *derived;
            sodium_memzero(init.x_sk.data(), init.x_sk.size());
            if (!init.kem_sk.empty()) sodium_memzero(init.kem_sk.data(), init.kem_sk.size());
        } else {
            if (!read_plain_frame(fd, name, payload, p) || name != "ekex1") return false;
            hello = payload;
            auto resp = p2p_hybrid_respond(hello);
            if (!resp) return false;
            reply = resp->reply;
            if (!send(p, "ekex2", reply)) return false;
            auto transcript = p2p_handshake_transcript(cfg.magic, p->remote_version, p->local_version, hello, reply);
            auto derived = p2p_hybrid_finish_responder(*resp, hello, transcript, true);
            if (!derived) return false;
            keys = *derived;
            sodium_memzero(resp->x_sk.data(), resp->x_sk.size());
            sodium_memzero(resp->x_ss.data(), resp->x_ss.size());
            sodium_memzero(resp->kem_ss.data(), resp->kem_ss.size());
        }
        p->send_key = keys.send;
        p->recv_key = keys.recv;
        p->send_nonce = 0;
        p->recv_nonce = 0;
        p->session_id = hex_encode(keys.session_id);
        // Key confirmation under the new directional keys, still carried as framed commands.
        auto transcript = p2p_handshake_transcript(
            cfg.magic, p->inbound ? p->remote_version : p->local_version,
            p->inbound ? p->local_version : p->remote_version, hello, reply);
        Hash conf = sha256(std::vector<uint8_t>(transcript.begin(), transcript.end()));
        std::vector<uint8_t> mac(conf.begin(), conf.begin() + 16);
        p->encrypted = true;
        if (!p->inbound) {
            if (!send(p, "ekexf", mac)) return false;
            if (!read_frame(fd, name, payload, p) || name != "ekexf" || payload.size() != 16) return false;
            if (!p2p_const_equal(payload.data(), mac.data(), 16)) return false;
        } else {
            if (!read_frame(fd, name, payload, p) || name != "ekexf" || payload.size() != 16) return false;
            if (!p2p_const_equal(payload.data(), mac.data(), 16)) return false;
            if (!send(p, "ekexf", mac)) return false;
        }
        return true;
    }

    void session(const std::shared_ptr<Peer>& p) {
        int fd = p->fd;
        timeval tv{};
        tv.tv_sec = kIdleSeconds;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        timeval stv{};
        stv.tv_sec = 10;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        P2pVersionAd ad;
        ad.version = kP2pProtocolVersion;
        ad.services = 1;
        ad.time = now_ms() / 1000;
        ad.height = cfg.height ? cfg.height() : 0;
        ad.features = cfg.encryption == P2pEncryptionMode::Off ? 0 : kP2pFeatureEncrypt;
        ad.nonce = local_nonce;
        ad.enc_mode = p2p_encryption_code(cfg.encryption);
        ad.genesis = cfg.genesis;
        auto version = encode_p2p_version(ad, cfg.magic, &identity);
        p->local_version = version;
        if (!send(p, "version", version)) return;
        bool version_done = false;
        struct PendingBlock {
            std::vector<uint8_t> raw;
            std::future<void> ready;
        };
        std::deque<PendingBlock> pending_blocks;
        auto drain_pending = [&](bool all) {
            while (!pending_blocks.empty()) {
                if (!all && pending_blocks.front().ready.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready)
                    break;
                pending_blocks.front().ready.wait();
                auto raw = std::move(pending_blocks.front().raw);
                pending_blocks.pop_front();
                handle_block_bytes(p, raw);
            }
        };
        auto sock_readable = [&]() -> bool {
            if (fd < 0) return false;
            pollfd pfd{fd, POLLIN, 0};
            return ::poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN);
        };
        while (!stop.load()) {
            if (!pending_blocks.empty() && !sock_readable()) drain_pending(true);
            std::string name;
            std::vector<uint8_t> payload;
            if (!read_frame(fd, name, payload, p)) break;
            if (name != "block" && !pending_blocks.empty()) drain_pending(true);
            char cmd[13]{};
            std::memcpy(cmd, name.c_str(), std::min<size_t>(12, name.size()));
            (void)cmd;
            if (name == "version") {
                auto decoded = decode_p2p_version(payload, cfg.magic);
                if (!decoded) break;
                if (decoded->genesis != cfg.genesis) break;
                p->remote_version = payload;
                p->version = decoded->version;
                p->est_height = decoded->height;
                if (decoded->v4) p->peer_identity = hex_encode(decoded->identity);
                if (decoded->v4 && !identity_pinned(p, decoded->identity)) break;
                bool local_enc = cfg.encryption != P2pEncryptionMode::Off;
                bool peer_enc = decoded->encrypt;
                if (cfg.encryption == P2pEncryptionMode::Require && !peer_enc) break;
                if (local_enc && peer_enc) {
                    if (version_done) break;
                    if (!run_handshake(p)) break;
                    timeval idle{};
                    idle.tv_sec = kIdleSeconds;
                    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &idle, sizeof(idle));
                }
                version_done = true;
                send_snapadv(p);
                if (!send(p, "verack", {})) break;
                if (p->version.load() >= 2) {
                    std::vector<uint8_t> hello;
                    append_u32(hello, kP2pProtocolVersion);
                    append_u64(hello, local_nonce);
                    uint16_t port = 0;
                    if (auto c = bound.rfind(':'); c != std::string::npos) port = static_cast<uint16_t>(std::stoi(bound.substr(c + 1)));
                    append_u16(hello, port);
                    append_u64(hello, 0);  // reserved
                    send(p, "hello2", hello);
                }
                continue;
            }
            if (!version_done) break;
            if (name == "verack") {
                if (p->ready.exchange(true)) continue;
                if (!p->inbound && !p->dialed.empty()) dial_ok(p->dialed);
                if (p->has_snapadv.load() && cfg.on_snapshot_ad) {
                    SnapshotAdvertisement ad;
                    ad.earliest_height = p->earliest_height.load();
                    {
                        std::lock_guard slock(p->smu);
                        ad.snapshots = p->advertised_snapshots;
                    }
                    cfg.on_snapshot_ad(p->id, ad);
                }
                // Ask from a little below our tip, so a peer on a different branch sends the fork point.
                if (!hold_sync.load()) {
                    uint64_t mine = cfg.height ? cfg.height() : 0;
                    ask_blocks(p, mine > 32 ? mine - 32 : 0);
                }
                send(p, "getaddr", {});
                if (!hold_sync.load() && p->version.load() < 2) queue_sync(p->id);  // v2 peers sync after hello2
            } else if (name == "hello2") {
                if (payload.size() < 4 + 8 + 2) continue;
                uint64_t nonce = read_u64(payload.data() + 4);
                if (nonce == local_nonce) {  // we dialed ourselves (own public IP in the seed list)
                    if (!p->dialed.empty()) {
                        std::lock_guard lock(mu);
                        if (auto it = addrs.find(p->dialed); it != addrs.end()) it->second.self = true;
                    }
                    break;
                }
                uint16_t port = payload[12] | (uint16_t(payload[13]) << 8);
                p->listen_port = port;
                if (p->hello.exchange(true)) continue;
                if (p->inbound && port && sane_gossip(p->ip, port, p->ip)) add_addr({p->ip, port}, false);
                if (!hold_sync.load()) queue_sync(p->id);
            } else if (name == "ping" && payload.size() >= 8) {
                send(p, "pong", payload);
            } else if (name == "pong") {
                // keepalive reply; sessions stay open across idle periods
            } else if (name == "cmpctblock" && p->ready.load() && !hold_sync.load()) {
                handle_cmpctblock(p, payload);
            } else if (name == "getblocktxn" && p->ready.load()) {
                handle_getblocktxn(p, payload);
            } else if (name == "blocktxn" && p->ready.load()) {
                handle_blocktxn(p, payload);
            } else if (name == "tx") {
                handle_tx(p, payload);
            } else if (name == "txinv" && p->ready.load()) {
                handle_txinv(p, payload);
            } else if (name == "gettx" && p->ready.load()) {
                handle_gettx(p, payload);
            } else if (name == "getblocks" && payload.size() >= 8 && cfg.hashes_after) {
                uint64_t have = read_u64(payload.data());
                // A getblocks request tells us how far this peer has synced. Use that instead of
                // the height of blocks we merely served them.
                if (have > p->est_height.load()) p->est_height = have;
                auto hashes = cfg.hashes_after(have);
                if (hashes.size() > 64) hashes.resize(64);
                std::vector<uint8_t> inv;
                append_u32(inv, static_cast<uint32_t>(hashes.size()));
                for (const auto& h : hashes) inv.insert(inv.end(), h.begin(), h.end());
                send(p, "inv", inv);
            } else if (name == "inv" && p->ready.load() && cfg.block_bytes && !hold_sync.load()) {
                if (payload.size() < 4) continue;
                uint32_t n = read_u32(payload.data());
                if (4ull + n * 32ull > payload.size()) continue;
                std::vector<Hash> missing;
                std::vector<Hash> needed;
                for (uint32_t i = 0; i < n && i < 64; ++i) {
                    Hash h{};
                    std::memcpy(h.data(), payload.data() + 4 + i * 32, 32);
                    if (have_block(h)) continue;
                    needed.push_back(h);
                    // Another peer may already be delivering this hash. Re-request only after
                    // the in-flight timeout so two seeds do not flood us with duplicate pages.
                    if (!block_request_in_flight(h)) missing.push_back(h);
                }
                if (!missing.empty()) {
                    note_block_requests(missing, p->id);
                    send_hash_list(p, "getdata", missing, 64);
                }
                // Pagination: a full page answering our getblocks means the peer has more after it.
                // Catch-up offers and live tip announcements are also "inv" messages; they must
                // not advance the cursor or IBD can skip whole pages.
                // A catch-up inv of hashes we already have must not consume the getblocks waiter.
                bool our_page = false;
                if (p->awaiting_inv.load() && (!needed.empty() || n < 64)) our_page = p->awaiting_inv.exchange(false);
                if (our_page && p->cursor.load() >= 0 && mono_ms() - p->cursor_ms.load() < 60000) {
                    if (!needed.empty() && n != 1) note_ibd_progress(p);
                    if (n >= 64) {
                        uint64_t next_from = static_cast<uint64_t>(p->cursor.load()) + 64;
                        if (next_from <= local_height() + kMaxSyncAhead) {
                            ask_blocks(p, next_from);
                        } else {
                            p->paused_cursor = static_cast<int64_t>(next_from);
                            p->cursor_ms = mono_ms();
                        }
                    } else if (n != 1) {
                        p->cursor = -1;
                        p->paused_cursor = -1;
                        if (needed.empty()) p->catching_up = false;
                    }
                } else if (!needed.empty() && n != 1) {
                    note_ibd_progress(p);
                }
            } else if (name == "getdata" && cfg.block_bytes) {
                if (payload.size() < 4) continue;
                uint32_t n = std::min<uint32_t>(read_u32(payload.data()), 128);
                for (uint32_t i = 0; i < n && 4 + (i + 1) * 32 <= payload.size(); ++i) {
                    Hash h{};
                    std::memcpy(h.data(), payload.data() + 4 + i * 32, 32);
                    // Serve any stored block by hash, including side-DAG parents that are not on
                    // the selected chain. Old nodes already answer getdata from all_blocks.
                    if (auto raw = cfg.block_bytes(h)) {
                        send(p, "block", *raw);
                        // Do not treat a download request as proof the peer already has this
                        // height. Inflating est_height here made seeds gossip live tips to
                        // peers that were still catching up.
                    }
                }
            } else if (name == "block" && cfg.on_block && !hold_sync.load()) {
                if (cfg.preverify_block && peer_ibd_sync(p)) {
                    auto fut = submit_pow_preverify(payload);
                    pending_blocks.push_back(PendingBlock{std::move(payload), std::move(fut)});
                    drain_pending(false);
                    if (pending_blocks.size() >= 32) {
                        pending_blocks.front().ready.wait();
                        drain_pending(false);
                    }
                } else {
                    handle_block_bytes(p, payload);
                }
            } else if (name == "getaddr") {
                reply_addr(p);
            } else if (name == "addr" && payload.size() >= 4) {
                handle_addr(p, payload);
            } else if (name == "snapadv") {
                try {
                    auto ad = SnapshotAdvertisement::from_bytes(payload);
                    p->earliest_height = ad.earliest_height;
                    p->has_snapadv = true;
                    {
                        std::lock_guard lock(p->smu);
                        p->advertised_snapshots = ad.snapshots;
                    }
                    if (p->ready.load() && cfg.on_snapshot_ad) cfg.on_snapshot_ad(p->id, ad);
                } catch (...) {
                    misbehave(p, 20, "malformed snapadv");
                }
            } else if (name == "getsnapadv") {
                send_snapadv(p);
            } else if (name == "getsnapman" && p->ready.load()) {
                if (cfg.snapshot_manifest) {
                    try {
                        auto req = SnapshotManifestRequest::from_bytes(payload);
                        if (auto man = cfg.snapshot_manifest(req.file_sha256)) {
                            send(p, "snapman", man->to_bytes());
                        }
                    } catch (...) {
                        misbehave(p, 20, "malformed getsnapman");
                    }
                }
            } else if (name == "snapman" && p->ready.load()) {
                if (cfg.on_snapshot_manifest) {
                    try {
                        auto man = SnapshotManifest::from_bytes(payload);
                        cfg.on_snapshot_manifest(p->id, man);
                    } catch (...) {
                        misbehave(p, 20, "malformed snapman");
                    }
                }
            } else if (name == "getsnapchk" && p->ready.load()) {
                if (cfg.snapshot_chunk) {
                    try {
                        auto req = SnapshotChunkRequest::from_bytes(payload);
                        if (auto bytes = cfg.snapshot_chunk(req.file_sha256, req.chunk_index)) {
                            SnapshotChunkResponse resp;
                            resp.file_sha256 = req.file_sha256;
                            resp.chunk_index = req.chunk_index;
                            resp.data = std::move(*bytes);
                            send(p, "snapchk", resp.to_bytes());
                        }
                    } catch (...) {
                        misbehave(p, 20, "malformed getsnapchk");
                    }
                }
            } else if (name == "snapchk" && p->ready.load()) {
                if (cfg.on_snapshot_chunk) {
                    try {
                        auto resp = SnapshotChunkResponse::from_bytes(payload);
                        cfg.on_snapshot_chunk(p->id, resp);
                    } catch (...) {
                        misbehave(p, 20, "malformed snapchk");
                    }
                }
            }
        }
    }

    void dial(const Endpoint& ep) {
        std::string id = ep.str();
        if (outbound.load() >= kMaxOutbound) return;
        if (banned(ep.host)) return;
        if (!claim(id)) return;
        if (!reserve_ip(ep.host)) {
            release(id);
            return;
        }
        {
            std::lock_guard lock(mu);
            auto it = addrs.find(id);
            if (it != addrs.end()) it->second.next_try = mono_ms() + backoff_ms(it->second);
        }
        int fd = connect_endpoint(ep);
        if (fd < 0) {
            release_ip(ep.host);
            release(id);
            dial_failed(id);
            return;
        }
        if (stop.load()) {
            ::close(fd);
            release_ip(ep.host);
            release(id);
            return;
        }
        spawn_session(fd, id, false, id);
    }

    void dial_async(const Endpoint& ep) {
        if (dialing.load() >= kMaxDialing) return;
        ++dialing;
        try {
            std::thread([this, ep] {
                try {
                    dial(ep);
                } catch (...) {
                }
                --dialing;
            }).detach();
        } catch (...) {
            --dialing;
        }
    }

    void accept_loop() {
        while (!stop.load() && listen_fd >= 0) {
            pollfd pfd{};
            pfd.fd = listen_fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 200) <= 0) continue;
            sockaddr_in in{};
            socklen_t len = sizeof(in);
            int fd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&in), &len);
            if (fd < 0) continue;
            tachyoncoin::set_nosigpipe(fd);
            char ip[64];
            inet_ntop(AF_INET, &in.sin_addr, ip, sizeof(ip));
            std::string ipstr(ip);
            std::string name = ipstr + ":" + std::to_string(ntohs(in.sin_port));
            if (inbound.load() >= kMaxInbound || banned(ipstr)) {
                ::close(fd);
                continue;
            }
            if (!reserve_ip(ipstr)) {
                ::close(fd);
                continue;
            }
            if (!claim(name)) {
                release_ip(ipstr);
                ::close(fd);
                continue;
            }
            spawn_session(fd, name, true, "");
        }
    }

    void sleep_ms(int ms) {
        for (int i = 0; i < ms / 100 && !stop.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    void maintain() {
        // Configured endpoints: --connect, addnode, seednode. Always kept connected (short backoff).
        std::vector<std::string> configured = cfg.connect;
        configured.insert(configured.end(), cfg.addnode.begin(), cfg.addnode.end());
        configured.insert(configured.end(), cfg.seed_nodes.begin(), cfg.seed_nodes.end());
        remember_configured_exemptions();
        for (const auto& raw : configured)
            if (auto ep = parse_endpoint(raw, cfg.default_port)) {
                remember_ban_exempt(ep->host);
                add_addr(*ep, true);
            }
        while (!stop.load()) {
            int64_t now = mono_ms();
            // DNS seeds: every A record becomes a gossip-grade candidate. Refresh every 30 min,
            // or every minute while we have no outbound peers at all.
            if (!cfg.dns_seeds.empty() && (last_dns == 0 || now - last_dns > 30 * 60000 || (outbound.load() == 0 && now - last_dns > 60000))) {
                last_dns = now;
                for (const auto& raw : cfg.dns_seeds) {
                    auto ep = parse_endpoint(raw, cfg.default_port);
                    if (!ep) continue;
                    for (const auto& ip : resolve_all(ep->host)) {
                        auto v = ipv4_of(ip);
                        if (v && !is_never_dialable(*v)) add_addr({ip, ep->port}, false);
                    }
                }
            }
            std::vector<Endpoint> to_dial;
            {
                std::lock_guard lock(mu);
                std::set<std::string> live_adverts;
                for (const auto& [id, q] : peers)
                    if (q->listen_port.load()) live_adverts.insert(q->ip + ":" + std::to_string(q->listen_port.load()));
                auto usable = [&](const std::string& id, const Addr& a) {
                    return !a.self && !connected.count(id) && !live_adverts.count(id) && a.next_try <= now && !banned_locked(a.ep.host);
                };
                for (const auto& [id, a] : addrs)
                    if (a.configured && usable(id, a)) to_dial.push_back(a.ep);
                int want = static_cast<int>(cfg.target_outbound) - outbound.load() - static_cast<int>(to_dial.size());
                if (want > 0) {
                    // Enforce /16 subnet diversity cap on non-configured outbound peers.
                    std::map<uint16_t, int> slash16_counts;
                    auto count_ip = [&](const std::string& ip) {
                        auto v = ipv4_of(ip);
                        if (!v) return;
                        if ((*v >> 24) == 127) return;  // loopback exempt for local testing
                        ++slash16_counts[static_cast<uint16_t>(*v >> 16)];
                    };
                    for (const auto& [id, q] : peers)
                        if (!q->inbound) count_ip(q->ip);
                    for (const auto& ep : to_dial) count_ip(ep.host);

                    std::vector<const Addr*> cands;
                    for (const auto& [id, a] : addrs)
                        if (!a.configured && usable(id, a)) cands.push_back(&a);
                    std::sort(cands.begin(), cands.end(), [](const Addr* x, const Addr* y) {
                        if ((x->last_success != 0) != (y->last_success != 0)) return x->last_success != 0;
                        if (x->fails != y->fails) return x->fails < y->fails;
                        return x->last_success > y->last_success;
                    });
                    // Two passes: pass 0 prefers brand-new /16 subnets (count == 0);
                    // pass 1 fills remaining slots up to kMaxOutboundPerSlash16.
                    std::vector<bool> picked(cands.size(), false);
                    for (int pass = 0; pass < 2 && want > 0; ++pass) {
                        for (size_t i = 0; i < cands.size() && want > 0; ++i) {
                            if (picked[i]) continue;
                            auto v = ipv4_of(cands[i]->ep.host);
                            if (v && (*v >> 24) != 127) {
                                uint16_t s16 = static_cast<uint16_t>(*v >> 16);
                                int cur = slash16_counts[s16];
                                if (pass == 0 && cur > 0) continue;
                                if (cur >= kMaxOutboundPerSlash16) continue;
                                ++slash16_counts[s16];
                            }
                            picked[i] = true;
                            to_dial.push_back(cands[i]->ep);
                            --want;
                        }
                    }
                }
                // Forget gossip that never worked.
                for (auto it = addrs.begin(); it != addrs.end();) {
                    if (!it->second.configured && !it->second.last_success && it->second.fails >= 10) it = addrs.erase(it);
                    else ++it;
                }
            }
            for (const auto& ep : to_dial) {
                if (stop.load() || outbound.load() >= kMaxOutbound) break;
                dial_async(ep);
            }
            sleep_ms(1000);
        }
    }

    // ---------- relay ----------
    void announce(const Hash& h, uint64_t from_peer) {
        if (h == Hash{}) return;
        {
            std::lock_guard lock(qmu);
            if (queue.size() < 10000) queue.emplace_back(h, from_peer);
        }
        qcv.notify_one();
    }

    // Announce hashes: v2 peers get "txinv"; v1 peers get the raw tx pushed (they only know "tx").
    void relay_items(const std::vector<std::pair<Hash, uint64_t>>& items, bool force) {
        auto list = ready_peers();
        std::map<Hash, std::optional<std::vector<uint8_t>>> raw_cache;
        for (const auto& p : list) {
            std::vector<Hash> inv;
            std::vector<Hash> push;
            for (const auto& [h, from] : items) {
                if (from == p->id) continue;
                if (!force && p->knows(h)) continue;
                p->remember(h);
                if (p->version.load() >= 2) inv.push_back(h);
                else push.push_back(h);
            }
            if (!inv.empty()) send_hash_list(p, "txinv", inv, kMaxTxInv);
            for (const auto& h : push) {
                auto it = raw_cache.find(h);
                if (it == raw_cache.end()) it = raw_cache.emplace(h, cfg.tx_bytes ? cfg.tx_bytes(h) : std::nullopt).first;
                if (it->second && !send(p, "tx", *it->second)) break;
            }
        }
    }

    void sync_peer(uint64_t peer_id) {
        std::shared_ptr<Peer> p;
        {
            std::lock_guard lock(mu);
            auto it = peers.find(peer_id);
            if (it == peers.end()) return;
            p = it->second;
        }
        if (!cfg.relay_candidates) return;
        auto cands = cfg.relay_candidates();
        std::stable_sort(cands.begin(), cands.end(), [](const auto& a, const auto& b) { return a.second && !b.second; });
        size_t cap = p->version.load() >= 2 ? kMempoolSyncMax : kV1PushMax;
        if (cands.size() > cap) cands.resize(cap);
        std::vector<Hash> hashes;
        for (const auto& c : cands) {
            if (p->knows(c.first)) continue;
            p->remember(c.first);
            hashes.push_back(c.first);
        }
        if (p->version.load() >= 2) {
            send_hash_list(p, "txinv", hashes, kMaxTxInv);
        } else {
            for (const auto& h : hashes) {
                auto raw = cfg.tx_bytes ? cfg.tx_bytes(h) : std::nullopt;
                if (raw && !send(p, "tx", *raw)) break;
            }
        }
    }

    // Offer the next selected-chain hashes after a peer's estimated height (from 32 below it,
    // like their own getblocks). Used for v1 keepalives and for any peer still far behind IBD.
    void catch_up_peer(const std::shared_ptr<Peer>& p, uint64_t tip_height) {
        if (!cfg.hashes_after) return;
        uint64_t est = p->est_height.load();
        if (est >= tip_height) return;
        auto hashes = cfg.hashes_after(est > 32 ? est - 32 : 0);
        if (hashes.empty()) return;
        if (hashes.size() > 64) hashes.resize(64);
        send_hash_list(p, "inv", hashes, 64);
    }

    void announce_tip_to_peer(const std::shared_ptr<Peer>& p, const Hash& tip, uint64_t tip_height) {
        if (peer_far_behind(p, tip_height)) {
            catch_up_peer(p, tip_height);
            return;
        }
        if (p->version.load() >= 3) send_compact_or_inv(p, tip);
        else if (p->version.load() >= 2) {
            std::vector<uint8_t> inv;
            append_u32(inv, 1);
            inv.insert(inv.end(), tip.begin(), tip.end());
            send(p, "inv", inv);
        } else {
            catch_up_peer(p, tip_height);
        }
    }

    void relay_loop() {
        Hash last_tip{};
        int64_t start = mono_ms();
        int64_t last_keep = start, last_local = start, last_all = start, last_save = start, last_getaddr = start;
        uint64_t last_height_val = local_height();
        int64_t last_height_ms = start;
        int64_t last_stall_reset_ms = start;
        while (!stop.load()) {
            std::deque<std::pair<Hash, uint64_t>> items;
            std::deque<uint64_t> jobs;
            std::deque<Hash> blocks_out;
            {
                std::unique_lock lk(qmu);
                qcv.wait_for(lk, std::chrono::milliseconds(250),
                             [&] { return stop.load() || !queue.empty() || !sync_jobs.empty() || !block_announce.empty(); });
                items.swap(queue);
                jobs.swap(sync_jobs);
                blocks_out.swap(block_announce);
            }
            if (stop.load()) break;
            try {
                if (!items.empty()) relay_items({items.begin(), items.end()}, false);
                for (uint64_t id : jobs) sync_peer(id);
                uint64_t announce_height = cfg.height ? cfg.height() : 0;
                for (const auto& h : blocks_out)
                    for (const auto& p : ready_peers()) announce_tip_to_peer(p, h, announce_height);
                int64_t now = mono_ms();
                {
                    uint64_t cur_h = local_height();
                    if (cur_h > last_height_val) {
                        last_height_val = cur_h;
                        last_height_ms = now;
                    }
                    resume_paused_peers();
                    if (!hold_sync.load() && behind_median_peers() &&
                        now - last_height_ms >= kSyncStallResetMs &&
                        now - last_stall_reset_ms >= kSyncStallResetMs) {
                        last_stall_reset_ms = now;
                        clear_stale_block_requests(now);
                        uint64_t rewind_from = cur_h > 16 ? cur_h - 16 : 0;
                        for (const auto& p : ready_peers()) {
                            if (p->est_height.load() > cur_h) ask_blocks(p, rewind_from);
                        }
                    }
                }
                // New tip (mined here or accepted from a peer): announce it with a one-hash "inv".
                // Old nodes answer with getdata, so blocks spread without waiting for reconnects.
                if (cfg.tip_hash) {
                    Hash tip = cfg.tip_hash();
                    if (tip != last_tip) {
                        if (last_tip != Hash{}) {
                            uint64_t th = cfg.height ? cfg.height() : 0;
                            for (const auto& p : ready_peers()) announce_tip_to_peer(p, tip, th);
                            if (cfg.dag_tips) {
                                auto tips = cfg.dag_tips();
                                if (!tips.empty()) {
                                    std::vector<uint8_t> dinv;
                                    append_u32(dinv, static_cast<uint32_t>(std::min<size_t>(tips.size(), 64)));
                                    for (size_t i = 0; i < tips.size() && i < 64; ++i)
                                        dinv.insert(dinv.end(), tips[i].begin(), tips[i].end());
                                    for (const auto& p : ready_peers())
                                        if (p->version.load() >= 2 && !peer_far_behind(p, th)) send(p, "inv", dinv);
                                }
                            }
                        }
                        last_tip = tip;
                    }
                }
                // Keepalive + poll: getblocks every 15 s keeps sessions open and picks up blocks from
                // peers (old nodes never announce new blocks themselves).
                if (now - last_keep >= 15000) {
                    last_keep = now;
                    uint64_t mine = cfg.height ? cfg.height() : 0;
                    for (const auto& p : ready_peers()) {
                        if (!hold_sync.load() && (p->version.load() < 2 || peer_far_behind(p, mine)))
                            catch_up_peer(p, mine);
                        if (p->version.load() >= 3) {
                            std::vector<uint8_t> ping(8);
                            uint64_t nonce = static_cast<uint64_t>(now);
                            for (int i = 0; i < 8; ++i) ping[i] = static_cast<uint8_t>((nonce >> (8 * i)) & 0xff);
                            send(p, "ping", ping);
                        }
                        if (hold_sync.load()) continue;
                        if ((p->cursor.load() >= 0 || p->paused_cursor.load() >= 0) &&
                            now - p->cursor_ms.load() < 30000 &&
                            now - last_height_ms < kSyncStallResetMs) continue;  // pagination running
                        ask_blocks(p, mine > 32 ? mine - 32 : 0);
                    }
                }
                // Rebroadcast: txs submitted here every 60 s, the whole mempool every 10 min, until mined
                // or expired. Peers that already have a tx ignore the announcement.
                // Rebroadcast with exponential backoff until mined or expired: txs submitted here start at
                // 60 s (doubling to 30 min), relayed txs at 10 min (doubling to 1 h). Peers that already have
                // a tx ignore the announcement; peers that lost it (restart, late join) fetch it again.
                bool now_flag = rebroadcast_now.exchange(false);
                if (cfg.relay_candidates && (now_flag || now - last_local >= 5000)) {
                    last_local = now;
                    (void)last_all;
                    std::vector<std::pair<Hash, uint64_t>> again;
                    std::set<Hash> live;
                    for (const auto& [h, local] : cfg.relay_candidates()) {
                        live.insert(h);
                        int64_t first = local ? 60000 : 600000;
                        int64_t cap = local ? 1800000 : 3600000;
                        auto [it, fresh] = rebroadcast_plan.try_emplace(h, now + first, first);
                        if (now_flag || (!fresh && now >= it->second.first)) {
                            again.emplace_back(h, 0);
                            it->second.second = std::min(it->second.second * 2, cap);
                            it->second.first = now + it->second.second;
                        }
                    }
                    for (auto it = rebroadcast_plan.begin(); it != rebroadcast_plan.end();)
                        it = live.count(it->first) ? std::next(it) : rebroadcast_plan.erase(it);
                    if (!again.empty()) relay_items(again, true);
                }
                retry_wants();
                retry_parent_asks();
                // Ask peers for fresh addresses every 10 minutes (and every minute while below target).
                if (now - last_getaddr >= 600000 || (outbound.load() < static_cast<int>(cfg.target_outbound) && now - last_getaddr >= 60000)) {
                    last_getaddr = now;
                    for (const auto& p : ready_peers()) send(p, "getaddr", {});
                }
                if ((dirty.load() && now - last_save >= 30000) || now - last_save >= 300000) {
                    last_save = now;
                    dirty = false;
                    save_peers();
                }
            } catch (const std::exception& e) {
                log_line("warn", std::string("p2p relay: ") + e.what());
            }
        }
    }
};

P2pNode::P2pNode(P2pConfig cfg) : impl_(std::make_unique<Impl>()) { impl_->cfg = std::move(cfg); }
P2pNode::~P2pNode() { stop(); }

void P2pNode::start() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) tachyoncoin::set_nosigpipe(fd);
    if (fd < 0) throw Error("p2p socket");
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(impl_->cfg.bind_port);
    if (inet_pton(AF_INET, impl_->cfg.bind_host.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        throw Error("p2p bind host");
    }
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 || ::listen(fd, 32) < 0) {
        ::close(fd);
        throw Error("p2p bind");
    }
    socklen_t len = sizeof(addr);
    getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    impl_->listen_fd = fd;
    impl_->bound = impl_->cfg.bind_host + ":" + std::to_string(ntohs(addr.sin_port));
    impl_->identity = P2pIdentity::load_or_create(impl_->cfg.identity_file);
    impl_->remember_configured_exemptions();
    impl_->load_peers();
    impl_->track(std::thread([this] { impl_->accept_loop(); }));
    impl_->track(std::thread([this] { impl_->maintain(); }));
    impl_->track(std::thread([this] { impl_->relay_loop(); }));
    if (impl_->cfg.preverify_block) {
        unsigned n = std::thread::hardware_concurrency();
        if (n < 2) n = 2;
        if (n > 8) n = 8;
        for (unsigned i = 0; i < n; ++i) {
            impl_->track(std::thread([this] { impl_->pow_worker_loop(); }));
        }
    }
}

void P2pNode::announce_tx(const Hash& hash, uint64_t from_peer) {
    if (impl_ && !impl_->stop.load()) impl_->announce(hash, from_peer);
}

void P2pNode::announce_block(const Hash& hash) {
    if (!impl_ || impl_->stop.load()) return;
    {
        std::lock_guard lock(impl_->qmu);
        if (impl_->block_announce.size() < 1024) impl_->block_announce.push_back(hash);
    }
    impl_->qcv.notify_one();
}

void P2pNode::testing_rebroadcast_now() {
    if (!impl_) return;
    impl_->rebroadcast_now = true;
    impl_->qcv.notify_one();
}

void P2pNode::testing_hold_block_sync(bool hold) {
    if (!impl_) return;
    impl_->hold_sync = hold;
    if (hold) return;
    for (const auto& p : impl_->ready_peers()) impl_->queue_sync(p->id);
    uint64_t mine = impl_->cfg.height ? impl_->cfg.height() : 0;
    for (const auto& p : impl_->ready_peers()) impl_->ask_blocks(p, mine > 32 ? mine - 32 : 0);
}

std::vector<PeerInfo> P2pNode::peers() const {
    std::vector<PeerInfo> out;
    if (!impl_) return out;
    std::lock_guard lock(impl_->mu);
    for (const auto& [id, p] : impl_->peers) {
        PeerInfo i;
        i.id = id;
        i.addr = p->inbound ? p->name : p->dialed;
        i.inbound = p->inbound;
        i.version = p->version.load();
        i.ready = p->ready.load();
        i.listen_port = p->listen_port.load();
        i.ban_score = impl_->score_of_locked(p->ip);
        i.connected_ms = static_cast<uint64_t>(p->connected_ms);
        i.txs_received = p->txs.load();
        i.blocks_received = p->blocks.load();
        i.height = p->est_height.load();
        i.encrypted = p->encrypted.load();
        i.session_id = p->session_id;
        i.peer_identity = p->peer_identity;
        i.earliest_height = p->earliest_height.load();
        {
            std::lock_guard slock(p->smu);
            i.snapshots = p->advertised_snapshots;
        }
        out.push_back(i);
    }
    return out;
}

P2pStats P2pNode::stats() const {
    P2pStats s;
    if (!impl_) return s;
    s.tx_requests_in_flight = impl_->inflight_count();
    {
        std::lock_guard lock(impl_->omu);
        s.orphan_pool = impl_->orphans.size();
        s.parent_asks = impl_->parent_asks.size();
    }
    std::lock_guard lock(impl_->mu);
    s.known_addresses = impl_->addrs.size();
    for (const auto& [ip, sc] : impl_->scores)
        if (sc.banned_until > static_cast<int64_t>(now_ms()) && !impl_->ban_exempt_locked(ip)) ++s.banned;
    s.inbound = impl_->inbound.load();
    s.outbound = impl_->outbound.load();
    s.persistent_peers = 0;
    for (const auto& [id, p] : impl_->peers)
        if (p->ready.load()) ++s.persistent_peers;
    s.compact_blocks_sent = impl_->compact_sent.load();
    s.compact_blocks_received = impl_->compact_recv.load();
    s.mempool_hit_count = impl_->mempool_hits.load();
    s.missing_tx_recoveries = impl_->missing_recoveries.load();
    for (const auto& [id, a] : impl_->addrs)
        if (a.configured) s.seeds.push_back(id);
    return s;
}

void P2pNode::stop() {
    if (!impl_ || impl_->stop.exchange(true)) return;
    impl_->qcv.notify_all();
    impl_->pow_cv.notify_all();
    if (impl_->listen_fd >= 0) {
        ::shutdown(impl_->listen_fd, SHUT_RDWR);
        ::close(impl_->listen_fd);
        impl_->listen_fd = -1;
    }
    {
        std::lock_guard lock(impl_->mu);
        for (const auto& [id, p] : impl_->peers) {
            std::lock_guard w(p->wmu);
            if (p->fd >= 0) ::shutdown(p->fd, SHUT_RDWR);
        }
    }
    for (;;) {
        std::thread t;
        {
            std::lock_guard lock(impl_->mu);
            if (impl_->threads.empty()) break;
            t = std::move(impl_->threads.back());
            impl_->threads.pop_back();
        }
        if (t.joinable()) t.join();
    }
    // Wait for detached sessions and in-flight dials (connect timeout is 5 s) so none outlive us.
    for (int i = 0; i < 400 && (impl_->sessions.load() > 0 || impl_->dialing.load() > 0); ++i) {
        {
            std::lock_guard lock(impl_->mu);
            for (const auto& [id, p] : impl_->peers) {
                std::lock_guard w(p->wmu);
                if (p->fd >= 0) ::shutdown(p->fd, SHUT_RDWR);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    impl_->save_peers();
}

std::string P2pNode::bound() const { return impl_ ? impl_->bound : std::string(); }

std::vector<std::string> select_diverse_outbound_ips(const std::vector<std::string>& existing_outbound_ips,
                                                     const std::vector<std::string>& candidate_ips,
                                                     size_t max_select, int max_per_slash16) {
    std::map<uint16_t, int> slash16_counts;
    for (const auto& ip : existing_outbound_ips) {
        auto v = ipv4_of(ip);
        if (!v || (*v >> 24) == 127) continue;
        ++slash16_counts[static_cast<uint16_t>(*v >> 16)];
    }
    std::vector<std::string> chosen;
    std::vector<bool> picked(candidate_ips.size(), false);
    for (int pass = 0; pass < 2 && chosen.size() < max_select; ++pass) {
        for (size_t i = 0; i < candidate_ips.size() && chosen.size() < max_select; ++i) {
            if (picked[i]) continue;
            auto v = ipv4_of(candidate_ips[i]);
            if (v && (*v >> 24) != 127) {
                uint16_t s16 = static_cast<uint16_t>(*v >> 16);
                int cur = slash16_counts[s16];
                if (pass == 0 && cur > 0) continue;
                if (cur >= max_per_slash16) continue;
                ++slash16_counts[s16];
            }
            picked[i] = true;
            chosen.push_back(candidate_ips[i]);
        }
    }
    return chosen;
}


void P2pNode::broadcast_snapshot_advertisement() {
    if (!impl_ || impl_->stop.load()) return;
    for (const auto& p : impl_->ready_peers()) impl_->send_snapadv(p);
}

bool P2pNode::send_get_snapshot_manifest(uint64_t peer_id, const Hash& file_sha256) {
    if (!impl_ || impl_->stop.load()) return false;
    std::shared_ptr<Impl::Peer> p;
    {
        std::lock_guard lock(impl_->mu);
        auto it = impl_->peers.find(peer_id);
        if (it == impl_->peers.end() || !it->second->ready.load()) return false;
        p = it->second;
    }
    SnapshotManifestRequest req{file_sha256};
    return impl_->send(p, "getsnapman", req.to_bytes());
}

bool P2pNode::send_get_snapshot_chunk(uint64_t peer_id, const Hash& file_sha256, uint32_t chunk_index) {
    if (!impl_ || impl_->stop.load()) return false;
    std::shared_ptr<Impl::Peer> p;
    {
        std::lock_guard lock(impl_->mu);
        auto it = impl_->peers.find(peer_id);
        if (it == impl_->peers.end() || !it->second->ready.load()) return false;
        p = it->second;
    }
    SnapshotChunkRequest req{file_sha256, chunk_index};
    return impl_->send(p, "getsnapchk", req.to_bytes());
}

void P2pNode::penalize_peer(uint64_t peer_id, int points, const std::string& reason) {
    if (!impl_ || impl_->stop.load()) return;
    std::shared_ptr<Impl::Peer> p;
    {
        std::lock_guard lock(impl_->mu);
        auto it = impl_->peers.find(peer_id);
        if (it == impl_->peers.end()) return;
        p = it->second;
    }
    impl_->misbehave(p, points, reason);
}

bool P2pNode::request_backfill_block(uint64_t target_height, const Hash& hash) {
    if (!impl_ || impl_->stop.load()) return false;
    auto ready = impl_->ready_peers();
    for (const auto& p : ready) {
        if (!impl_->peer_serves_height(p, target_height)) continue;
        std::vector<uint8_t> out;
        append_u32(out, 1);
        out.insert(out.end(), hash.begin(), hash.end());
        if (impl_->send(p, "getdata", out)) return true;
    }
    return false;
}

bool P2pNode::is_ibd_active() const {
    if (!impl_) return false;
    return impl_->ibd_sync_active();
}

}  // namespace tachyoncoin
