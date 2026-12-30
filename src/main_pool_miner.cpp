#include "tachyoncoin/common.hpp"
#include "tachyoncoin/netcompat.hpp"
#include "tachyoncoin/randomx.hpp"
#include "tachyoncoin/types.hpp"

#include <nlohmann/json.hpp>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_stop{false};

void handle_signal(int) { g_stop.store(true); }

struct StratumJob {
    uint64_t generation = 0;
    std::string job_id;
    std::vector<uint8_t> header;
    size_t nonce_offset = tachyoncoin::kNonceOffset;
    bool is_randomx = false;
    tachyoncoin::Hash rx_seed{};
    tachyoncoin::Hash share_target{};
    tachyoncoin::Hash network_target{};
    uint64_t height = 0;
};

int connect_tcp(const std::string& host, uint16_t port) {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (auto* p = res; p != nullptr; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        tachyoncoin::set_nosigpipe(fd);
        struct timeval tv {};
        tv.tv_sec = 5;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            break;
        }
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

bool send_all(int fd, const std::string& line) {
    size_t sent = 0;
    while (sent < line.size()) {
        ssize_t n = ::send(fd, line.data() + sent, line.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

void usage() {
    std::cout << "Usage: tachyoncoin-pool-miner --pool HOST:PORT --address tchq1... "
                 "[--worker NAME] [--threads N] [--mode light|fast] [--max-shares N]\n"
                 "       [--pool HOST:PORT ...] [--backup-pool HOST:PORT ...]\n"
                 "Legacy tch1 addresses still work. Repeat --pool or add --backup-pool for failover.\n"
                 "The miner tries pools in order and returns to the first pool after a backup disconnects.\n";
}

bool parse_pool_endpoint(const std::string& pool_ep, std::string& host, uint16_t& port) {
    auto colon = pool_ep.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= pool_ep.size()) return false;
    host = pool_ep.substr(0, colon);
    try {
        unsigned long value = std::stoul(pool_ep.substr(colon + 1));
        if (value == 0 || value > 65535) return false;
        port = static_cast<uint16_t>(value);
    } catch (...) {
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    tachyoncoin::ignore_sigpipe();
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::vector<std::string> pool_eps;
    std::string address;
    std::string worker = "default";
    unsigned threads = 1;
    std::string mode = "light";
    uint64_t max_shares = 0;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << a << "\n";
                std::exit(1);
            }
            return argv[++i];
        };
        if (a == "--pool" || a == "--backup-pool") pool_eps.push_back(next());
        else if (a == "--address") address = next();
        else if (a == "--worker") worker = next();
        else if (a == "--threads") threads = std::max<unsigned>(1, static_cast<unsigned>(std::stoul(next())));
        else if (a == "--mode") mode = next();
        else if (a == "--max-shares") max_shares = std::stoull(next());
        else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        }
    }

    if (pool_eps.empty() || address.empty()) {
        usage();
        return 1;
    }

    try {
        (void)tachyoncoin::decode_address(address);
    } catch (const std::exception& e) {
        std::cerr << "Invalid tchq1 or tch1 address: " << e.what() << "\n";
        return 1;
    }

    std::vector<std::pair<std::string, uint16_t>> pools;
    for (const auto& pool_ep : pool_eps) {
        std::string host;
        uint16_t port = 0;
        if (!parse_pool_endpoint(pool_ep, host, port)) {
            std::cerr << "--pool and --backup-pool must be HOST:PORT\n";
            return 1;
        }
        pools.push_back({host, port});
    }
    size_t pool_index = 0;
    std::string host = pools[pool_index].first;
    uint16_t port = pools[pool_index].second;

    tachyoncoin::randomx_set_mode(tachyoncoin::randomx_mode_from_name(mode));
    std::string login = address + "." + worker;

    std::cout << "[pool-miner] Zero-sync TachyonCoin pool miner starting\n"
              << "[pool-miner] Pool: " << host << ":" << port << " | Address: " << address
              << " | Worker: " << worker << " | Threads: " << threads << " | RandomX mode: " << mode << "\n";
    if (pools.size() > 1) {
        std::cout << "[pool-miner] Failover pools:";
        for (size_t i = 1; i < pools.size(); ++i) std::cout << " " << pools[i].first << ":" << pools[i].second;
        std::cout << "\n";
    }
    std::cout << std::flush;

    std::mutex job_mu;
    StratumJob current_job;
    std::atomic<uint64_t> job_gen{0};
    std::atomic<uint64_t> hashes_total{0};
    std::atomic<uint64_t> shares_submitted{0};
    std::atomic<uint64_t> shares_accepted{0};
    std::atomic<uint64_t> shares_rejected{0};

    std::mutex sock_mu;
    std::atomic<int> active_fd{-1};
    std::atomic<uint64_t> rpc_id{10};
    std::mutex queue_mu;
    std::condition_variable queue_cv;
    struct QueuedSubmit {
        std::string line;
        std::string job_id;
        uint64_t height = 0;
        bool block_candidate = false;
    };
    std::deque<QueuedSubmit> submit_q;
    QueuedSubmit pending_submit;
    bool have_pending_submit = false;
    bool submit_inflight = false;

    // The live pool keeps earlier jobs for the same tip, and rejects a job once
    // its height is no longer the current work. It also handles one submit at a
    // time per connection. A light-mode miner can find shares faster than that,
    // and the unread backlog is rejected as stale after the next height.
    auto job_still_accepted = [&](const std::string& job_id, uint64_t height) {
        std::lock_guard lk(job_mu);
        if (current_job.job_id.empty()) return false;
        if (current_job.job_id == job_id) return true;
        return height != 0 && current_job.height == height;
    };

    auto enqueue_submit_locked = [&](QueuedSubmit item) {
        submit_q.push_back(std::move(item));
        submit_inflight = true;
        shares_submitted.fetch_add(1);
    };

    auto submit_share = [&](const std::string& job_id, uint64_t height, uint32_t nonce, bool block_candidate) {
        if (!job_still_accepted(job_id, height)) return;
        uint64_t id = rpc_id.fetch_add(1);
        nlohmann::json req = {
            {"id", id},
            {"method", "mining.submit"},
            {"params", nlohmann::json::array({login, job_id, nonce})},
        };
        QueuedSubmit item;
        item.line = req.dump() + "\n";
        item.job_id = job_id;
        item.height = height;
        item.block_candidate = block_candidate;
        {
            std::lock_guard lk(queue_mu);
            if (submit_inflight) {
                if (!have_pending_submit || block_candidate || !pending_submit.block_candidate) {
                    pending_submit = std::move(item);
                    have_pending_submit = true;
                }
                return;
            }
            enqueue_submit_locked(std::move(item));
        }
        queue_cv.notify_one();
    };

    auto finish_submit = [&]() {
        QueuedSubmit next;
        bool send_next = false;
        {
            std::lock_guard lk(queue_mu);
            submit_inflight = false;
            if (have_pending_submit) {
                next = std::move(pending_submit);
                have_pending_submit = false;
                send_next = true;
            }
        }
        if (send_next && job_still_accepted(next.job_id, next.height)) {
            std::lock_guard lk(queue_mu);
            if (!submit_inflight) {
                enqueue_submit_locked(std::move(next));
                queue_cv.notify_one();
            }
        }
    };

    std::thread submit_thread([&] {
        while (!g_stop.load()) {
            QueuedSubmit item;
            {
                std::unique_lock lk(queue_mu);
                queue_cv.wait_for(lk, std::chrono::milliseconds(200), [&] {
                    return g_stop.load() || !submit_q.empty();
                });
                if (submit_q.empty()) continue;
                item = std::move(submit_q.front());
                submit_q.pop_front();
            }
            if (!job_still_accepted(item.job_id, item.height)) {
                finish_submit();
                continue;
            }
            std::lock_guard lk(sock_mu);
            int fd = active_fd.load();
            if (fd < 0 || !send_all(fd, item.line)) {
                finish_submit();
                continue;
            }
        }
    });

    // Start worker threads
    std::vector<std::thread> workers;
    workers.reserve(threads);
    for (unsigned tid = 0; tid < threads; ++tid) {
        workers.emplace_back([&, tid] {
            std::random_device rd;
            std::mt19937 rng(rd() ^ (tid * 2654435761u));
            uint32_t nonce = rng();
            uint64_t local_gen = 0;
            StratumJob job;
            std::vector<uint8_t> hdr;

            while (!g_stop.load()) {
                uint64_t g = job_gen.load(std::memory_order_acquire);
                if (g == 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
                if (g != local_gen) {
                    std::lock_guard lk(job_mu);
                    job = current_job;
                    local_gen = job.generation;
                    hdr = job.header;
                    nonce = (rng() & 0xffffff00u) + tid;
                    if (job.is_randomx) tachyoncoin::randomx_prepare_fast(job.rx_seed);
                }
                if (hdr.size() < job.nonce_offset + 4) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }

                // Patch 4-byte LE nonce at nonce_offset (180)
                hdr[job.nonce_offset] = static_cast<uint8_t>(nonce);
                hdr[job.nonce_offset + 1] = static_cast<uint8_t>(nonce >> 8);
                hdr[job.nonce_offset + 2] = static_cast<uint8_t>(nonce >> 16);
                hdr[job.nonce_offset + 3] = static_cast<uint8_t>(nonce >> 24);

                tachyoncoin::Hash h = job.is_randomx
                                          ? tachyoncoin::randomx_mine_hash(job.rx_seed, hdr.data(), hdr.size())
                                          : tachyoncoin::sha256d(hdr.data(), hdr.size());
                hashes_total.fetch_add(1, std::memory_order_relaxed);

                // Submit share-target hits and any hash that already meets the network
                // block target. Per-worker vardiff may sit above network difficulty, so a
                // network-valid nonce must still be submitted even if it misses share_target.
                if (tachyoncoin::hash_meets_target(h, job.share_target) ||
                    tachyoncoin::hash_meets_target(h, job.network_target)) {
                    submit_share(job.job_id, job.height, nonce,
                                 tachyoncoin::hash_meets_target(h, job.network_target));
                    if (max_shares > 0 && shares_submitted.load() >= max_shares) {
                        // Brief wait for response before stopping
                        std::this_thread::sleep_for(std::chrono::milliseconds(250));
                    }
                }
                nonce += threads;
            }
        });
    }

    // Periodic status printer
    std::thread stats_thread([&] {
        uint64_t prev_h = 0;
        auto prev_t = std::chrono::steady_clock::now();
        while (!g_stop.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            if (g_stop.load()) break;
            auto now = std::chrono::steady_clock::now();
            uint64_t cur_h = hashes_total.load(std::memory_order_relaxed);
            double dt = std::chrono::duration<double>(now - prev_t).count();
            double hps = dt > 0 ? static_cast<double>(cur_h - prev_h) / dt : 0.0;
            prev_h = cur_h;
            prev_t = now;
            uint64_t hgt = 0;
            std::string algo = "-";
            {
                std::lock_guard lk(job_mu);
                hgt = current_job.height;
                algo = current_job.is_randomx ? "randomx" : "sha256d";
            }
            std::cout << "[pool-miner] hashrate=" << std::fixed << std::setprecision(1) << hps
                      << " H/s | height=" << hgt << " | algo=" << algo
                      << " | accepted=" << shares_accepted.load()
                      << " | rejected=" << shares_rejected.load() << "\n"
                      << std::flush;
        }
    });

    // Stratum connection loop with auto-reconnect and ordered pool failover.
    while (!g_stop.load()) {
        host = pools[pool_index].first;
        port = pools[pool_index].second;
        int fd = connect_tcp(host, port);
        if (fd < 0) {
            std::cerr << "[pool-miner] Could not connect to " << host << ":" << port << ", retrying in 2s...\n";
            if (pools.size() > 1) pool_index = (pool_index + 1) % pools.size();
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        {
            std::lock_guard lk(sock_mu);
            active_fd.store(fd);
        }
        std::cout << "[pool-miner] Connected to " << host << ":" << port << "\n" << std::flush;

        nlohmann::json sub = {{"id", 1}, {"method", "mining.subscribe"}, {"params", nlohmann::json::array({"tachyoncoin-pool-miner/1.0"})}};
        nlohmann::json auth = {{"id", 2}, {"method", "mining.authorize"}, {"params", nlohmann::json::array({login, "x"})}};
        bool ok = false;
        {
            std::lock_guard lk(sock_mu);
            ok = send_all(fd, sub.dump() + "\n") && send_all(fd, auth.dump() + "\n");
        }
        if (!ok) {
            std::lock_guard lk(sock_mu);
            active_fd.store(-1);
            ::close(fd);
            continue;
        }

        std::string buf;
        char chunk[4096];
        while (!g_stop.load()) {
            ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            buf.append(chunk, static_cast<size_t>(n));
            if (buf.size() > 1 << 20) {
                std::cerr << "[pool-miner] Stratum receive buffer overflow, reconnecting\n";
                break;
            }
            size_t pos = 0;
            while ((pos = buf.find('\n')) != std::string::npos) {
                std::string line = buf.substr(0, pos);
                buf.erase(0, pos + 1);
                if (line.empty()) continue;
                try {
                    auto msg = nlohmann::json::parse(line);
                    if (msg.contains("method") && msg["method"].is_string()) {
                        std::string m = msg["method"].get<std::string>();
                        if (m == "mining.notify" && msg.contains("params") && msg["params"].is_array()) {
                            const auto& p = msg["params"];
                            if (p.size() >= 8) {
                                StratumJob j;
                                j.job_id = p[0].get<std::string>();
                                j.header = tachyoncoin::hex_decode(p[1].get<std::string>());
                                j.nonce_offset = p[2].get<size_t>();
                                j.is_randomx = (p[3].get<std::string>() == "randomx");
                                std::string seed_hex = p[4].get<std::string>();
                                if (j.is_randomx && !seed_hex.empty()) {
                                    auto sb = tachyoncoin::hex_decode(seed_hex);
                                    if (sb.size() == 32) std::memcpy(j.rx_seed.data(), sb.data(), 32);
                                }
                                auto st = tachyoncoin::hex_decode(p[5].get<std::string>());
                                if (st.size() == 32) std::memcpy(j.share_target.data(), st.data(), 32);
                                auto nt = tachyoncoin::hex_decode(p[6].get<std::string>());
                                if (nt.size() == 32) std::memcpy(j.network_target.data(), nt.data(), 32);
                                j.height = p[7].get<uint64_t>();
                                bool height_changed = false;
                                {
                                    std::lock_guard lk(job_mu);
                                    height_changed = current_job.height != 0 && current_job.height != j.height;
                                    j.generation = current_job.generation + 1;
                                    current_job = std::move(j);
                                    job_gen.store(current_job.generation, std::memory_order_release);
                                }
                                if (height_changed) {
                                    std::lock_guard lk(queue_mu);
                                    submit_q.clear();
                                    have_pending_submit = false;
                                }
                            }
                        }
                    } else if (msg.contains("id") && msg["id"].is_number_unsigned()) {
                        uint64_t id = msg["id"].get<uint64_t>();
                        if (id == 2) {
                            if (msg.contains("result") && msg["result"].is_boolean() && msg["result"].get<bool>()) {
                                std::cout << "[pool-miner] Authorized as " << login << "\n" << std::flush;
                            } else {
                                std::cerr << "[pool-miner] Authorization failed: " << line << "\n";
                                g_stop.store(true);
                                break;
                            }
                        } else if (id >= 10) {
                            if (msg.contains("result") && msg["result"].is_boolean() && msg["result"].get<bool>()) {
                                auto acc = shares_accepted.fetch_add(1) + 1;
                                finish_submit();
                                if (max_shares > 0 && acc >= max_shares) {
                                    std::cout << "[pool-miner] Reached --max-shares=" << max_shares << ", exiting cleanly\n" << std::flush;
                                    g_stop.store(true);
                                    break;
                                }
                            } else {
                                shares_rejected.fetch_add(1);
                                finish_submit();
                                std::cerr << "[pool-miner] Share rejected: " << line << "\n";
                            }
                        }
                    }
                } catch (const std::exception& e) {
                    std::cerr << "[pool-miner] Parse error: " << e.what() << "\n";
                }
            }
        }
        {
            std::lock_guard lk(sock_mu);
            active_fd.store(-1);
            ::close(fd);
        }
        {
            std::lock_guard lk(queue_mu);
            submit_q.clear();
            have_pending_submit = false;
            submit_inflight = false;
        }
        job_gen.store(0, std::memory_order_release);
        if (!g_stop.load()) {
            std::cerr << "[pool-miner] Disconnected from pool, reconnecting in 2s...\n";
            // After a live session drops, try the next pool once, then prefer the primary again
            // on the following failure so a recovered primary is not abandoned.
            if (pools.size() > 1) {
                if (pool_index + 1 < pools.size()) ++pool_index;
                else pool_index = 0;
            }
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
    }

    queue_cv.notify_all();
    for (auto& t : workers) t.join();
    if (submit_thread.joinable()) submit_thread.join();
    if (stats_thread.joinable()) stats_thread.join();
    tachyoncoin::randomx_shutdown();
    return 0;
}
