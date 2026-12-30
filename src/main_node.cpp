#include "tachyoncoin/netcompat.hpp"
#include "tachyoncoin/node.hpp"

#ifdef __GLIBC__
#include <malloc.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

namespace {

std::vector<std::string> split_list(const char* raw) {
    std::vector<std::string> out;
    if (!raw) return out;
    std::stringstream ss(raw);
    std::string item;
    while (std::getline(ss, item, ',')) {
        auto a = item.find_first_not_of(" \t");
        auto b = item.find_last_not_of(" \t\r\n");
        if (a != std::string::npos) out.push_back(item.substr(a, b - a + 1));
    }
    return out;
}

std::atomic<bool> g_stop{false};
extern "C" void on_signal(int) { g_stop = true; }

void add_unique(std::vector<std::string>& to, const std::vector<std::string>& from) {
    for (const auto& s : from)
        if (std::find(to.begin(), to.end(), s) == to.end()) to.push_back(s);
}

const char* kUsage =
    "usage: tachyoncoin-node --config FILE [--mine] [--network NAME] [--addnode H:P] [--connect H:P]\n"
    "                        [--seednode H:P] [--dnsseed HOST] [--no-default-seeds]\n"
    "                        [--export-snapshot FILE] [--load-snapshot FILE|URL]\n"
    "                        [--snapshot-sync] [--snapshot-hash HEX] [--snapshot-height N]\n"
    "                        [--backfill-history]\n"
    "env: TACHYON_SEEDS=H:P,H:P  TACHYON_DNS_SEEDS=host1,host2  TACHYON_NO_DEFAULT_SEEDS=1\n";

}  // namespace

int main(int argc, char** argv) {
    tachyoncoin::ignore_sigpipe();
#ifdef __GLIBC__
    // One malloc arena: the miner, RPC workers and p2p threads otherwise fragment separate arenas and RSS ratchets up.
    mallopt(M_ARENA_MAX, 1);
#endif
    std::string config;
    bool mine = false;
    bool no_default_seeds = false;
    std::string network;
    std::string export_snap;
    std::string load_snap;
    bool snapshot_sync = false;
    std::string snapshot_hash;
    std::optional<uint64_t> snapshot_height;
    bool backfill_history = false;
    std::vector<std::string> addnode;
    std::vector<std::string> connect;
    std::vector<std::string> seeds;
    std::vector<std::string> dns;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) config = argv[++i];
        else if (a == "--mine") mine = true;
        else if (a == "--network" && i + 1 < argc) network = argv[++i];
        else if (a == "--addnode" && i + 1 < argc) addnode.push_back(argv[++i]);
        else if (a == "--connect" && i + 1 < argc) connect.push_back(argv[++i]);
        else if (a == "--seednode" && i + 1 < argc) seeds.push_back(argv[++i]);
        else if (a == "--dnsseed" && i + 1 < argc) dns.push_back(argv[++i]);
        else if (a == "--no-default-seeds") no_default_seeds = true;
        else if (a == "--export-snapshot" && i + 1 < argc) export_snap = argv[++i];
        else if (a == "--load-snapshot" && i + 1 < argc) load_snap = argv[++i];
        else if (a == "--snapshot-sync") snapshot_sync = true;
        else if (a == "--snapshot-hash" && i + 1 < argc) snapshot_hash = argv[++i];
        else if (a == "--snapshot-height" && i + 1 < argc) snapshot_height = std::stoull(argv[++i]);
        else if (a == "--backfill-history") backfill_history = true;
        else {
            std::cerr << kUsage;
            return 2;
        }
    }
    if (!export_snap.empty() && !load_snap.empty()) {
        std::cerr << "--export-snapshot and --load-snapshot cannot be used together\n";
        return 2;
    }
    if (config.empty()) {
        std::cerr << kUsage;
        return 2;
    }
    std::ifstream in(config);
    if (!in) {
        std::cerr << "failed to read " << config << "\n";
        return 1;
    }
    std::string text((std::istreambuf_iterator<char>(in)), {});
    try {
        auto cfg = tachyoncoin::NodeConfig::from_toml(text);
        if (!network.empty()) cfg.network = tachyoncoin::network_from_name(network);
        cfg.addnode.insert(cfg.addnode.end(), addnode.begin(), addnode.end());
        cfg.connect_peers.insert(cfg.connect_peers.end(), connect.begin(), connect.end());
        add_unique(cfg.seed_nodes, seeds);
        add_unique(cfg.seed_nodes, split_list(std::getenv("TACHYON_SEEDS")));
        add_unique(cfg.dns_seeds, dns);
        add_unique(cfg.dns_seeds, split_list(std::getenv("TACHYON_DNS_SEEDS")));
        const char* nd = std::getenv("TACHYON_NO_DEFAULT_SEEDS");
        if (nd && std::string(nd) == "1") no_default_seeds = true;
        // --connect is for private/test setups, so built-in seeds are skipped when it is used.
        if (!no_default_seeds && cfg.connect_peers.empty()) add_unique(cfg.seed_nodes, tachyoncoin::default_seed_nodes(cfg.network));
        if (!export_snap.empty()) {
            auto res = tachyoncoin::export_snapshot(std::move(cfg), export_snap);
            std::cout << "exported snapshot height=" << res.height
                      << " block=" << tachyoncoin::hex_encode(res.block_hash)
                      << " state_root=" << tachyoncoin::hex_encode(res.state_root)
                      << " bytes=" << res.bytes
                      << " sha256=" << tachyoncoin::hex_encode(res.file_sha256)
                      << " path=" << export_snap << std::endl;
            return 0;
        }
        if (!load_snap.empty()) {
            auto res = tachyoncoin::import_snapshot(std::move(cfg), load_snap);
            std::cout << "loaded snapshot height=" << res.height
                      << " base_height=" << res.base_height
                      << " block=" << tachyoncoin::hex_encode(res.block_hash)
                      << " state_root=" << tachyoncoin::hex_encode(res.state_root)
                      << " bytes=" << res.bytes
                      << " sha256=" << tachyoncoin::hex_encode(res.file_sha256)
                      << " source=" << load_snap << std::endl;
            return 0;
        }
        if (snapshot_sync) cfg.snapshot_sync = true;
        if (!snapshot_hash.empty()) cfg.snapshot_hash = snapshot_hash;
        if (snapshot_height) cfg.snapshot_height = snapshot_height;
        if (backfill_history) cfg.backfill_history = true;
        if (mine) cfg.consensus.mine = true;
        auto handle = tachyoncoin::start(std::move(cfg));
        std::cout << "tachyoncoin-node listening on " << handle.rpc_url() << std::endl;
        std::signal(SIGTERM, on_signal);
        std::signal(SIGINT, on_signal);
        while (!g_stop.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
        // Clean stop (saves the peer list). If anything hangs, leave anyway after 5 s, like a plain kill.
        std::thread([] {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            std::_Exit(0);
        }).detach();
        handle.stop();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
