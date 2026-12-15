#include "tachyoncoin/node.hpp"

#include <iostream>

int main(int argc, char** argv) {
    std::string rpc;
    uint64_t blocks = 1;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--rpc" && i + 1 < argc) rpc = argv[++i];
        else if (a == "--blocks" && i + 1 < argc) blocks = std::stoull(argv[++i]);
    }
    if (rpc.empty()) {
        std::cerr << "usage: tachyon-miner --rpc URL [--blocks N]\n";
        return 2;
    }
    try {
        auto result = tachyoncoin::l2_call(rpc, "tachyoncoin_generate", {{"blocks", blocks}});
        std::cout << result.dump(2) << "\n";
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
