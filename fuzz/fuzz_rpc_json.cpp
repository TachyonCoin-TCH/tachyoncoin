#include "tachyoncoin/node.hpp"

#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > (1u << 16)) return 0;
    try {
        std::string body(reinterpret_cast<const char*>(data), size);
        auto response = tachyoncoin::handle_rpc_request(body);
        if (response.empty()) __builtin_trap();
    } catch (const std::exception&) {
    }
    return 0;
}
