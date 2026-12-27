#include "tachyoncoin/p2p_crypto.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <vector>

using clock_type = std::chrono::steady_clock;

static double median_us(std::vector<double>& v) {
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

int main() {
    using namespace tachyoncoin;
    constexpr int kIters = 200;
    std::vector<double> handshake;
    handshake.reserve(kIters);
    for (int i = 0; i < kIters; ++i) {
        auto t0 = clock_type::now();
        auto init = p2p_hybrid_begin();
        auto resp = p2p_hybrid_respond(init.hello);
        std::vector<uint8_t> v1(169, 1), v2(169, 2);
        auto tr = p2p_handshake_transcript({1, 2, 3, 4}, v1, v2, init.hello, resp->reply);
        auto a = p2p_hybrid_finish_initiator(init, resp->reply, tr, true);
        auto b = p2p_hybrid_finish_responder(*resp, init.hello, tr, true);
        auto t1 = clock_type::now();
        if (!a || !b || a->session_id != b->session_id) return 1;
        handshake.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }

    std::array<uint8_t, 32> key{};
    key[1] = 9;
    std::vector<uint8_t> msg(256, 0x5a);
    constexpr int kMsg = 20000;
    auto t0 = clock_type::now();
    for (int i = 0; i < kMsg; ++i) {
        auto boxed = p2p_aead_seal(key, static_cast<uint64_t>(i), msg.data(), msg.size());
        auto opened = p2p_aead_open(key, static_cast<uint64_t>(i), boxed.data(), boxed.size());
        if (!opened) return 1;
    }
    auto t1 = clock_type::now();
    double per_msg_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / kMsg;
    auto boxed = p2p_aead_seal(key, 0, msg.data(), msg.size());

    std::cout << "handshake_median_us " << median_us(handshake) << "\n";
    std::cout << "handshake_min_us " << *std::min_element(handshake.begin(), handshake.end()) << "\n";
    std::cout << "handshake_max_us " << *std::max_element(handshake.begin(), handshake.end()) << "\n";
    std::cout << "aead_seal_open_256B_us " << per_msg_us << "\n";
    std::cout << "plain_frame_overhead_bytes 24\n";
    std::cout << "encrypted_record_overhead_bytes " << (4 + (boxed.size() - msg.size())) << "\n";
    std::cout << "encrypted_vs_plain_extra_bytes " << (4 + 16) << "\n";
    return 0;
}
