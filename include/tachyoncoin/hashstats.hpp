#pragma once
#include <cstdint>

namespace tachyoncoin {
// Total proof-of-work hashes this process has tried while searching for a nonce.
// mine_nonce (SHA-256d) and mine_nonce_randomx both add to it. The miner screen
// turns two readings of it into a live H/s figure.
uint64_t hashes_tried_total();
void hashes_tried_add(uint64_t n);
}  // namespace tachyoncoin
