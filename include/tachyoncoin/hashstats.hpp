#pragma once
#include <cstdint>

namespace tachyoncoin {
// Total double-SHA-256 hashes this process has actually tried while searching for a nonce.
// Only mine_nonce adds to it. The miner screen turns two readings of it into a live H/s figure.
uint64_t hashes_tried_total();
}  // namespace tachyoncoin
