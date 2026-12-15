#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

namespace tachyoncoin {
int run_demo(int argc, char** argv);
std::string execute_demo(const std::string& bitcoind, const std::filesystem::path& data_dir, uint16_t btc_port);
}
