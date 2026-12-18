#pragma once
#include <filesystem>
#include <string_view>
#include <vector>
#include "types.h"
// Run all plugins whose hint matches attack_hint (substring match).
// If attack_hint is empty, all plugins run.
std::vector<Alert> run_plugins(const std::filesystem::path &pcap, std::string_view hint = {});
