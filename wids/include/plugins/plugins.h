#pragma once
#include <filesystem>
#include <string_view>
#include <vector>
#include "types.h"
// run all matching plugins in a single pass over the pcap.
// If attack_hint is empty, all plugins run.
std::vector<Alert> run_plugins(const std::filesystem::path &pcap, std::string_view attack_hint = {});
