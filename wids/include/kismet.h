#pragma once
#include <filesystem>
#include <vector>
#include "types.h"

std::vector<std::vector<Alert>> kismet_alerts_batch(const std::vector<std::filesystem::path>& pcaps);
std::vector<Alert> kismet_alerts_for(const std::filesystem::path& pcap);
