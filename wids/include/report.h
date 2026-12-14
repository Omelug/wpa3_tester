#pragma once
#include "types.h"
#include <filesystem>
#include <string>
#include <vector>

void parse_pcap_path(const std::filesystem::path& pcap,
                     const std::filesystem::path& root,
                     std::string& test_name,
                     std::string& observer,
                     std::string& attacker);
std::string build_html(const std::vector<PcapRecord>& records);
void write_csv(const std::vector<PcapRecord>& records, const std::filesystem::path& path);
