#pragma once
#include <filesystem>
#include <string>
#include <vector>
#include "types.h"
void parse_pcap_path(const std::filesystem::path &pcap, const std::filesystem::path &root, std::string &test_name,
	std::string &observer, std::string &attacker);
std::string build_html(const std::vector<PcapRecord> &records);
std::string build_test_html(const std::filesystem::path &test_data_dir);
void write_csv(const std::vector<PcapRecord> &records, const std::filesystem::path &path);
