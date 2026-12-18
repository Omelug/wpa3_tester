#pragma once
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>
#include "types.h"

struct CacheEntry {
	int64_t mtime_ns = 0;
	uintmax_t file_sz = 0;
	std::vector<Alert> alerts;
};

using Cache = std::unordered_map<std::string, CacheEntry>;
Cache load_cache(const std::filesystem::path &path);
void save_cache(const Cache &cache, const std::filesystem::path &path);
bool cache_hit(const Cache &cache, const std::filesystem::path &pcap);
// writes a new entry for pcap into cache
void cache_store(Cache &cache, const std::filesystem::path &pcap, const std::vector<Alert> &alerts);
