#include "cache.h"
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <print>
namespace fs = std::filesystem;
using json   = nlohmann::json;
// JSON helpers
static json alert_to_json(const Alert& a) {
    return { {"ts_sec",  a.ts_sec},
             {"phyname", a.phyname},
             {"devmac",  a.devmac},
             {"header",  a.header},
             {"text",    a.text} };
}
static Alert alert_from_json(const json& j) {
    Alert a;
    a.ts_sec  = j.value("ts_sec",  int64_t{0});
    a.phyname = j.value("phyname", std::string{});
    a.devmac  = j.value("devmac",  std::string{});
    a.header  = j.value("header",  std::string{});
    a.text    = j.value("text",    std::string{});
    return a;
}
// public
Cache load_cache(const fs::path& path){
    Cache cache;
    std::ifstream f(path);
    if (!f) return cache;
    try {
        auto root = json::parse(f);
        for (const auto& [key, val] : root.items()) {
            CacheEntry e;
            e.mtime_ns = val.value("mtime_ns", int64_t{0});
            e.file_sz  = val.value("file_sz",  uintmax_t{0});
            for (const auto& aj : val.value("alerts", json::array()))
                e.alerts.push_back(alert_from_json(aj));
            cache[key] = std::move(e);
        }
    } catch (const std::exception& e) {
        std::println(stderr, "[cache] parse error in {}: {}", path.c_str(), e.what());
    }
    return cache;
}
void save_cache(const Cache& cache, const fs::path& path){
    json root = json::object();
    for (const auto& [key, e] : cache) {
        json alerts = json::array();
        for (const auto& a : e.alerts) alerts.push_back(alert_to_json(a));
        root[key] = { {"mtime_ns", e.mtime_ns},
                      {"file_sz",  e.file_sz},
                      {"alerts",   std::move(alerts)} };
    }
    std::ofstream f(path);
    f << root.dump(2) << '\n';
}
bool cache_hit(const Cache& cache, const fs::path& pcap)
{
	const auto it = cache.find(pcap.string());
    if (it == cache.end()) {
        std::println(stderr, "  [cache miss: not in cache] key={}", pcap.c_str());
        return false;
    }
    std::error_code ec;
	const auto lwt   = fs::last_write_time(pcap, ec);
    if (ec) return false;
	const auto mtime = lwt.time_since_epoch().count();
	const auto sz    = fs::file_size(pcap, ec);
    if (ec) return false;
	const bool ok = it->second.mtime_ns == mtime && it->second.file_sz == sz;
    if (!ok)
        std::println(stderr, "  [cache miss: stale] path={}  mtime={} vs {}  sz={} vs {}",
                pcap.c_str(),
                static_cast<long long>(it->second.mtime_ns), static_cast<long long>(mtime),
                static_cast<size_t>(it->second.file_sz), static_cast<size_t>(sz));
    return ok;
}
void cache_store(Cache& cache, const fs::path& pcap, const std::vector<Alert>& alerts)
{
    std::error_code ec;
	const auto lwt = fs::last_write_time(pcap, ec);
    CacheEntry e;
    e.mtime_ns = ec ? 0 : lwt.time_since_epoch().count();
    e.file_sz  = ec ? 0 : fs::file_size(pcap, ec);
    e.alerts   = alerts;
    cache[pcap.string()] = std::move(e);
}
