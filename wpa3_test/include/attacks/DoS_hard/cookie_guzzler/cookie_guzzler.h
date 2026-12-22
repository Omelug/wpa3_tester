#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include "attacks/sae_helper.h"
#include "config/RunStatus.h"

namespace wpa3_tester::cookie_guzzler {
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
std::optional<sae_helper::SAEPair> get_commit_values(RunStatus &rs, const std::string &iface,
	const std::string &sniff_iface, const std::string &ssid, const MacAddr &ap_mac, int timeout,
	std::optional<sae_defs::SaeGroup> sae_group = std::nullopt);
std::unordered_map<sae_defs::SaeGroup, sae_helper::SAEPair> get_commit_values_all_groups(
	RunStatus &rs, const std::string &sniff_iface);
sae_helper::SAEPair make_probe_pair(sae_defs::SaeGroup gid);
std::vector<sae_helper::SAEPair> make_sae_commit_pairs(sae_defs::SaeGroup gid, size_t count);
}
