#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include "attacks/DoS_hard/dos_helpers.h"
#include "attacks/sae_helper.h"
#include "config/RunStatus.h"

namespace wpa3_tester::pmk_gobbler {
struct ACMCookie {
	MacAddr sta_mac;
	std::vector<uint8_t> token;
};

struct CookieStore {
	std::unordered_map<MacAddr,
		ACMCookie> queue; // key = sta_mac.to_string()
	std::mutex mtx;
	std::atomic<bool> stop{ false };
};

std::optional<ACMCookie> parse_acm_response(const frame_raw_t &frame);
void capture_cookies(const std::string &sniff_iface, const MacAddr &ap_mac, CookieStore &store);
std::pair<ACMCookie, int> trigger_acm(const std::string &iface, const std::string &sniff_iface,
	const std::string &att_mac, const MacAddr &ap_mac, int acm_pause_millisec, int trigger_count,
	const sae_helper::SAEPair &sae_params, int burst_size = 1);
void burst_with_cookies(const std::string &iface, const std::string &sta_mac, const MacAddr &ap_mac, CookieStore &store,
	int attack_time_sec, const sae_helper::SAEPair &sae_params, size_t burst_size, size_t frames_per_second_limit,
	int cookie_wait_ms, size_t round_frames, int harvest_interval_ms);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
}
