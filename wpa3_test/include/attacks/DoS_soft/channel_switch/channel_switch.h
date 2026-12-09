#pragma once
#include <optional>
#include <string>
#include "config/RunStatus.h"
#include "system/wifi_channel.h"
namespace wpa3_tester::CSA_attack {
constexpr int CHANNEL_SWITCH_MAX = 3;
frame_raw_t get_CSA_beacon(const Tins::HWAddress<6> &ap_mac, const Channel &ap_channel, const Channel &new_channel,
	int switch_count = 3, const frame_raw_t *src_raw = nullptr);
std::vector<frame_raw_t> get_CSA_frames(const Tins::HWAddress<6> &ap_mac, const Channel &ap_channel,
	const Channel &new_channel, const std::unique_ptr<Tins::Dot11Beacon> &beacon, const Tins::HWAddress<6> &sta_mac,
	bool add_deauth = false);
void update_time_CSA_frames(std::vector<frame_raw_t> &frames,
	uint64_t ap_tsf_base, std::chrono::steady_clock::time_point capture_time);
void check_vulnerable(const Tins::HWAddress<6> &ap_mac, const Tins::HWAddress<6> &sta_mac,
	const std::string &iface_name, const std::string &ssid, const Channel &ap_channel, const Channel &new_channel,
	int ms_interval, int attack_time, int RSN_scan_timeout_sec, const std::optional<std::string> &netns = std::nullopt);
void setup_chs_attack(RunStatus &rs);
// registered functions in tester
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
//help observer functions
void speed_observation_start(RunStatus &rs);
}
