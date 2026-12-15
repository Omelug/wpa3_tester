#pragma once
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include "net_parser/dot11/dot11_defs.h"
#include "config/Actor_Config/Actor_Config_external.h"
#include "config/RunStatus.h"
#include "net_parser/mac_addr.h"
namespace wpa3_tester::scan {
struct RsnInfo {
	uint16_t caps = 0;
	std::vector<dot11::Akm> akms;
};
class ScanAP {
public:
	std::string ssid;
	MacAddr bssid;
	frame_raw_t beacon_raw;
	std::optional<RsnInfo> rsn;
	std::set<MacAddr> stations;
	[[nodiscard]] std::string to_str() const;
	[[nodiscard]] bool is_enterprise() const;
	[[nodiscard]] std::string mfp_str() const;
	[[nodiscard]] std::vector<std::string> akm_strings() const;
	void load(const frame_raw_t &raw);
};
std::optional<frame_raw_t> handle_beacon(
	const frame_raw_t &raw, const MacAddr &ap_mac,
	const std::optional<std::filesystem::path> &beacon_pcap);
frame_raw_t RSN_scan(const std::string &interface, int timeout_sec,
	const MacAddr &ap_mac,
	const std::optional<std::filesystem::path> &beacon_pcap = std::nullopt,
	const std::optional<std::string> &netns = std::nullopt);
void fill_actor_caps_from_beacon(const frame_raw_t &frame, Actor_Config_external &cfg);
Actor_Config_external scan_ap_actor(const std::string &iface, const std::string &bssid, int timeout_sec);
}
