#pragma once
#include <filesystem>
#include <optional>
#include "config/RunStatus.h"
#include "net_parser/mac_addr.h"

namespace wpa3_tester::scan {
class ScanAP {
public:
	std::string ssid;
	MacAddr bssid;
	Tins::Dot11Beacon beacon;
	std::optional<Tins::RSNInformation> rsn;
	std::set<MacAddr> stations;

	static void print_AKMs(std::stringstream &ss, const Tins::RSNInformation::akm_type &akms);
	static void print_AKM(std::stringstream &ss, Tins::RSNInformation::AKMSuites akm);
	[[nodiscard]] std::string to_str() const;
	[[nodiscard]] bool is_enterprise() const;
	[[nodiscard]] std::string mfp_str() const;
	[[nodiscard]] std::vector<std::string> akm_strings() const;
	void load(const std::unique_ptr<Tins::Dot11Beacon> &beacon_to_load);
};

std::optional<std::unique_ptr<Tins::Dot11Beacon>> handle_beacon(
	Tins::PDU &pdu, const MacAddr &ap_mac, const std::optional<std::filesystem::path> &beacon_pcap);

std::unique_ptr<Tins::Dot11Beacon> RSN_scan(const std::string &interface, int timeout_sec,
	const MacAddr &ap_mac, const std::optional<std::filesystem::path> &beacon_pcap = std::nullopt,
	const std::optional<std::string> &netns = std::nullopt);

//TODO scan
// check ACm threshold
// check SAE GROUPS
}
