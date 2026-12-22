#pragma once
#include <filesystem>
#include <string>
#include "logger/log.h"
#include "net_parser/mac_addr.h"

namespace wpa3_tester::openwrt {
// rewrites OpenWrt syslog timestamps to ISO 8601 with an explicit timezone offset
// -> epoch conversion does not depend on the timezone of the parsing machine.
void normalize_openwrt_syslog(const std::filesystem::path &log_path, const std::string &tz_offset);
// return value of <key> from the first block of <block_type> with name <block_name>
std::string uci_get_option(const std::filesystem::path &uci_file, std::string_view block_type,
	std::string_view block_name, std::string_view key);
// return value of <key> from the first block of <block_type> where <filter_key> == <filter_val>
// e.g. uci_get_option(f, "wifi-iface", "device", "radio0", "encryption")
std::string uci_get_option(const std::filesystem::path &uci_file, std::string_view block_type,
	std::string_view filter_key, std::string_view filter_val, std::string_view key);
// Parse AKM suite from an OpenWrt syslog-wrapped ap.log up to window.start_tp
// Lines contain "AP-STA-CONNECTED <mac> auth_alg=<alg>"; returns e.g. "sae\n(WPA3)"
std::string akm_from_openwrt_log(
	const std::filesystem::path &log_path, const MacAddr &client_mac, TimeWindow window = {});
// Infer client MFP from an OpenWrt syslog-wrapped ap.log up to window.start_tp
// SAE auth_alg implies REQUIRED; PSK cannot be determined from these logs
std::string mfp_from_openwrt_log(
	const std::filesystem::path &log_path, const MacAddr &client_mac, TimeWindow window = {});
// Returns true if "AP-STA-DISCONNECTED <client_mac>" appears in the log within the window
bool sta_disconnected_from_openwrt_log(
	const std::filesystem::path &log_path, const MacAddr &client_mac, TimeWindow window = {});
enum class SaeGroupsPatchResult {
	AlreadySupported,
	Patched,
	Unsupported,
};
// ensure OpenWrt netifd hostapd.sh
// forwards wifi-iface option sae_groups to hostapd
// supports OpenWrt 24.10/main layout;
// return Unsupported without modifying script when expected anchors are missing
SaeGroupsPatchResult patch_hostapd_sae_groups(std::string &script);
}
