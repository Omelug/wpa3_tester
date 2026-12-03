#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
namespace wpa3_tester { class RunSuiteStatus; }
namespace wpa3_tester::visual::iface_info_filler {
struct UsbInfo {
	std::string id_vendor, id_product, bcd_device;
	std::string manufacturer, product, serial;
};
struct IfaceInfoTestEntry {
	// --- scan report fields ---
	std::string test_name;
	std::string hw_summary;
	std::string driver_summary;
	std::filesystem::path report_md;
	// --- system snapshot ---
	std::string phy;
	std::string iw_info;
	std::string ip_addr;
	nlohmann::json driver_specific;
	std::string ethtool_i;
	std::string kernel_version;
	std::string lsusb;
	std::optional<UsbInfo> usb;
	// --- capability / test results ---
	std::optional<bool> channel_switch_ok;
	std::optional<int>  channel_switch_us;
	std::optional<bool> netns_move_ok;
	std::optional<int>  netns_move_ms;
	std::optional<int>  netns_return_ms;
	std::optional<bool> sniff_iface_ok;
	std::optional<int>  sniff_iface_ms;
	std::optional<bool> start_ap_iw_ok;
	std::optional<int>  start_ap_iw_ms;
	std::optional<bool> start_ap_hostapd_ok;
	std::optional<int>  start_ap_hostapd_ms;
	std::string mac_layer;
	// --- BPF filter ---
	std::optional<bool> bpf_filter_ok;
	std::optional<int>  bpf_dlt;
	std::string         bpf_dlt_name;
	std::optional<bool> bpf_dlt_ok;
	std::optional<bool> bpf_valid_filter_ok;
	std::optional<bool> bpf_invalid_rejected;
	static IfaceInfoTestEntry parse(const std::filesystem::path &test_folder);
};
std::vector<IfaceInfoTestEntry> collect_results(const std::filesystem::path &run_dir);
void generate_report(RunSuiteStatus &rss);
}
