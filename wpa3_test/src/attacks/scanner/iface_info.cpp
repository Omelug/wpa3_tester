#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <vector>
#include <pcap/pcap.h>
#include <iostream>
#include "attacks/mc_mitm/MonitorSocket.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "config/Actor_Config/ActorPtr.h"
#include "config/Actor_Config/Actor_config.h"
#include "config/global_config.h"
#include "default.h"
#include "logger/devices.h"
#include "logger/report.h"
#include "observer/dmesg_wrapper.h"
#include "system/driver_diagnostics.h"
#include "system/hw_capabilities.h"
#include "system/ip.h"
#include "system/netlink_helper.h"
#include "system/utils.h"
namespace wpa3_tester::iface_info {
using namespace std;
using namespace filesystem;

void test_bpf_filter(const ActorPtr &scanner, const optional<string> &netns, nlohmann::json &result) {
	result["bpf_filter"]["ok"] = false;
	try {
		scanner->create_sniff_iface();
		scanner->up_sniff_iface();
	} catch(const exception &e) {
		log(LogLevel::ERROR, "bpf test create_sniff_iface: {}", e.what());
		return;
	}
	try {
		const MonitorSocket ms(scanner.get_mon_iface(), netns);
		int dlt = pcap_datalink(ms.get_pcap_handle());
		if(dlt != DLT_IEEE802_11_RADIO)
			pcap_set_datalink(ms.get_pcap_handle(), DLT_IEEE802_11_RADIO);
		dlt = pcap_datalink(ms.get_pcap_handle());
		const char *dlt_name = pcap_datalink_val_to_name(dlt);
		result["bpf_filter"]["dlt"] = dlt;
		result["bpf_filter"]["dlt_name"] = string(dlt_name ? dlt_name : "unknown");
		const bool dlt_ok = (dlt == DLT_IEEE802_11_RADIO);
		result["bpf_filter"]["dlt_ok"] = dlt_ok;
		bool valid_ok = false;
		try { ms.set_filter("wlan type mgt"); valid_ok = true; } catch(...) {}
		result["bpf_filter"]["valid_filter_ok"] = valid_ok;
		bool invalid_rejected = false;
		try { ms.set_filter("not_a_valid_bpf @@@"); } catch(...) { invalid_rejected = true; }
		result["bpf_filter"]["invalid_rejected"] = invalid_rejected;
		result["bpf_filter"]["ok"] = dlt_ok && valid_ok && invalid_rejected;
	} catch(const exception &e) {
		log(LogLevel::ERROR, "bpf test: {}", e.what());
	}
	try { hw_capabilities::run_cmd({ "iw", "dev", scanner.get_mon_iface(), "del" }, netns); } catch(...) {}
}
void run_attack(RunStatus &rs) {
	rs.start_observers();
	observer::dmesg::start_dmesg(rs, "scanner");
	auto scanner = rs.get_actor("scanner");
	const string iface = scanner.get(SK::iface);
	const optional<string> &netns = scanner[SK::netns];
	// ----- hw_info (modes, bands) via cache -----
	const bool use_cache = get_global_config().value("use_hw_cache", true);
	const optional<path> hw_cache = use_cache
		? optional{ root_dir().parent_path() / DATA_DIR / "cache" / "scan" / "internal_iface.json" }
		: nullopt;
	scanner->set(SK::iface, iface);
	scanner->load_hw_info(hw_cache);
	rs.save_actor_interface_mapping();
	// ----- live system snapshot -----
	nlohmann::json result;
	try {
		result["current_mac"] = hw_capabilities::get_mac_address(iface, netns).to_string();
	} catch(...) { result["current_mac"] = "n/a"; }
	try {
		result["is_up"] = netlink_helper::iface_is_up(iface, netns);
	} catch(...) { result["is_up"] = false; }
	try {
		result["phy"] = hw_capabilities::get_phy(iface, netns);
	} catch(...) { result["phy"] = "n/a"; }
	try {
		result["ip_addr"] = ip::get_ip(iface);
	} catch(...) { result["ip_addr"] = "n/a"; }
	try {
		result["iw_info"] = hw_capabilities::run_cmd_output({ "iw", "dev", iface, "info" }, netns);
	} catch(...) { result["iw_info"] = ""; }
	try {
		result["ethtool_i"] = hw_capabilities::run_cmd_output({ "ethtool", "-i", iface }, netns);
	} catch(...) { result["ethtool_i"] = ""; }
	try {
		result["kernel_version"] = hw_capabilities::run_cmd_output({ "uname", "-r" }, nullopt);
	} catch(...) { result["kernel_version"] = "n/a"; }
	const string phy = result.value("phy", "");
	result["mac_layer"] = hw_capabilities::detect_mac_layer(iface);
	result["driver_specific"] = driver_diag::collect_driver_specific(scanner->get(SK::driver_name), phy);
	result["regulatory"] = driver_diag::collect_regulatory(phy, netns);
	result["usb_info"] = driver_diag::collect_usb_info(iface);
	try {
		const auto &ui = result["usb_info"];
		if(ui.value("is_usb", false)) {
			const string vid = ui.value("id_vendor", "");
			const string pid = ui.value("id_product", "");
			if(!vid.empty() && !pid.empty())
				result["lsusb"] = hw_capabilities::run_cmd_output({ "lsusb", "-v", "-d", vid + ":" + pid }, netns);
		}
	} catch(...) { result["lsusb"] = ""; }
	// ----- channel switch timing -----
	{
		using namespace chrono;
		const string mon_iface = scanner.get_mon_iface();
		Channel from_ch{ 11, WifiBand::BAND_2_4, nullopt };
		Channel test_ch{ 6, WifiBand::BAND_2_4, nullopt };
		const bool was_up = netlink_helper::iface_is_up(iface, netns);
		try {
			// isolate the monitor VIF from the active managed VIF while tuning the shared PHY
			scanner->set_iface_down();
			scanner->create_sniff_iface();
			scanner->up_sniff_iface();
			const auto set_and_wait = [&](const Channel &ch) {
				if(const auto ec = netlink_helper::set_channel_nl(mon_iface, netns, ch)) return ec;
				return netlink_helper::wait_for_channel(mon_iface, netns, ch);
			};
			if(auto ec = set_and_wait(from_ch)) {
				result["channel_switch"]["ok"] = false;
				result["channel_switch"]["error"] = "pre-switch failed: " + ec.message();
			} else {
				const auto t0 = steady_clock::now();
				ec = set_and_wait(test_ch);
				result["channel_switch"]["us"] = duration_cast<microseconds>(steady_clock::now() - t0).count();
				result["channel_switch"]["ok"] = !ec;
				if(ec) result["channel_switch"]["error"] = ec.message();
			}
		} catch(const exception &e) {
			result["channel_switch"]["ok"] = false;
			result["channel_switch"]["error"] = e.what();
		}
		try {
			hw_capabilities::run_cmd({ "iw", "dev", mon_iface, "del" }, netns, RunPrint::NO_PRINT);
		} catch(const exception &e) {
			log(LogLevel::WARNING, "channel switch cleanup for {} failed: {}", mon_iface, e.what());
		}
		if(was_up) {
			try {
				scanner->set_iface_up();
			} catch(const exception &e) {
				log(LogLevel::ERROR,
					"Failed to restore scanner interface {} after channel switch: {}",
					iface,
					e.what());
			}
		}
	}
	// ----- netns round-trip timing (move + wait via nl, then delete + wait for return) -----
	try {
		using namespace chrono;
		const string test_ns = "iface_info_bench";
		hw_capabilities::create_netns(test_ns);
		const auto t0 = steady_clock::now();
		const bool moved = hw_capabilities::move_to_netns(iface, test_ns);
		// wait_for_iface_appear listens via RTMGRP_LINK in target ns - no iw polling needed
		const auto ec_appear =
			moved ? netlink_helper::wait_for_iface_appear(iface, test_ns) : error_code{ EINVAL, system_category() };
		result["netns_move"]["ok"] = !ec_appear;
		result["netns_move"]["ms"] = duration_cast<milliseconds>(steady_clock::now() - t0).count();
		const auto t2 = steady_clock::now();
		netlink_helper::delete_ns_and_wait(test_ns, vector{ iface });
		result["netns_return"]["ms"] = duration_cast<milliseconds>(steady_clock::now() - t2).count();
	} catch(...) { result["netns_move"]["ok"] = false; }
	// ----- sniff iface creation timing -----
	try {
		using namespace chrono;
		const auto t0 = steady_clock::now();
		scanner->create_sniff_iface();
		result["sniff_iface_create"]["ok"] = true;
		result["sniff_iface_create"]["ms"] = duration_cast<milliseconds>(steady_clock::now() - t0).count();
		hw_capabilities::run_cmd({ "iw", "dev", scanner.get_mon_iface(), "del" }, netns);
	} catch(...) {
		result["sniff_iface_create"]["ok"] = false;
		try { hw_capabilities::run_cmd({ "iw", "dev", scanner.get_mon_iface(), "del" }, netns); } catch(...) {}
	}
	// ----- start_ap (iw) timing -----
	const string ap_bench = scanner.get_mon_iface();
	const bool ap_restore_iface_up = netlink_helper::iface_is_up(iface, netns);
	const auto cleanup_ap_bench = [&] {
		rs.process_manager.stop(ap_bench + "_start");
		rs.process_manager.stop(ap_bench + "_hostapd");
		try {
			hw_capabilities::run_cmd({ "iw", "dev", ap_bench, "del" }, netns, RunPrint::NO_PRINT);
		} catch(const exception &e) {
			log(LogLevel::WARNING, "AP benchmark interface cleanup for {} failed: {}", ap_bench, e.what());
		}
		try {
			scanner->set_managed_mode();
			if(ap_restore_iface_up) scanner->set_iface_up();
		} catch(const exception &e) {
			log(LogLevel::ERROR, "Failed to restore scanner interface {} after AP benchmark: {}", iface, e.what());
		}
	};
	try {
		using namespace chrono;
		Channel bench_ch{ 6, WifiBand::BAND_2_4, nullopt };
		const MacAddr bench_mac("02:00:00:be:ac:01");
		frame_raw_t bench_raw(sizeof(dot11::MgmtHdr) + dot11::BEACON_FIXED, 0);
		bench_raw[0] = dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_BEACON);
		memset(bench_raw.data() + offsetof(dot11::MgmtHdr, addr1), 0xFF, MacAddr::len);
		memcpy(bench_raw.data() + offsetof(dot11::MgmtHdr, addr2), bench_mac.bytes.data(), MacAddr::len);
		memcpy(bench_raw.data() + offsetof(dot11::MgmtHdr, addr3), bench_mac.bytes.data(), MacAddr::len);
		const uint16_t bi = 100;
		memcpy(bench_raw.data() + sizeof(dot11::MgmtHdr) + sizeof(dot11::Timestamp), &bi, sizeof(bi));
		const string bench_ssid = "wpa3_tester_bench";
		dot11::push_ie(bench_raw, dot11::IE_SSID, bench_ssid);
		dot11::push_ie(bench_raw, dot11::IE_DS_PARAM_SET, array<uint8_t, 1>{6});
		const auto t0 = steady_clock::now();
		start_ap(rs, ap_bench, scanner, bench_ch, bench_raw, bench_mac, 100, 1);
		result["start_ap_iw"]["ok"] = true;
		result["start_ap_iw"]["ms"] = duration_cast<milliseconds>(steady_clock::now() - t0).count();
	} catch(const exception &e) {
		result["start_ap_iw"]["ok"] = false;
		result["start_ap_iw"]["error"] = e.what();
		log(LogLevel::ERROR, "start_ap (iw) benchmark failed: {}", e.what());
	}
	cleanup_ap_bench();
	// ----- start_ap_hostapd timing -----
	try {
		using namespace chrono;
		Channel bench_ch{ 6, WifiBand::BAND_2_4, nullopt };
		const auto t0 = steady_clock::now();
		start_ap_hostapd(rs, ap_bench, scanner, bench_ch, nullopt);
		result["start_ap_hostapd"]["ok"] = true;
		result["start_ap_hostapd"]["ms"] = duration_cast<milliseconds>(steady_clock::now() - t0).count();
	} catch(const exception &e) {
		result["start_ap_hostapd"]["ok"] = false;
		result["start_ap_hostapd"]["error"] = e.what();
		log(LogLevel::ERROR, "start_ap (hostapd) benchmark failed: {}", e.what());
	}
	cleanup_ap_bench();
	// ----- BPF filter test -----
	test_bpf_filter(scanner, netns, result);
	rs.save_result(result);
	ofstream result_txt(rs.run_folder() / "result.txt");
	result_txt << scanner->to_str();
	result_txt.close();
	set_public_perms(rs.run_folder() / "result.txt");
}
void generate_report(const RunStatus &rs) {
	const auto it = rs.actors.find("scanner");
	if(it == rs.actors.end()) return;
	const auto &scanner = it->second;
	const string iface = scanner->get_or(SK::iface, "");
	if(iface.empty()) return;
	nlohmann::json result;
	result = rs.load_result();
	const string current_mac = result.value("current_mac", "n/a");
	const bool is_up = result.value("is_up", false);
	const string phy = result.value("phy", "n/a");
	const string ip_addr = result.value("ip_addr", "n/a");
	const string mac_layer = result.value("mac_layer", "unknown");
	const string iw_info = result.value("iw_info", "");
	const auto usb_info = result.value("usb_info", nlohmann::json{});
	const auto regulatory = result.value("regulatory", nlohmann::json{});
	const string perm_mac = scanner->get_or(SK::permanent_mac, "");
	string mac_slug = perm_mac.empty() ? current_mac : perm_mac;
	create_public_dirs(rs.run_folder());
	const path out_path = rs.run_folder() / ("iface_report_" + mac_slug + ".md");
	{
		report::ReportGuard md(rs.run_folder());
		if(!md) return;
		md << "# Interface Report: " << iface << "\n\n";
		md << "## Basic Info\n\n";
		md << "| Property | Value |\n";
		md << "|----------|-------|\n";
		md << "| Name       | `" << iface << "` |\n";
		md << "| PHY        | " << phy << " |\n";
		md << "| Driver     | " << scanner->get_or(SK::driver_name, "n/a") << " |\n";
		md << "| State      | " << (is_up ? "UP" : "DOWN") << " |\n";
		md << "| IP Address | " << ip_addr << " |\n";
		md << "| MAC Layer  | " << mac_layer << " |\n\n";
		md << "## MAC Addresses\n\n";
		md << "| Type | Address |\n";
		md << "|------|---------|\n";
		md << "| Current (active) | `" << current_mac << "` |\n";
		md << "| Permanent (static) | `" << perm_mac << "` |\n\n";
		if(!perm_mac.empty() && perm_mac != current_mac)
			md << "> **Note:** MAC address is currently spoofed (differs from permanent).\n\n";
		md << "## nl80211 Capabilities\n\n";
		md << "### Interface Modes\n\n";
		md << "| Mode | Supported |\n";
		md << "|------|-----------|\n";
		md << "| AP | " << scanner[BK::AP] << " |\n";
		md << "| STA | " << scanner[BK::STA] << " |\n";
		md << "| Monitor | " << scanner[BK::monitor] << " |\n";
		md << "| Active Monitor | " << scanner[BK::active_monitor] << " |\n\n";
		md << "### Frequency Bands\n\n";
		md << "| Band | Supported |\n";
		md << "|------|-----------|\n";
		md << "| 2.4 GHz | " << scanner[BK::GHz2_4] << " |\n";
		md << "| 5 GHz | " << scanner[BK::GHz5] << " |\n";
		md << "| 6 GHz | " << scanner[BK::GHz6] << " |\n\n";
		md << "### 802.11 Standards\n\n";
		md << "| Standard | Supported |\n";
		md << "|----------|-----------|\n";
		md << "| 802.11n (HT) | " << scanner[BK::w80211n] << " |\n";
		md << "| 802.11ac (VHT) | " << scanner[BK::w80211ac] << " |\n";
		md << "| 802.11ax (HE) | " << scanner[BK::w80211ax] << " |\n\n";
		md << "### Security & Features\n\n";
		md << "| Feature | Supported |\n";
		md << "|----------|-----------|\n";
		md << "| WPA2-PSK (CCMP) | " << scanner[BK::WPA_PSK] << " |\n";
		md << "| WPA3-SAE | " << scanner[BK::WPA3_SAE] << " |\n";
		md << "| MFP (BIP-CMAC-128) | " << scanner[BK::MFP] << " |\n";
		md << "| OCV | " << scanner[BK::OCV] << " |\n";
		md << "| Beacon Protection | " << scanner[BK::beacon_prot] << " |\n";
		md << "| PBAC | " << scanner[BK::PBAC] << " |\n\n";
		if(result.contains("usb_info") && !result["usb_info"].is_null()) {
			if(result["usb_info"].value("is_usb", false)) {
				md << "## USB Device\n\n";
				md << "| Field | Value |\n";
				md << "|-------|-------|\n";
				md << "| Vendor | " << usb_info.value("manufacturer", "n/a") << " (" << usb_info.value("id_vendor", "?")
				   << ") |\n";
				md << "| Product | " << usb_info.value("product", "n/a") << " (" << usb_info.value("id_product", "?")
				   << ") |\n";
				md << "| Serial | " << usb_info.value("serial", "n/a") << " |\n";
				md << "| Authorized | " << (usb_info.value("authorized", false) ? "yes" : "no") << " |\n\n";
			}
		}
		if(!regulatory.empty()) {
			md << "## Regulatory\n\n";
			if(regulatory.contains("iw_reg_get")) md << "```\n" << regulatory["iw_reg_get"].get<string>() << "```\n\n";
		}
		if(result.contains("driver_specific")) {
			md << "## Driver-Specific Diagnostics (debugfs)\n\n";
			md << "```json\n" << result["driver_specific"].dump(2) << "\n```\n\n";
		}
		if(result.contains("bpf_filter")) {
			const auto &bf = result["bpf_filter"];
			md << "## BPF Filter\n\n";
			md << "| Check | Result |\n";
			md << "|-------|--------|\n";
			md << "| DLT | " << bf.value("dlt_name", "?") << " (" << bf.value("dlt", -1) << ") |\n";
			md << "| DLT is radiotap | " << (bf.value("dlt_ok", false) ? "yes" : "**no**") << " |\n";
			md << "| Valid filter attaches | " << (bf.value("valid_filter_ok", false) ? "yes" : "**no**") << " |\n";
			md << "| Invalid filter rejected | " << (bf.value("invalid_rejected", false) ? "yes" : "**no**") << " |\n\n";
		}
		md << "## `ethtool -i " << iface << "`\n\n";
		md << "```\n" << result.value("ethtool_i", "") << "```\n\n";
		md << "## `iw dev " << iface << " info`\n\n";
		md << "```\n" << iw_info << "```\n";
		const string lsusb_out = result.value("lsusb", "");
		if(!lsusb_out.empty()) {
			md << "## `lsusb`\n\n";
			md << "```\n" << lsusb_out << "```\n";
		}
	}
	rename(rs.run_folder() / REPORT_NAME, out_path);
	cout << "\nReport written to: " << out_path << "\n";
}
void stats_attack(const RunStatus &rs) {
	const auto scanner = rs.get_actor("scanner");
	report::add_device(scanner);
	generate_report(rs);
}
}
