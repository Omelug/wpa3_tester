#include "visual/scan/iface_info_filler.h"
#include <filesystem>
#include <fstream>
#include "attacks/scanner/iface_info.h"
#include "config/RunStatus.h"
#include "config/RunSuiteStatus.h"
#include "default.h"
#include "logger/devices.h"
#include "logger/report.h"
#include "system/driver_diagnostics.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::visual::iface_info_filler {
using namespace std;
using namespace filesystem;
IfaceInfoTestEntry IfaceInfoTestEntry::parse(const path &test_folder) {
	IfaceInfoTestEntry e{};
	e.test_name = test_folder.filename().string();
	const auto config_path = test_folder / TEST_CONFIG_NAME;
	if(exists(config_path)) {
		RunStatus rs{};
		rs.config_path(config_path);
		rs.run_folder(test_folder);
		rs.load_actor_interface_mapping();
		iface_info::stats_attack(rs);
		report::add_device(rs.get_actor("scanner"));
		ifstream f(test_folder / "result.txt");
		if(f.is_open()) {
			e.hw_summary = string{ istreambuf_iterator(f), {} };
		} else {
			e.hw_summary = "?";
		}
		try {
			const auto result = rs.load_result();
			e.mac_layer = result.value("mac_layer", "");
			if(result.contains("bpf_filter")) {
				const auto& bpf = result["bpf_filter"];
				e.bpf_filter_ok = bpf.value("ok", false);
				if(bpf.contains("dlt")) e.bpf_dlt = bpf["dlt"].get<int>();
				e.bpf_dlt_name = bpf.value("dlt_name", "unknown");
				if(bpf.contains("dlt_ok")) e.bpf_dlt_ok = bpf["dlt_ok"].get<bool>();
				if(bpf.contains("valid_filter_ok")) e.bpf_valid_filter_ok = bpf["valid_filter_ok"].get<bool>();
				if(bpf.contains("invalid_rejected")) e.bpf_invalid_rejected = bpf["invalid_rejected"].get<bool>();
			}
			const auto ds_json = result.value("driver_specific", nlohmann::json::object());
			e.driver_summary = driver_diag::summarize_driver_specific(ds_json);
			e.driver_specific = ds_json;
			e.phy            = result.value("phy",            string{});
			e.iw_info        = result.value("iw_info",        string{});
			e.ip_addr        = result.value("ip_addr",        string{});
			e.ethtool_i      = result.value("ethtool_i",      string{});
			e.kernel_version = result.value("kernel_version", string{});
			e.lsusb          = result.value("lsusb",          string{});
			if(result.contains("usb_info") && result["usb_info"].value("is_usb", false)){
				const auto &u = result["usb_info"];
				e.usb = UsbInfo{
					u.value("id_vendor",     string{}),
					u.value("id_product",    string{}),
					u.value("bcd_device",    string{}),
					u.value("manufacturer",  string{}),
					u.value("product",       string{}),
					u.value("serial",        string{}),
				};
			}
			if(result.contains("channel_switch")) {
				const auto &cs = result["channel_switch"];
				e.channel_switch_ok = cs.value("ok", false);
				e.channel_switch_us = cs.value("us", -1);
			}
			if(result.contains("netns_move")) {
				const auto &nm = result["netns_move"];
				e.netns_move_ok = nm.value("ok", false);
				e.netns_move_ms = nm.value("ms", -1);
			}
			if(result.contains("netns_return")) e.netns_return_ms = result["netns_return"].value("ms", -1);
			if(result.contains("sniff_iface_create")) {
				const auto &si = result["sniff_iface_create"];
				e.sniff_iface_ok = si.value("ok", false);
				e.sniff_iface_ms = si.value("ms", -1);
			}
			if(result.contains("start_ap_iw")) {
				const auto &ap = result["start_ap_iw"];
				e.start_ap_iw_ok = ap.value("ok", false);
				e.start_ap_iw_ms = ap.value("ms", -1);
			}
			if(result.contains("start_ap_hostapd")) {
				const auto &ap = result["start_ap_hostapd"];
				e.start_ap_hostapd_ok = ap.value("ok", false);
				e.start_ap_hostapd_ms = ap.value("ms", -1);
			}
		} catch(const exception &ex) { e.driver_summary = string("? (") + ex.what() + ")"; }
	} else {
		e.hw_summary = "?";
	}
	for(const auto &f: directory_iterator(test_folder)) {
		const auto fn = f.path().filename().string();
		if(fn.starts_with("iface_report_") && fn.ends_with(".md")) {
			e.report_md = f.path();
			break;
		}
	}
	return e;
}
void generate_report(RunSuiteStatus &rss) {
	const auto run_dir = rss.run_folder();
	const auto entries = helper::get_results_default<IfaceInfoTestEntry>(run_dir);
	report::ReportGuard r(run_dir);
	if(!r) return;
	r << "# Interface Info\n\n";
	if(entries.empty()) {
		r << "No test results found.\n";
		return;
	}
	r << "| Test | Info | MAC Layer | BPF | Ch Switch | NetNS Move | Sniff VIF | Start AP iw | Start AP hostapd | Report |\n";
	r << "|------|------|-----------|-----|-----------|------------|-----------|-------------|------------------|--------|\n";
	for(const auto &e: entries) {
		string ch = "n/a";
		if(e.channel_switch_ok.has_value())
			ch = (e.channel_switch_ok.value() ? "ok " : "fail ") + to_string(e.channel_switch_us.value_or(-1)) + "us";
		string ns = "n/a";
		if(e.netns_move_ok.has_value()) {
			ns = (e.netns_move_ok.value() ? "ok " : "fail ") + to_string(e.netns_move_ms.value_or(-1)) + "ms";
			if(e.netns_return_ms.has_value()) ns += " / " + to_string(e.netns_return_ms.value()) + "ms";
		}
		string si = "n/a";
		if(e.sniff_iface_ok.has_value())
			si = (e.sniff_iface_ok.value() ? "ok " : "fail ") + to_string(e.sniff_iface_ms.value_or(-1)) + "ms";
		string ap_iw = "n/a";
		if(e.start_ap_iw_ok.has_value())
			ap_iw = (e.start_ap_iw_ok.value() ? "ok " : "fail ") + to_string(e.start_ap_iw_ms.value_or(-1)) + "ms";
		string ap_hd = "n/a";
		if(e.start_ap_hostapd_ok.has_value())
			ap_hd = (e.start_ap_hostapd_ok.value() ? "ok " : "fail ") + to_string(e.start_ap_hostapd_ms.value_or(-1)) +
				"ms";
		const string bpf = e.bpf_filter_ok.has_value() ? (e.bpf_filter_ok.value() ? "ok" : "fail") : "n/a";
		r << "| " << e.test_name << " | " << e.hw_summary << " | "
		  << (e.mac_layer.empty() ? "n/a" : e.mac_layer) << " | "
		  << bpf << " | "
		  << ch << " | " << ns << " | " << si << " | " << ap_iw
		  << " | " << ap_hd << " | " << report::link("report", e.report_md) << " |\n";
	}
}
}
