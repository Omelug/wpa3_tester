#include "visual/DoS_soft/channel_switch/channel_switch_rogueAP.h"
#include "config/RunStatus.h"
#include "config/RunSuiteStatus.h"
#include "default.h"
#include "logger/log_util.h"
#include "logger/report.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"
#include <filesystem>
#include <yaml-cpp/yaml.h>
namespace wpa3_tester::visual::channel_switch_rogueAP{
using namespace std;
using namespace filesystem;
CsaTestEntry CsaTestEntry::parse(const path &test_folder){
	auto e = helper::load_result_default<CsaTestEntry>(test_folder);
	e.name = test_folder.filename().string();
	const auto rs = helper::load_test_rs(test_folder);
	if(!rs) return e;
	const auto ap = rs->get_actor("ap");
	e.ap_mac = ap->get_or(SK::permanent_mac, ap->get(SK::mac));
	e.ap_source = ap->get(SK::source);
	const auto client = rs->get_actor("client");
	e.client_mac = client->get_or(SK::permanent_mac, client->get(SK::mac));
	e.client_source = client->get(SK::source);
	e.client_driver = client[SK::driver_name];
	const auto att = rs->get_actor("attacker");
	e.attacker_mac = att->get_or(SK::permanent_mac, att->get(SK::mac));
	e.attacker_driver = att[SK::driver_name];
	if(const auto rogue = rs->actor("rogue_ap")){ //optional
		e.rogue_ap_mac = rogue->get()->get_or(SK::permanent_mac, rogue->get(SK::mac));
		e.rogue_ap_driver = (*rogue)[SK::driver_name];
	}
	const auto window = helper::get_run_window(*rs);
	e.ap_disconnected = !get_time_logs(*rs, "ap", "AP-STA-DISCONNECTED", window).empty();
	e.client_disconnected = helper::get_client_disconnected(*rs, window);
	e.ap_ocv = helper::get_ap_ocv(*rs);
	e.client_ocv = helper::get_client_ocv(*rs);
	e.client_mfp = helper::get_client_mfp(*rs, window);
	e.ap_WPA_support = helper::get_ap_WPA_support(*rs);
	e.client_WPA_support = helper::get_client_WPA_support(*rs, window);
	const TimeWindow window_START{ LogTimePoint{}, get_tag_time(rs->combined_log(), START_tag) };
	e.conn_WPA_version = helper::get_conn_WPA_version(*rs, window_START);
	e.client_scanning = helper::get_client_scanning(*rs, window);
	if(const auto cfg_path = test_folder / TEST_CONFIG_NAME; exists(cfg_path)) {
		const auto cfg = YAML::LoadFile(cfg_path.string());
		e.new_channel = to_string(cfg["attack_config"]["new_channel"].as<int>());
	}
	return e;
}
vector<CsaTestEntry> CsaTestEntry::collect_results(const path &test_data_dir) {
	auto collect = [&test_data_dir](const path &p) {
		auto e = parse(p);
		e.rel_path = relative(p, test_data_dir);
		return e;
	};
	//TODO ome name conflicts edge cases?
	auto entries = helper::has_test_runs(test_data_dir)
		? helper::collect_entries_flat(test_data_dir, collect)
		: helper::collect_entries_nested(test_data_dir, collect);
	ranges::sort(entries, [](const CsaTestEntry& a, const CsaTestEntry& b) {
		return tie(a.client_mac, a.ap_ocv, a.client_disconnected, a.client_mfp, a.conn_WPA_version, a.attacker_driver, a.rogue_ap_driver, a.name) <
		   tie(b.client_mac, b.ap_ocv, b.client_disconnected, b.client_mfp, b.conn_WPA_version, b.attacker_driver, b.rogue_ap_driver, b.name);
	});
	return entries;
}
void CsaTestEntry::render_table(overview::HtmlGuard &f, const string &title,
	const path &suite_data_dir, const path &page_dir,  const string &t_name){
	helper::div_card<CsaTestEntry>(f, title, suite_data_dir, [&](overview::HtmlGuard& hg,
		const std::vector<CsaTestEntry>& entries) {
		HtmlPathTable t(hg, entries, t_name);
		#define COL(name, body) col((name), [&]([[maybe_unused]] const auto& e) { f << body; }) // NOLINT(bugprone-macro-parentheses)
		t.build([&](auto col) {
			COL("Test",                     overview::test_name_cell(e.rel_path, e.name, page_dir));
			COL("AP MAC (source)",          overview::device(e.ap_mac, page_dir) << " (" << e.ap_source << ")");
			COL("Client MAC (source)",      overview::device(e.client_mac, page_dir) << " (" << e.client_source << ")");
			COL("Attacker (driver)<br> RogueAP MAC (driver)",
				overview::device(e.attacker_mac, page_dir) << " (" << e.attacker_driver << ")<br>"
				<< overview::device(e.rogue_ap_mac, page_dir) << " (" << e.rogue_ap_driver << ")";
				);
			COL("New channel",                     e.new_channel);
			COL("Disconnected? <br> (from AP view)", e.client_disconnected << " (" << e.ap_disconnected << ")");
			COL("Rogue WPA2 AP?\n(cracked)",				e.rogue_ap_connected << " (" << e.cracked << ")");
			COL("AP OCV / Client OCV support",	e.ap_ocv << "<br>" << e.client_ocv );
			col("Client MFP",					&CsaTestEntry::client_mfp);
			COL("AP/Client WPA support",		e.ap_WPA_support << "<br>" << e.client_WPA_support);
			col("Connected WPA version",		&CsaTestEntry::conn_WPA_version);
			col("client scanning",				&CsaTestEntry::client_scanning);
		})->render({"Test"});
		#undef COL
	});
}
void CsaTestEntry::generate_report(RunSuiteStatus &rss){
	const auto run_dir = rss.run_folder();
	const auto entries = helper::collect_entries_nested(run_dir, [&run_dir](const path &p){
		auto e = parse(p);
		e.rel_path = relative(p, run_dir);
		return e;
	});
	report::ReportGuard report(run_dir);
	if(!report) return;
	report << "# CSA Rogue AP Test Suite Report\n\n";
	report << "Summary of Channel Switch + Rogue AP downgrade attack tests.\n\n";
	if(entries.empty()){
		report << "No test results found.\n";
		return;
	}
	report << "## Test Results\n\n";
	report <<
			"| Test | AP MAC (source) | Client MAC (source) | Attacker MAC (driver) | New ch | Disconnected? (from_AP_view) ? | Rogue AP? | AP OCV / Client OCV | Client MFP | Result |\n";
	report <<
			"|------|-----------------|---------------------|-----------------------|--------|--------------------------------|-----------|---------------------|------------|--------|\n";
	for(const auto &e: entries){
		string attacker_cell = e.attacker_mac + " (" + e.attacker_driver.value_or("") + ")";
		if(!e.rogue_ap_mac.empty() || e.rogue_ap_driver.has_value())
			attacker_cell += "<br>" + e.rogue_ap_mac + " (" + e.rogue_ap_driver.value_or("") + ")";
		const string result_text = e.rogue_ap_connected ? (*e.rogue_ap_connected ? "PASSED" : "FAILED") : "-";
		report << "| " << report::link(e.name, e.rel_path / REPORT_NAME) << " | "
				<< e.ap_mac << " (" << e.ap_source << ") | "
				<< e.client_mac << " (" << e.client_source << ") | "
				<< attacker_cell << " | "
				<< e.new_channel << " | "
				<< e.client_disconnected << " (" << e.ap_disconnected << ") | "
				<< e.rogue_ap_connected << " | "
				<< e.ap_ocv << " / " << e.client_ocv << " | "
				<< e.client_mfp << " | "
				<< report::link(result_text, e.rel_path / RESULT_NAME) << " |\n";
	}
}
}
