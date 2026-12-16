#include "visual/DoS_soft/sa_query_dos/sa_query_dos_suite.h"
#include <filesystem>
#include <string>
#include "config/RunStatus.h"
#include "ex_program/hostapd/hostapd_helper.h"
#include "logger/log_util.h"
#include "logger/report.h"
#include "observer/dmesg_wrapper.h"
#include "observer/iperf_wrapper.h"
#include "observer/tshark_wrapper.h"
#include "overview/html_utils.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::visual::sa_query_dos_suite {
using namespace std;
using namespace filesystem;
SaQueryDosEntry SaQueryDosEntry::parse(const path &test_folder) {
	auto e = helper::load_result_default<SaQueryDosEntry>(test_folder);
	e.test_name = test_folder.filename().string();
	const auto rs = helper::load_test_rs(test_folder);
	if(!rs) return e;
	const auto ap = rs->get_actor("ap");
	e.ap_mac = ap->get(SK::mac);
	e.ap_source = ap->get(SK::source);
	const auto client = rs->get_actor("client");
	e.client_mac = client->get(SK::mac);
	e.client_source = client->get(SK::source);
	e.client_driver = client[SK::driver_name];
	e.client_version = hostapd::get_version(*rs, "client");
	const auto att = rs->get_actor("attacker");
	e.attacker_mac = att->get(SK::mac);
	e.attacker_driver = att[SK::driver_name];
	const auto window = helper::get_run_window(*rs);
	e.client_mfp = helper::get_client_mfp(*rs, window);
	const auto ap_log = test_folder / "logger" / "ap.log";
	const auto pcap = test_folder / "observer" / "tshark" / "attacker_capture.pcap";
	e.ap_disconnected = !get_time_logs(*rs, "ap", "AP-STA-DISCONNECTED", window).empty();
	const auto client_disc = helper::get_client_disconnected(*rs, window);
	e.client_disconnected = client_disc.value().value_or(false);
	const auto client_log = test_folder / "logger" / "client.log";
	e.client_dropped_deauth = exists(client_log) &&
		!observer::dmesg::grep_log(client_log, "Unprotected Deauthentication frame dropped", window).empty();
	const string sa_filter = "wlan.fc.type == 0 && wlan.fc.subtype == 13 && wlan.fc.protected == 1";
	e.sa_query_seen = !observer::tshark::get_tshark_events(*rs, "attacker", sa_filter, {}, window).empty() ||
		!observer::dmesg::grep_log(ap_log, "SA Query", window).empty();
	e.sa_query_timed_out = !observer::dmesg::grep_log(ap_log, "timed out SA Query", window).empty();
	e.disconnected += { e.ap_disconnected.value_or(false) ? "yes" : "no",
		"AP view; client view=" + string(e.client_disconnected.value_or(false) ? "yes" : "no") +
		", client dropped deauth=" + (e.client_dropped_deauth.value_or(false) ? "yes" : "no") };
	e.iperf = observer::iperf_was_down(*rs, test_folder);
	return e;
}
vector<SaQueryDosEntry> SaQueryDosEntry::collect_results(const path &suite_data_dir) {
	return helper::collect_entries_nested(suite_data_dir, [&suite_data_dir](const path &p) {
		auto e = parse(p);
		e.rel_path = relative(p, suite_data_dir);
		return e;
	});
}
void SaQueryDosEntry::render_table(overview::HtmlGuard &f, const string &title, const path &suite_data_dir,
	const path &page_dir, const string &t_name) {
	helper::div_card<SaQueryDosEntry>(
		f, title, suite_data_dir, [&](overview::HtmlGuard &hg, const vector<SaQueryDosEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body) col((name), [&]([[maybe_unused]] const auto &e) { hg << body; }) // NOLINT(bugprone-macro-parentheses)
			t.build([&](auto col) {
				col("Test", &SaQueryDosEntry::test_name);
				COL("AP MAC (source)", overview::device(e.ap_mac, page_dir) << " (" << e.ap_source << ")");
				COL("Client MAC (source)", overview::device(e.client_mac, page_dir) << " (" << e.client_source << ")");
				COL("Attacker (driver)", overview::device(e.attacker_mac, page_dir) << " (" << e.attacker_driver << ")");
				col("Client version", &SaQueryDosEntry::client_version);
				col("Client MFP", &SaQueryDosEntry::client_mfp);
				col("SA Query seen", &SaQueryDosEntry::sa_query_seen);
				col("SA Query timeout", &SaQueryDosEntry::sa_query_timed_out);
				col("Disconnected? <br> (from AP view)", &SaQueryDosEntry::disconnected);
				col("Iperf connectivity", &SaQueryDosEntry::iperf);
			})->render({ "Test" });
#undef COL
		});
}
void SaQueryDosEntry::generate_report(RunSuiteStatus &rss) {
	const auto run_dir = rss.run_folder();
	const auto entries = collect_results(run_dir);
	report::ReportGuard report(run_dir);
	if(!report) return;
	report << "# SA Query / power-save DoS Test Suite Report\n\n";
	report << "Queue-based disconnection attack from Framing Frames (2023) Sec.4.1.\n";
	report << "The attacker marks the client asleep (PM=1), queues the AP's SA Query, "
			  "waits for its timeout, then re-associates so the AP removes the pairwise key.\n\n";
	if(entries.empty()) {
		report << "No test results found.\n";
		return;
	}
	report << "## Test Results\n\n";
	report << "| Test | AP MAC (source) | Client MAC (source) | Attacker (driver) | SA Query seen | SA Query timeout | Disconnected (AP view) | Iperf connectivity |\n";
	report << "|------|-----------------|---------------------|-------------------|:-------------:|:----------------:|:----------------------:|:-------------------:|\n";
	for(const auto &e: entries) {
		report << "| " << report::link(e.test_name, e.rel_path / REPORT_NAME)
			<< " | " << e.ap_mac << " (" << e.ap_source << ")"
			<< " | " << e.client_mac << " (" << e.client_source << ")"
			<< " | " << e.attacker_mac << " (" << e.attacker_driver << ")"
			<< " | " << e.sa_query_seen
			<< " | " << e.sa_query_timed_out
			<< " | " << e.disconnected
			<< " | " << e.iperf
			<< " |\n";
	}
}
}
