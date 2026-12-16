#include <filesystem>
#include <iomanip>
#include <nlohmann/json.hpp>
#include "config/RunSuiteStatus.h"
#include "default.h"
#include "logger/report.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/enterprise/invalid_curve/invalid_curve_filler.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::visual::invalid_curve_filler {
using namespace std;
using namespace filesystem;
using namespace nlohmann;
InvalidCurveTestEntry InvalidCurveTestEntry::parse(const path &test_folder) {
	auto e = helper::load_result_default<InvalidCurveTestEntry>(test_folder);
	e.test_name = test_folder.filename().string();
	const auto rs = helper::load_test_rs(test_folder);
	e.ap_openssl_version = hostapd::get_openssl_version(*rs, "ap");
	e.ap_hostapd_version = hostapd::get_version(*rs, "ap");
	e.ap_mac = rs->get_actor("ap")[SK::permanent_mac];
	e.ap_driver = rs->get_actor("ap")[SK::driver_name];
	e.attacker_mac = rs->get_actor("attacker")[SK::permanent_mac];
	e.attacker_driver = rs->get_actor("attacker")[SK::driver_name];
	return e;
}
vector<InvalidCurveTestEntry> InvalidCurveTestEntry::collect_results(const path &test_data_dir) {
	auto entries = helper::get_results_default<InvalidCurveTestEntry>(test_data_dir);
	ranges::sort(entries, [](const InvalidCurveTestEntry &a, const InvalidCurveTestEntry &b) {
		return tie(a.ap_openssl_version, a.connected, a.attacker_driver, a.ap_driver, a.ap_hostapd_version) <
			tie(b.ap_openssl_version, b.connected, b.attacker_driver, b.ap_driver, b.ap_hostapd_version);
	});
	return entries;
}
void InvalidCurveTestEntry::render_table(
	overview::HtmlGuard &f, const string &title, const path &suite_data_dir,
	const path &page_dir, const std::string &t_name) {
	helper::div_card<InvalidCurveTestEntry>(
		f, title, suite_data_dir, [&](overview::HtmlGuard &hg, const std::vector<InvalidCurveTestEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body) col((name), [&]([[maybe_unused]] const auto &e) { hg << body; }) // NOLINT(bugprone-macro-parentheses)
			t.build([&](auto col) {
				col("Test", &InvalidCurveTestEntry::test_name);
				COL("AP (driver)", overview::device(e.ap_mac, page_dir) << " (" << e.ap_driver << ")");
				col("Hostapd version", &InvalidCurveTestEntry::ap_hostapd_version);
				COL("Attacker (driver)", e.attacker_mac << " (" << e.attacker_driver << ")");
				col("AP openssl version", &InvalidCurveTestEntry::ap_openssl_version);
				col("Connected?", &InvalidCurveTestEntry::connected);
			});
#undef COL
			t.render();
		});
}
void generate_report(const RunSuiteStatus &rss) {
	const auto run_dir = rss.run_folder();
	const auto entries = helper::get_results_default<InvalidCurveTestEntry>(run_dir);
	report::ReportGuard report(run_dir);
	if(!report) return;
	report << "# Invalid Curve Attack Test Suite Report\n\n";
	report << "Tests whether the AP is vulnerable to EAP-PWD invalid curve attack (CVE-2019-9499).\n\n";
	if(entries.empty()) {
		report << "No test results found.\n";
		return;
	}
	report << "## Test Results\n\n";
	report << "| Test | AP Driver | Attacker Driver | Result |\n";
	report << "|------|-----------|-----------------|--------|\n";
	for(const auto &e: entries) {
		const string result_link =
			"[" + string(e.connected.value() ? "PASSED" : "FAILED") + "](" + e.test_name + "/" + RESULT_NAME + ")";
		report << "| " << report::link(e.test_name, path(e.test_name) / REPORT_NAME) << " | " << e.ap_driver << " | "
			   << e.attacker_driver << " | " << result_link << " |\n";
	}
	report << "\n## Summary\n\n";
	const size_t passed_count = ranges::count_if(entries, [](const auto &e) { return e.connected.value(); });
	report << "- Total Tests: " << entries.size() << "\n";
	report << "- Passed: " << passed_count << "\n";
	report << "- Failed: " << (entries.size() - passed_count) << "\n";
	report << "- Success Rate: " << fixed << setprecision(1)
		   << (100.0 * static_cast<double>(passed_count) / static_cast<double>(entries.size())) << "%\n";
}
}
