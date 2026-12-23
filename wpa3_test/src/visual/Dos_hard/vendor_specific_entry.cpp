#include "visual/DoS_hard/vendor_specific/vendor_specific_entry.h"
#include <algorithm>
#include <filesystem>
#include <string>
#include <tuple>
#include <vector>
#include "observer/ping_wrapper.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"

namespace wpa3_tester::visual::vendor_specific {
using namespace std;
using namespace filesystem;

VendorSpecificEntry VendorSpecificEntry::parse(const path &test_folder) {
	auto e = helper::load_result_default<VendorSpecificEntry>(test_folder);
	e.test_folder = test_folder.string();
	e.test_name = test_folder.filename().string();
	const path ap_png = test_folder / "observer" / "resource_checker" / "ap_res.png";
	if(exists(ap_png)) { e.ap_res_png = ap_png; }
	const path ping_log = test_folder / "observer" / "ping" / "client_ping.log";
	if(exists(ping_log)) {
		const auto rs = helper::load_test_rs(test_folder);
		e.ping = observer::ping::ping_was_down(*rs, test_folder);
		observer::ping::ping_graph(ping_log, "client_ping", "client_ping.png");
		const path ping_png = ping_log.parent_path() / "client_ping.png";
		if(exists(ping_png)) { e.ping_png = ping_png; }
	}
	return e;
}

vector<VendorSpecificEntry> VendorSpecificEntry::collect_results(const path &suite_data_dir) {
	auto entries = helper::get_results_default<VendorSpecificEntry>(suite_data_dir);
	ranges::sort(entries, [](const VendorSpecificEntry &a, const VendorSpecificEntry &b) {
		return tie(a.vendor_case, a.test_name) < tie(b.vendor_case, b.test_name);
	});
	return entries;
}

void VendorSpecificEntry::render_table(overview::HtmlGuard &f, const string &title, const path &suite_data_dir,
	const path &page_dir, const string &t_name) {
	helper::div_card<VendorSpecificEntry>(
		f, title, suite_data_dir, [&](overview::HtmlGuard &hg, const vector<VendorSpecificEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body)                                                                                                \
	col((name), [&]([[maybe_unused]] const auto &e) { hg << body; }) // NOLINT(bugprone-macro-parentheses)
			t.build([&](auto col) {
				 COL("Test", overview::test_name_cell(e.test_folder, e.test_name, page_dir));
				 col("Case", &VendorSpecificEntry::vendor_case);
				 col("Frames sent", &VendorSpecificEntry::frames_sent);
				 col("Connected at start", &VendorSpecificEntry::client_connected_at_attack_start);
				 col("Disconnected during attack", &VendorSpecificEntry::client_disconnected);
				 col("Disconnected before attack", &VendorSpecificEntry::client_disconnected_before_attack);
				 col("Ping connectivity", &VendorSpecificEntry::ping);
				 col("Ping graph", [&](const VendorSpecificEntry &e) { helper::img_cell(hg, e.ping_png, page_dir); });
				 col("AP resources",
					 [&](const VendorSpecificEntry &e) { helper::img_cell(hg, e.ap_res_png, page_dir); });
			 })->render();
#undef COL
		});
}
}
