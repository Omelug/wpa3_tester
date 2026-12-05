#include "visual/DoS_hard/vendor_specific/vendor_specific_entry.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <tuple>
#include <vector>
#include "default.h"
#include "observer/iperf_wrapper.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::visual::vendor_specific {
using namespace std;
using namespace filesystem;
static bool log_has_iperf_data(const path &log_path) {
	ifstream f(log_path);
	string line;
	while(getline(f, line)) {
		if(line.find("- - - -") != string::npos) break;
		if(line.find("sender") != string::npos || line.find("receiver") != string::npos) continue;
		if(line.find("bits/sec") != string::npos) return true;
	}
	return false;
}
// An iperf error after valid samples is usually the final "server terminated"
// message; it does not invalidate the measured attack window.  Only report an
// error when the client failed before producing any sample.  Return the full
// reason so it is visible in the described_str tooltip.
static optional<string> iperf_error_reason(const path &log_path) {
	ifstream f(log_path);
	string line;
	while(getline(f, line)) {
		if(line.find("- - - -") != string::npos) break;
		if(line.find("sender") != string::npos || line.find("receiver") != string::npos) continue;
		if(line.find("bits/sec") != string::npos) return nullopt;
		auto trim = [](string s) {
			const auto first = s.find_first_not_of(" \t\r\n");
			if(first == string::npos) return string{};
			const auto last = s.find_last_not_of(" \t\r\n");
			return s.substr(first, last - first + 1);
		};
		if(const auto pos = line.find("iperf3: error"); pos != string::npos)
			return trim(line.substr(pos));
		if(line.find("unable to connect") != string::npos) return trim(line);
		if(line.find("Connection refused") != string::npos) return trim(line);
	}
	return nullopt;
}
VendorSpecificEntry VendorSpecificEntry::parse(const path &test_folder) {
	auto e = helper::load_result_default<VendorSpecificEntry>(test_folder);
	e.test_folder = test_folder.string();
	e.test_name = test_folder.filename().string();
	const path ap_png = test_folder / "observer" / "resource_checker" / "ap_res.png";
	if(exists(ap_png)) e.ap_res_png = ap_png;
	const path iperf_log = test_folder / "observer" / "iperf3" / "client_iperf3_gen.log";
	if(exists(iperf_log)) {
		try {
			const auto rs = helper::load_test_rs(test_folder);
			const auto window = helper::get_run_window(*rs, rs->get_actor("client"));
			e.iperf = observer::iperf_log_has_zero_plain(iperf_log, window);
			if(e.iperf.empty()) {
				if(auto reason = iperf_error_reason(iperf_log))
					e.iperf += { "error", *reason };
				else if(!log_has_iperf_data(iperf_log))
					e.iperf += { "error", "no iperf samples" };
				else
					e.iperf += { "ok", "iperf3 ok" };
			}
		} catch(const exception &) {
			e.iperf += { "error", "iperf evaluation failed" };
		}
		const path iperf_png = iperf_log.parent_path() / "client_iperf.png";
		try {
			observer::iperf3_graph(iperf_log, "client_iperf3_gen", "client_iperf.png");
		} catch(const exception &) {
			// gnuplot not available or no parseable samples - keep the cell empty
		}
		if(exists(iperf_png)) e.iperf_png = iperf_png;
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
	const path img_dir = page_dir / "img";
	create_directories(img_dir);
	auto copy_image = [&](const path &src, const string &name) -> path {
		if(src.empty() || !exists(src)) return {};
		const path dst = img_dir / (name + src.extension().string());
		try {
			copy_file(src, dst, copy_options::overwrite_existing);
			return dst;
		} catch(...) {
			return {};
		}
	};
	helper::div_card<VendorSpecificEntry>(
		f, title, suite_data_dir, [&](overview::HtmlGuard &hg, const vector<VendorSpecificEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body) col(name, [&]([[maybe_unused]] const auto &e) { hg << body; })
			t.build([&](auto col) {
				COL("Test", overview::test_name_cell(e.test_folder, e.test_name, page_dir));
				col("Case", &VendorSpecificEntry::vendor_case);
				col("Frames sent", &VendorSpecificEntry::frames_sent);
				col("Connected at start", &VendorSpecificEntry::client_connected_at_attack_start);
				col("Disconnected during attack", &VendorSpecificEntry::client_disconnected);
				col("Disconnected before attack", &VendorSpecificEntry::client_disconnected_before_attack);
				col("Iperf connectivity", &VendorSpecificEntry::iperf);
				col("Iperf graph", [&](const VendorSpecificEntry &e) {
					const path local = copy_image(e.iperf_png, e.test_name + "_iperf");
					if(!local.empty())
						hg << R"(<img src=")" << local << R"(" style="max-height:160px;">)";
					else
						hg << "-";
				});
				col("AP resources", [&](const VendorSpecificEntry &e) {
					const path local = copy_image(e.ap_res_png, e.test_name + "_ap_res");
					if(!local.empty())
						hg << R"(<img src=")" << local << R"(" style="max-height:160px;">)";
					else
						hg << "-";
				});
			 })->render();
#undef COL
		});
}
}
