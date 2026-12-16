#include "visual/DoS_hard/sae_dos/sae_dos_entry.h"
#include <filesystem>
#include <set>
#include "default.h"
#include "observer/iperf_wrapper.h"
#include "visual/result_helper.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::visual::sae_dos {
using namespace std;
using namespace filesystem;
static const set<string> k_sae_dos_modules = {
	"sae_dos_wrapper", "cookie_guzzler", "memory_omnivore", "pmk_gobbler", "bad_status_code", "double_decker", "bad_seq",
	"vendor_specific",
};
SaeDosFolderEntry SaeDosFolderEntry::parse(const path &test_folder) {
	SaeDosFolderEntry e;
	e.test_folder = test_folder;
	e.name = test_folder.filename().string();
	const auto png = test_folder / "observer" / "resource_checker" / "ap_res.png";
	if(exists(png)) e.ap_res_png = png;
	const auto sta_png = test_folder / "observer" / "station_counter" / "ap_sta.png";
	if(exists(sta_png)) e.sta_count_png = sta_png;
	const path iperf_log = test_folder / "observer" / "iperf3" / "client_iperf3_gen.log";
	if(exists(iperf_log)) {
		const auto rs = helper::load_test_rs(test_folder);
		e.iperf = observer::iperf_was_down(*rs, test_folder);
		observer::iperf3_graph(iperf_log, "client_iperf3_gen", "client_iperf.png");
		const path iperf_png = iperf_log.parent_path() / "client_iperf.png";
		if(exists(iperf_png)) e.iperf_png = iperf_png;
	}
	return e;
}
std::vector<SaeDosFolderEntry> SaeDosFolderEntry::collect_results(
	const path &suite_data_dir, const string &module_filter) {
	vector<SaeDosFolderEntry> entries;
	for(const auto &entry: directory_iterator(suite_data_dir)) {
		if(!entry.is_directory()) continue;
		if(!exists(entry.path() / TEST_CONFIG_NAME)) continue;
		const auto mod = helper::read_attacker_module_field(entry.path());
		if(!module_filter.empty()) {
			if(mod != module_filter) continue;
		} else if(!k_sae_dos_modules.contains(mod)) {
			continue;
		}
		entries.push_back(parse(entry.path()));
	}
	return entries;
}
void SaeDosFolderEntry::render_table(overview::HtmlGuard &f, const string &module, const path &suite_data_dir,
	const path &page_dir, const string &t_name) {
	helper::div_card<SaeDosFolderEntry>(
		f, module, suite_data_dir, [&](overview::HtmlGuard &hg, const std::vector<SaeDosFolderEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body) col((name), [&]([[maybe_unused]] const auto &e) { (body); })
			t.build([&](auto col) {
				 COL("Test",          hg << overview::test_name_cell(e.test_folder, e.name, page_dir));
				 col("Iperf connectivity", &SaeDosFolderEntry::iperf);
				 COL("Station count", helper::img_cell(hg, e.sta_count_png, page_dir));
				 COL("Iperf graph",   helper::img_cell(hg, e.iperf_png,     page_dir));
				 COL("AP Resources",  helper::img_cell(hg, e.ap_res_png,    page_dir));
			 })->render({ "Test" });
#undef COL
		});
}
}
