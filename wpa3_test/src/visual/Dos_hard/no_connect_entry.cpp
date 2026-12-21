#include "visual/DoS_hard/no_connect/no_connect_entry.h"
#include <algorithm>
#include <filesystem>
#include <set>
#include "default.h"
#include "overview/html_guard.h"
#include "overview/html_utils.h"
#include "visual/result_helper.h"
#include "visual/suite_helper.h"

namespace wpa3_tester::visual::no_connect {
using namespace std;
using namespace filesystem;
static const set<string> k_no_connect_modules = { "peer_deceiver", "bad_token", "ghost_attack" };

NoConnectEntry NoConnectEntry::parse(const path &test_folder) {
	NoConnectEntry e;
	if(const auto result = helper::load_result_json(test_folder)) {
		const auto load = [&](const string &key) -> optional<bool> {
			if(result->contains(key) && !result->at(key).is_null()) { return result->at(key).get<bool>(); }
			return nullopt;
		};
		e.client_connected = load("client_connected");
		e.client_connected_after = load("client_connected_after");
	}
	e.test_folder = test_folder;
	e.name = test_folder.filename().string();
	if(const auto rs = helper::load_test_rs(test_folder)) {
		const auto ap = rs->get_actor("ap");
		e.ap_mac = ap->get(SK::permanent_mac);
		e.ap_source = ap->get(SK::source);
		const auto client = rs->get_actor("client");
		e.client_mac = client->get(SK::permanent_mac);
		e.client_source = client->get(SK::source);
	}
	const auto png = test_folder / "observer" / "resource_checker" / "ap_res.png";
	if(exists(png)) { e.ap_res_png = png; }
	return e;
}

vector<NoConnectEntry> NoConnectEntry::collect_results(const path &suite_data_dir, const string &module_filter) {
	vector<NoConnectEntry> entries;
	for(const auto &entry: directory_iterator(suite_data_dir)) {
		if(!entry.is_directory()) { continue; }
		if(!exists(entry.path() / TEST_CONFIG_NAME)) { continue; }
		const auto mod = helper::read_attacker_module_field(entry.path());
		if(!module_filter.empty()) {
			if(mod != module_filter) { continue; }
		} else if(!k_no_connect_modules.contains(mod)) {
			continue;
		}
		entries.push_back(parse(entry.path()));
	}
	return entries;
}

void NoConnectEntry::render_table(overview::HtmlGuard &f, const string &module, const path &suite_data_dir,
	const path &page_dir, const string &t_name) {
	helper::div_card<NoConnectEntry>(
		f, module, suite_data_dir, [&](overview::HtmlGuard &hg, const vector<NoConnectEntry> &entries) {
			HtmlPathTable t(hg, entries, t_name);
#define COL(name, body) col((name), [&]([[maybe_unused]] const auto &e) { body; })
			t.build([&](auto col) {
				 COL("Test", hg << overview::test_name_cell(e.test_folder, e.name, page_dir));
				 COL("AP MAC (source)", hg << overview::device(e.ap_mac, page_dir) << " (" << e.ap_source << ")");
				 COL("Client MAC (source)",
					 hg << overview::device(e.client_mac, page_dir) << " (" << e.client_source << ")");
				 if(ranges::any_of(entries, [](const auto &e) { return e.client_connected.has_value(); }))
					 col("Client connected?", &NoConnectEntry::client_connected);
				 if(ranges::any_of(entries, [](const auto &e) { return e.client_connected_after.has_value(); }))
					 col("Connected after?", &NoConnectEntry::client_connected_after);
				 COL(
					 "AP Resources",
					 if(!e.ap_res_png.empty()) {
						 hg << R"(<img src=")" << relative(e.ap_res_png, page_dir).string()
							<< R"(" style="max-height:160px;">)";
					 } else { hg << "-"; });
			 })->render({ "Test" });
#undef COL
		});
}
}
