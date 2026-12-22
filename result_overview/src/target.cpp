#include "target.h"
#include <filesystem>
#include <set>
#include <string>
#include <vector>
#include <yaml-cpp/yaml.h>
#include "logger/log.h"
#include "overview/html_guard.h"
#include "page_cache.h"
#include "system/utils.h"
#include "visual/DoS_hard/no_connect/no_connect_entry.h"
#include "visual/DoS_hard/sae_dos/sae_dos_entry.h"
#include "visual/DoS_hard/vendor_specific/vendor_specific_entry.h"
#include "visual/DoS_soft/bl0ck/bl0ck_test_suites.h"
#include "visual/DoS_soft/channel_switch/channel_switch_rogueAP.h"
#include "visual/DoS_soft/deauth/deauth_suite.h"
#include "visual/DoS_soft/expected_vht_beacon/expected_vht_beacon_suite.h"
#include "visual/DoS_soft/malformed_eapol1/malformed_eapol1_suite.h"
#include "visual/downgrade/owe_trans_filler.h"
#include "visual/downgrade/wpa3_downgrade_filler.h"
#include "visual/enterprise/invalid_curve/invalid_curve_filler.h"
#include "visual/enterprise/reflection_attack/reflection_attack_filler.h"
#include "visual/scan/ap_info_filler.h"

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using namespace visual;

static string read_attacker_module(const path &test_folder) {
	const auto cfg = test_folder / "test_config.yaml";
	if(!exists(cfg)) { return ""; }
	try {
		const auto node = YAML::LoadFile(cfg.string());
		if(node["attacker_module"]) { return node["attacker_module"].as<string>(); }
	} catch(YAML::Exception &e) { log(LogLevel::ERROR, "Failed to load attacker module: {}", e.what()); }
	return "";
}

static const std::vector<std::pair<std::string, RenderFunc>> registry = {
	{ "ap_info", make_renderer<ap_info_filler::ApInfoWpa3TestEntry>() },
	{ "bl0ck", make_renderer<bl0ck_test_suites::Bl0ckTestEntry>() },
	{ "invalid_curve", make_renderer<invalid_curve_filler::InvalidCurveTestEntry>() },
	{ "reflection_attack", make_renderer<reflection_attack_filler::ReflectionAttackTestEntry>() },
	{ "wpa3_trans_downgrade", make_renderer<wpa3_downgrade_filler::Wpa3TransDowngradeTestEntry>() },
	{ "owe_trans", make_renderer<owe_trans_filler::OweTransTestEntry>() },
	{ "channel_switch", make_renderer<channel_switch_rogueAP::CsaTestEntry>() },
	{ "deauth", make_renderer<deauth_suite::DeauthTestEntry>() },
	{ "expected_vht_beacon", make_renderer<expected_vht_beacon_suite::ExpVhtTestEntry>() },
	{ "malformed_eapol1", make_renderer<malformed_eapol1_filler::MalformedEapol1TestEntry>() },
	// DoS hard
	{ "cookie_guzzler", make_renderer<sae_dos::SaeDosFolderEntry>() },
	{ "memory_omnivore", make_renderer<sae_dos::SaeDosFolderEntry>() },
	{ "pmk_gobbler", make_renderer<sae_dos::SaeDosFolderEntry>() },
	{ "sae_dos_wrapper", make_renderer<sae_dos::SaeDosFolderEntry>() },
	{ "peer_deceiver", make_renderer<no_connect::NoConnectEntry>() },
	{ "bad_token", make_renderer<no_connect::NoConnectEntry>() },
	{ "ghost_attack", make_renderer<no_connect::NoConnectEntry>() },
	{ "vendor_specific", make_renderer<vendor_specific::VendorSpecificEntry>() },
};

static size_t registry_index(const string &mod) {
	for(size_t i = 0; i < registry.size(); ++i) {
		if(registry[i].first == mod) { return i; }
	}
	return registry.size();
}

// <suite>/{attack_dir}/{test_dir}/test_config.yaml - sorted by registry order
static vector<path> collect_test_folders(const path &run_dir) {
	if(!is_directory(run_dir)) { return {}; }
	vector<pair<path, size_t>> indexed;
	for(const auto &e: recursive_directory_iterator(run_dir, directory_options::skip_permission_denied)) {
		if(e.is_regular_file() && e.path().filename() == "test_config.yaml") {
			indexed.emplace_back(e.path().parent_path(), registry_index(read_attacker_module(e.path().parent_path())));
		}
	}
	ranges::sort(indexed, {}, &pair<path, size_t>::second);
	vector<path> result;
	result.reserve(indexed.size());
	for(auto &p: indexed | views::keys) { result.push_back(std::move(p)); }
	return result;
}

static void render_attack_section(HtmlGuard &f, const std::string &module, const std::string &attack_name,
	const path &test_data_dir, const path &page_dir) {
	if(const auto it = std::ranges::find_if(registry, [&](const auto &p) { return p.first == module; });
		it != registry.end()) {
		it->second(f, attack_name, test_data_dir, page_dir, attack_name);
	}
}

static set<string> collect_external_clients(const path &target_data_dir) {
	const path ext_suite = target_data_dir / "suite" / "external_client_suite";
	set<string> clients;
	if(!is_directory(ext_suite)) { return clients; }
	for(const auto &attack: directory_iterator(ext_suite)) {
		if(!attack.is_directory()) { continue; }
		const string prefix = attack.path().filename().string() + "_";
		for(const auto &run: directory_iterator(attack)) {
			if(!run.is_directory()) { continue; }
			const string run_name = run.path().filename().string();
			if(run_name.starts_with(prefix)) { clients.insert(run_name.substr(prefix.size())); }
		}
	}
	return clients;
}

static void generate_target_page(const path &output_dir, const string &target_name, const path &target_data_dir) {
	const path page_dir = output_dir / "target" / target_name;
	HtmlGuard f(page_dir);
	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>)html"
	  << target_name << R"html( - WPA3 Target Report</title>
	<link rel="stylesheet" href="../../style.css">
	<script src="../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../index.html" class="back-link"><= Overview</a>
	<h1>)html"
	  << target_name << R"html(</h1>
)html";
	const auto clients = collect_external_clients(target_data_dir);
	if(!clients.empty()) {
		f << R"html(<div class="card"><h2>External Clients</h2>
			<p>
			These data are from external_client_suite
			</p>
		<ul>)html";
		for(const auto &c: clients) { f << "<li>" << c << "</li>"; }
		f << "</ul></div>\n";
	}
	const path suites_dir = target_data_dir / "suite";
	if(!is_directory(suites_dir)) {
		f << "<div class=\"card\"><p>No suites found.</p></div>"
		  << "</body></html>";
		return;
	}
	bool any = false;
	for(const auto &suite_entry: directory_iterator(suites_dir)) {
		if(!suite_entry.is_directory()) { continue; }
		const string suite_name = suite_entry.path().filename().string();
		const auto test_suites_folders = collect_test_folders(suite_entry.path());
		if(test_suites_folders.empty()) { continue; }
		any = true;
		set<path> seen_attack_dirs;
		for(const auto &tf: test_suites_folders) {
			const auto mod = read_attacker_module(tf);
			if(mod.empty()) { continue; }
			const path attack_dir = tf.parent_path();
			if(!seen_attack_dirs.insert(attack_dir).second) { continue; }
			render_attack_section(f, mod, attack_dir.filename().string(), attack_dir, page_dir);
		}
	}
	if(!any) { f << "<div class=\"card\"><p>No test results found.</p></div>"; }
	f << "</body></html>";
}

vector<string> generate_targets(const path &output_dir, const path &data_dir) {
	const path targets_data = data_dir / DATA_SUITE / "comp";
	const path targets_dir = output_dir / "target";
	create_public_dirs(targets_dir);
	vector<string> names;
	if(is_directory(targets_data)) {
		for(const auto &entry: directory_iterator(targets_data)) {
			if(!entry.is_directory()) { continue; }
			names.push_back(entry.path().filename().string());
		}
	}
	for(const auto &name: names) {
		const path target_data = targets_data / name;
		const path target_page = targets_dir / name;
		create_public_dirs(target_page);
		if(data_unchanged(target_page, target_data)) { continue; }
		generate_target_page(output_dir, name, target_data);
		write_data_stamp(target_page, target_data);
	}
	return names;
}
}
