#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include <vector>
#include "config/RunSuiteStatus.h"
#include "overview/described.h"
#include "overview/html_guard.h"
namespace wpa3_tester::visual::sa_query_dos_suite {
struct SaQueryDosEntry {
	std::string test_name;
	std::string ap_mac;
	std::string ap_source;
	std::string client_mac;
	std::string client_source;
	std::string attacker_mac;
	std::optional<std::string> attacker_driver;
	std::optional<std::string> client_driver;
	std::string client_version;
	described_str client_mfp;
	// result.json fields (matched by field name via load_result_default)
	std::optional<bool> sa_query_seen;
	std::optional<bool> sa_query_timed_out;
	std::optional<bool> ap_disconnected;
	std::optional<bool> client_disconnected;
	std::optional<bool> client_dropped_deauth;
	std::optional<bool> attack_success;
	described_str disconnected;
	described_str iperf;
	described_bool client_disconnected_detail;
	std::optional<bool> attacker_pcap_available;
	std::optional<bool> ap_log_available;
	std::filesystem::path rel_path;
	static SaQueryDosEntry parse(const std::filesystem::path &test_folder);
	static std::vector<SaQueryDosEntry> collect_results(const std::filesystem::path &suite_data_dir);
	static void render_table(overview::HtmlGuard &f, const std::string &title,
		const std::filesystem::path &suite_data_dir, const std::filesystem::path &page_dir, const std::string &t_name);
	static void generate_report(RunSuiteStatus &rss);
};
}
