#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include <vector>
#include "overview/described.h"
namespace wpa3_tester::overview {
struct HtmlGuard;
}
namespace wpa3_tester::visual::vendor_specific {
struct VendorSpecificEntry {
	std::string test_name;
	std::string test_folder;
	int vendor_case = 0;
	long long frames_sent = 0;
	std::optional<bool> client_connected_at_attack_start;
	described_bool client_disconnected;
	described_bool client_disconnected_before_attack;
	described_bool client_disconnected_after_attack;
	described_str iperf;
	std::filesystem::path iperf_png;
	std::filesystem::path ap_res_png;
	static VendorSpecificEntry parse(const std::filesystem::path &test_folder);
	static std::vector<VendorSpecificEntry> collect_results(const std::filesystem::path &suite_data_dir);
	static void render_table(overview::HtmlGuard &f, const std::string &title,
		const std::filesystem::path &suite_data_dir, const std::filesystem::path &page_dir, const std::string &t_name);
};
} // namespace wpa3_tester::visual::vendor_specific
