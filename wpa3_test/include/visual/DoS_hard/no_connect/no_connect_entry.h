#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace wpa3_tester::overview {
struct HtmlGuard;
}

namespace wpa3_tester::visual::no_connect {

struct NoConnectEntry {
	std::string test_folder;
	std::string name;
	std::filesystem::path ap_res_png;
	std::optional<bool> client_connected;
	std::optional<bool> client_connected_after; // connected during sleep_after_sec window (flood attacks)

	static NoConnectEntry parse(const std::filesystem::path &test_folder);
	static std::vector<NoConnectEntry> collect_results(
		const std::filesystem::path &suite_data_dir, const std::string &module_filter = "");
	static void render_table(overview::HtmlGuard &f, const std::string &module,
		const std::filesystem::path &suite_data_dir, const std::filesystem::path &page_dir, const std::string &t_name);
};

}
