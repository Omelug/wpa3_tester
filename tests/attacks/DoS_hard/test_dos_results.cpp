#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include "attacks/DoS_hard/dos_results.h"
#include "config/RunStatus.h"
#include "default.h"

using namespace std;
using namespace std::filesystem;
using namespace wpa3_tester;

static path make_run_dir() {
	const path dir = temp_directory_path() / "wpa3_dos_results_test";
	remove_all(dir);
	create_directories(dir / "logger");
	return dir;
}

static void write_file(const path &p, const string &content) {
	ofstream f(p);
	f << content;
}

TEST_CASE("add_ack_fail_stats counts within attack window and merges result.json") {
	const path dir = make_run_dir();
	write_file(dir / "result.json", R"({"existing": 42})");
	write_file(dir / "logger" / "combined.log",
		"2026-12-20T23:00:00+0100 [write_log_all] @START\n"
		"2026-12-20T23:00:10+0100 [write_log_all] @attack_start\n"
		"2026-12-20T23:00:20+0100 [write_log_all] @attack_stop\n"
		"2026-12-20T23:00:30+0100 [write_log_all] @END\n");
	write_file(dir / "logger" / "ap.log",
		// leftover from an older run: must not be counted
		"2026-12-20T22:00:00+0100 daemon.notice hostapd: STA aa:bb:cc:dd:ee:ff IEEE 802.11: did not acknowledge "
		"authentication response\n"
		"2026-12-20T23:00:11+0100 daemon.debug hostapd: STA aa:bb:cc:dd:ee:01 IEEE 802.11: start SAE authentication "
		"(RX commit, status=0 (SUCCESS))\n"
		"2026-12-20T23:00:12+0100 daemon.debug hostapd: STA aa:bb:cc:dd:ee:02 IEEE 802.11: start SAE authentication "
		"(RX commit, status=0 (SUCCESS))\n"
		"2026-12-20T23:00:13+0100 daemon.debug hostapd: STA aa:bb:cc:dd:ee:03 IEEE 802.11: SAE authentication (RX "
		"confirm, status=0 (SUCCESS))\n"
		"2026-12-20T23:00:14+0100 daemon.notice hostapd: STA aa:bb:cc:dd:ee:01 IEEE 802.11: did not acknowledge "
		"authentication response\n"
		"2026-12-20T23:00:15+0100 daemon.notice hostapd: STA aa:bb:cc:dd:ee:01 IEEE 802.11: did not acknowledge "
		"authentication response\n"
		// after attack_stop: must not be counted
		"2026-12-20T23:00:21+0100 daemon.notice hostapd: STA aa:bb:cc:dd:ee:01 IEEE 802.11: did not acknowledge "
		"authentication response\n");
	RunStatus rs;
	rs.run_folder(dir);
	dos_results::add_ack_fail_stats(rs);
	const auto j = rs.load_result();
	CHECK_EQ(j.at("existing").get<int>(), 42);
	CHECK_EQ(j.at("ack_fail_count").get<int>(), 2);
	CHECK_EQ(j.at("ack_fail_auth_responses").get<int>(), 3);
	CHECK_EQ(j.at("ack_fail_share").get<double>(), 0.6667);
	CHECK_EQ(j.at("ack_fail_share_source").get<string>(), "ap_log");
}

TEST_CASE("add_ack_fail_stats creates result.json when missing and shares are bounded") {
	const path dir = make_run_dir();
	write_file(dir / "logger" / "combined.log",
		"2026-12-20T23:00:00+0100 [write_log_all] @START\n"
		"2026-12-20T23:00:30+0100 [write_log_all] @END\n");
	write_file(dir / "logger" / "ap.log",
		"2026-12-20T23:00:05+0100 daemon.debug hostapd: start SAE authentication (RX commit, status=0 (SUCCESS))\n"
		"2026-12-20T23:00:06+0100 daemon.debug hostapd: start SAE authentication (RX commit, status=0 (SUCCESS))\n"
		"2026-12-20T23:00:07+0100 daemon.notice hostapd: did not acknowledge authentication response\n");
	RunStatus rs;
	rs.run_folder(dir);
	dos_results::add_ack_fail_stats(rs);
	const auto j = rs.load_result();
	CHECK_EQ(j.at("ack_fail_count").get<int>(), 1);
	CHECK_EQ(j.at("ack_fail_auth_responses").get<int>(), 2);
	CHECK_EQ(j.at("ack_fail_share").get<double>(), 0.5);
	CHECK_EQ(j.at("ack_fail_share_source").get<string>(), "ap_log");
}

TEST_CASE("add_ack_fail_stats handles missing ap log") {
	const path dir = make_run_dir();
	RunStatus rs;
	rs.run_folder(dir);
	dos_results::add_ack_fail_stats(rs);
	const auto j = rs.load_result();
	CHECK_EQ(j.at("ack_fail_count").get<int>(), 0);
	CHECK_EQ(j.at("ack_fail_auth_responses").get<int>(), 0);
	CHECK_EQ(j.at("ack_fail_share").get<double>(), 0.0);
	CHECK_EQ(j.at("ack_fail_share_source").get<string>(), "ap_log");
}
