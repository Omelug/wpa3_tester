#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

#include "default.h"
#include "root_dir_helper.h"

#include "visual/DoS_hard/no_connect/no_connect_entry.h"
#include "visual/DoS_hard/sae_dos/sae_dos_entry.h"
#include "visual/DoS_soft/bl0ck/bl0ck_test_suites.h"
#include "visual/DoS_soft/malformed_eapol1/malformed_eapol1_suite.h"
#include "visual/downgrade/owe_trans_filler.h"
#include "visual/downgrade/wpa3_downgrade_filler.h"
#include "visual/enterprise/invalid_curve/invalid_curve_filler.h"
#include "visual/enterprise/reflection_attack/reflection_attack_filler.h"
#include "visual/scan/ap_info_filler.h"
#include "visual/scan/iface_info_filler.h"
#include "visual/two_iface/active_test_filler.h"
#include "visual/two_iface/injection_test_filler.h"

using namespace std;
using namespace filesystem;
using json = nlohmann::json;
using namespace wpa3_tester;

namespace {

path setup_dir(string_view tag) {
	path d = temp_directory_path() / ("wpa3_ep_" + string(tag));
	remove_all(d);
	create_directories(d);
	return d;
}

void write_result(const path &d, const json &j) { ofstream(d / RESULT_NAME) << j.dump(); }

// actors: {name, driver, mac} - mac used as both SK::mac and SK::permanent_mac (mirrors production to_json after setup_actor)
void write_mapping(const path &d, initializer_list<tuple<string, string, string>> actors) {
	ofstream f(d / MAPPING_CSV);
	f << "Type,ActorName,Interface,MAC,Driver,channel,json_obj\n";
	for(auto &&[name, drv, mac]: actors) {
		json j = { { "selection", { { "driver", drv }, { "permanent_mac", mac }, { "mac", mac } } },
			{ "source", "internal" } };
		string raw = j.dump();
		string q = "\"";
		for(char c: raw) {
			if(c == '"') { q += '"'; }
			q += c;
		}
		q += '"';
		f << "internal," << name << ",wlan0," << mac << "," << drv << ",6," << q << "\n";
	}
}

void write_config(const path &d, initializer_list<string_view> actors) {
	ofstream f(d / TEST_CONFIG_NAME);
	f << "name: parse_test\nattacker_module: test_module\nactors:\n";
	for(auto a: actors) {
		if(a == "ap") {
			f << "  ap:\n    source: internal\n    setup:\n      program: hostapd\n";
		} else {
			f << "  " << a << ":\n    source: internal\n";
		}
	}
}

}

TEST_CASE("SaeDosFolderEntry::parse - sets name, no png") {
	const auto d = setup_dir("sae_no_png");
	const auto e = visual::sae_dos::SaeDosFolderEntry::parse(d);
	CHECK_EQ(e.name, d.filename().string());
	CHECK(e.ap_res_png.empty());
}

TEST_CASE("SaeDosFolderEntry::parse - detects existing png") {
	const auto d = setup_dir("sae_with_png");
	const auto png = d / "observer" / "resource_checker" / "ap_res.png";
	create_directories(png.parent_path());
	ofstream(png) << "";
	const auto e = visual::sae_dos::SaeDosFolderEntry::parse(d);
	CHECK_EQ(e.ap_res_png, png);
}

TEST_CASE("NoConnectEntry::parse - reads client_connected") {
	const test_helpers::IsolatedRootDir iso("ep_no_connect_client_connected");
	const auto d = setup_dir("no_connect_client_connected");
	write_result(d, { { "client_connected", true } });
	write_config(d, { "ap", "client" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:11:00:00:00:01" },
			{ "client", "rt2800", "aa:11:00:00:00:02" },
		});
	const auto e = visual::no_connect::NoConnectEntry::parse(d);
	CHECK_EQ(e.name, d.filename().string());
	REQUIRE(e.client_connected.has_value());
	CHECK_EQ(e.client_connected.value(), true);
}

TEST_CASE("NoConnectEntry::parse - reads AP and client MAC/source") {
	const test_helpers::IsolatedRootDir iso("ep_no_connect");
	const auto d = setup_dir("no_connect_actors");
	write_result(d, { { "client_connected", false } });
	write_config(d, { "ap", "client" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:11:00:00:00:01" },
			{ "client", "rt2800", "aa:11:00:00:00:02" },
		});
	const auto e = visual::no_connect::NoConnectEntry::parse(d);
	CHECK_EQ(e.ap_mac, "aa:11:00:00:00:01");
	CHECK_EQ(e.ap_source, "internal");
	CHECK_EQ(e.client_mac, "aa:11:00:00:00:02");
	CHECK_EQ(e.client_source, "internal");
}

TEST_CASE("ApInfoWpa3TestEntry::parse - no result.json returns empty strings") {
	const auto d = setup_dir("ap_info_no_result");
	const auto e = visual::ap_info_filler::ApInfoWpa3TestEntry::parse(d);
	CHECK_EQ(e.test_name, d.filename().string());
	CHECK(e.mac.empty());
	CHECK(e.ssid.empty());
}

TEST_CASE("ApInfoWpa3TestEntry::parse - populates from result.json") {
	const auto d = setup_dir("ap_info_with_result");
	write_result(d,
		{
			{ "mac", "aa:bb:cc:dd:ee:ff" },
			{ "ssid", "TestNet" },
			{ "mfp", "required" },
			{ "akm", "WPA3-SAE" },
			{ "beacon_found", true },
			{ "acm_triggered", false },
			{ "stations", json::array({ "11:22:33:44:55:66" }) },
		});
	const auto e = visual::ap_info_filler::ApInfoWpa3TestEntry::parse(d);
	CHECK_EQ(e.test_name, d.filename().string());
	CHECK_EQ(e.mac, "aa:bb:cc:dd:ee:ff");
	CHECK_EQ(e.ssid, "TestNet");
	CHECK_EQ(e.mfp, "required");
	CHECK_EQ(e.akm, std::vector<std::string>{ "WPA3-SAE" });
	CHECK_EQ(e.beacon_found, true);
	CHECK_EQ(e.acm_triggered, false);
	REQUIRE_EQ(e.stations.size(), 1);
	CHECK_EQ(e.stations[0], "11:22:33:44:55:66");
}

TEST_CASE("IfaceInfoTestEntry::parse - no config sets hw_summary to ?") {
	const auto d = setup_dir("iface_no_cfg");
	// no test_config.yaml -> early branch sets hw_summary = "?"
	const auto e = visual::iface_info_filler::IfaceInfoTestEntry::parse(d);
	CHECK_EQ(e.test_name, d.filename().string());
	CHECK_EQ(e.hw_summary, "?");
}

TEST_CASE("InjectionTestEntry::parse - no result.json returns zero counts") {
	const auto d = setup_dir("inject_no_result");
	// no result.json -> early return before load_test_rs
	const auto e = visual::injection_test_filler::InjectionTestEntry::parse(d);
	CHECK_EQ(e.test_name, d.filename().string());
	CHECK_EQ(e.tests_passed, 0);
	CHECK_EQ(e.tests_total, 0);
	CHECK(e.failures.empty());
	CHECK_FALSE(e.passed.has_value());
}

// Bl0ckTestEntry uses RunStatus default ctor (no config_validation), so no IsolatedRootDir needed.
TEST_CASE("Bl0ckTestEntry::parse - no attack_config uses result.json only") {
	const auto d = setup_dir("bl0ck_no_cfg");
	write_result(d, { { "disconnect_count", 3 } });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:bb:cc:00:00:01" },
			{ "client", "rt2800", "aa:bb:cc:00:00:02" },
			{ "attacker", "ath9k_htc", "aa:bb:cc:00:00:03" },
		});
	ofstream(d / TEST_CONFIG_NAME) << "name: bl0ck_no_cfg\n";
	const auto e = visual::bl0ck_test_suites::Bl0ckTestEntry::parse(d);
	CHECK_EQ(e.name, d.filename().string());
	CHECK_EQ(e.disconnect_count, 3);
	CHECK_EQ(e.ap_mac, "aa:bb:cc:00:00:01");
	CHECK_EQ(e.attack_variant, "-");
}

TEST_CASE("Bl0ckTestEntry::parse - reads actors and attack_variant") {
	const auto d = setup_dir("bl0ck_full");
	write_result(d, { { "disconnect_count", 2 } });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:bb:cc:00:00:01" },
			{ "client", "rt2800", "aa:bb:cc:00:00:02" },
			{ "attacker", "ath9k_htc", "aa:bb:cc:00:00:03" },
		});
	{
		ofstream f(d / TEST_CONFIG_NAME);
		f << "attack_config:\n  attack_variant: deauth_flood\n";
	}
	const auto e = visual::bl0ck_test_suites::Bl0ckTestEntry::parse(d);
	CHECK_EQ(e.name, d.filename().string());
	CHECK_EQ(e.disconnect_count, 2);
	CHECK_EQ(e.ap_mac, "aa:bb:cc:00:00:01");
	CHECK_EQ(e.ap_source, "internal");
	CHECK_EQ(e.client_mac, "aa:bb:cc:00:00:02");
	CHECK_EQ(e.attacker_driver, "ath9k_htc");
	CHECK_EQ(e.attack_variant, "deauth_flood");
}

// ----- tests that call load_test_rs -> config_validation (need IsolatedRootDir) -----

TEST_CASE("OweTransTestEntry::parse - reads drivers and probe counts") {
	const test_helpers::IsolatedRootDir iso("ep_owe");
	const auto d = setup_dir("owe_full");
	write_result(d, { { "broadcast_probe_count", 5 }, { "ssid_probe_count", 2 }, { "disconnected", true } });
	write_config(d, { "ap", "client", "attacker" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:00:00:00:00:01" },
			{ "client", "rt2800", "aa:00:00:00:00:02" },
			{ "attacker", "mt76x2u", "aa:00:00:00:00:03" },
		});
	const auto e = visual::owe_trans_filler::OweTransTestEntry::parse(d);
	CHECK_EQ(e.test_name, d.filename().string());
	CHECK_EQ(e.ap_driver, "ath9k");
	CHECK_EQ(e.client_driver, "rt2800");
	CHECK_EQ(e.attacker_driver, "mt76x2u");
	CHECK_EQ(e.broadcast_probe_count, 5);
	CHECK_EQ(e.ssid_probe_count, 2);
	CHECK_EQ(e.disconnected, true);
}

TEST_CASE("InvalidCurveTestEntry::parse - reads drivers and connected") {
	const test_helpers::IsolatedRootDir iso("ep_inv_curve");
	const auto d = setup_dir("inv_curve_full");
	write_result(d, { { "connected", true } });
	write_config(d, { "ap", "attacker" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "aa:00:00:00:01:01" },
			{ "attacker", "mt76x2u", "aa:00:00:00:01:02" },
		});
	const auto e = visual::invalid_curve_filler::InvalidCurveTestEntry::parse(d);
	CHECK_EQ(e.ap_driver, "ath9k");
	CHECK_EQ(e.attacker_driver, "mt76x2u");
	REQUIRE(e.connected.has_value());
	CHECK_EQ(e.connected.value(), true);
}

TEST_CASE("ActiveTestEntry::parse - reads drivers and acked counts") {
	const test_helpers::IsolatedRootDir iso("ep_active");
	const auto d = setup_dir("active_full");
	write_result(d, { { "acked", 10 }, { "not_acked", 2 }, { "success", true } });
	write_config(d, { "transceiver", "receiver" });
	write_mapping(d,
		{
			{ "transceiver", "ath9k", "bb:00:00:00:00:01" },
			{ "receiver", "rt2800", "bb:00:00:00:00:02" },
		});
	const auto e = visual::active_test_filler::ActiveTestEntry::parse(d);
	CHECK_EQ(e.tx_driver, "ath9k");
	CHECK_EQ(e.rx_driver, "rt2800");
	CHECK_EQ(e.acked, 10);
	CHECK_EQ(e.not_acked, 2);
	CHECK_EQ(e.success, true);
}

TEST_CASE("ReflectionAttackTestEntry::parse - reads drivers and connected") {
	const test_helpers::IsolatedRootDir iso("ep_refl");
	const auto d = setup_dir("refl_full");
	write_result(d, { { "connected", false } });
	write_config(d, { "ap", "attacker" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "cc:00:00:00:00:01" },
			{ "attacker", "mt76x2u", "cc:00:00:00:00:02" },
		});
	const auto e = visual::reflection_attack_filler::ReflectionAttackTestEntry::parse(d);
	CHECK_EQ(e.ap_driver, "ath9k");
	CHECK_EQ(e.attacker_driver, "mt76x2u");
	REQUIRE(e.connected.has_value());
	CHECK_EQ(e.connected.value(), false);
}

TEST_CASE("Wpa3TransDowngradeTestEntry::parse - reads drivers and downgrade_seen") {
	const test_helpers::IsolatedRootDir iso("ep_wpa3dn");
	const auto d = setup_dir("wpa3dn_full");
	write_result(d, { { "downgrade_seen", true }, { "disconnected", true } });
	write_config(d, { "ap", "client" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "dd:00:00:00:00:01" },
			{ "client", "rt2800", "dd:00:00:00:00:02" },
		});
	const auto e = visual::wpa3_downgrade_filler::Wpa3TransDowngradeTestEntry::parse(d);
	CHECK_EQ(e.ap_driver, "ath9k");
	CHECK_EQ(e.client_driver, "rt2800");
	CHECK_EQ(e.downgrade_seen, true);
	CHECK_EQ(e.disconnected, true);
}

TEST_CASE("InjectionTestEntry::parse - counts sub-tests and records failures") {
	const test_helpers::IsolatedRootDir iso("ep_inject");
	const auto d = setup_dir("inject_full");
	write_result(d,
		{
			{ "tests",
				{
					{ "inject_basic", { { "result", "PASSED" } } },
					{ "inject_qos", { { "result", "PASSED" } } },
					{ "inject_retry", { { "result", "FAILED" }, { "detail", "no ack" } } },
				} },
		});
	write_config(d, { "transceiver", "receiver" });
	write_mapping(d,
		{
			{ "transceiver", "ath9k", "ee:00:00:00:00:01" },
			{ "receiver", "rt2800", "ee:00:00:00:00:02" },
		});
	const auto e = visual::injection_test_filler::InjectionTestEntry::parse(d);
	CHECK_EQ(e.tx_driver, "ath9k");
	CHECK_EQ(e.rx_driver, "rt2800");
	CHECK_EQ(e.tests_total, 3);
	CHECK_EQ(e.tests_passed, 2);
	REQUIRE(e.passed.has_value());
	CHECK_EQ(e.passed.value(), false);
	REQUIRE_EQ(e.failures.size(), 1);
	CHECK_EQ(e.failures[0].first, "inject_retry");
	CHECK_EQ(e.failures[0].second, "no ack");
}

TEST_CASE("MalformedEapol1TestEntry::parse - reads drivers and disconnect_count") {
	const test_helpers::IsolatedRootDir iso("ep_meapol");
	const auto d = setup_dir("meapol_full");
	write_result(d, { { "disconnect_count", 4 }, { "rogue_ap_connected", true } });
	write_config(d, { "ap", "client", "attacker" });
	write_mapping(d,
		{
			{ "ap", "ath9k", "ff:00:00:00:00:01" },
			{ "client", "rt2800", "ff:00:00:00:00:02" },
			{ "attacker", "mt76x2u", "ff:00:00:00:00:03" },
		});
	const auto e = visual::malformed_eapol1_filler::MalformedEapol1TestEntry::parse(d);
	CHECK_EQ(e.ap_driver, "ath9k");
	CHECK_EQ(e.client_driver, "rt2800");
	CHECK_EQ(e.attacker_driver, "mt76x2u");
	CHECK_EQ(e.client_version, "default"); // no setup.program_config.version in yaml
	REQUIRE(e.rogue_ap_connected.has_value());
	CHECK_EQ(e.rogue_ap_connected.value(), true);
}
