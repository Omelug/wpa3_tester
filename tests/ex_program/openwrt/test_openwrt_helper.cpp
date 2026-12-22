#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <filesystem>
#include <fstream>
#include "ex_program/external_actors/openwrt/openwrt_helper.h"
#include "logger/log.h"

using namespace std;
using namespace filesystem;
using namespace wpa3_tester;

// ------- akm_from_openwrt_log
static void write_sae_associated_log(const path &p) {
	ofstream f(p);
	f << "Sat Sep 19 21:02:55 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED f0:a6:54:d0:ff:ed auth_alg=sae\n";
}

static void write_two_client_associated_log(const path &p) {
	ofstream f(p);
	f << "Sat Sep 19 21:02:55 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED f0:a6:54:d0:ff:ed auth_alg=sae\n"
	  << "Sat Sep 19 21:02:58 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 9c:b6:d0:12:34:56 auth_alg=open\n";
}

TEST_CASE("akm_from_openwrt_log - returns SAE classified as WPA3") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_sae.log";
	write_sae_associated_log(tmp);
	const string akm = openwrt::akm_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(akm, "SAE\n(WPA3)");
}

TEST_CASE("akm_from_openwrt_log - returns raw algorithm name for non-SAE auth_alg") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_open.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 21:02:58 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 9c:b6:d0:12:34:56 "
			 "auth_alg=open\n";
	}
	const string akm = openwrt::akm_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(akm, "Open System");
}

TEST_CASE("akm_from_openwrt_log - MAC filter picks the right STA's auth_alg") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_mac_filter.log";
	write_two_client_associated_log(tmp);
	CHECK_EQ(openwrt::akm_from_openwrt_log(tmp, MacAddr("f0:a6:54:d0:ff:ed")), "SAE\n(WPA3)");
	CHECK_EQ(openwrt::akm_from_openwrt_log(tmp, MacAddr("9c:b6:d0:12:34:56")), "Open System");
	CHECK_EQ(openwrt::akm_from_openwrt_log(tmp, MacAddr("aa:bb:cc:dd:ee:ff")), "");
	remove(tmp);
}

TEST_CASE("akm_from_openwrt_log - skips AP-STA-CONNECTED line missing auth_alg") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_malformed.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 21:02:55 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED f0:a6:54:d0:ff:ed\n"
		  << "Sat Sep 19 21:02:58 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 9c:b6:d0:12:34:56 "
			 "auth_alg=open\n";
	}
	const string akm = openwrt::akm_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(akm, "Open System");
}

TEST_CASE("akm_from_openwrt_log - returns empty when no AP-STA-CONNECTED line is present") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_missing.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 20:56:46 2026 daemon.notice hostapd: phy0-ap0: AP-ENABLED\n";
	}
	const string akm = openwrt::akm_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(akm, "");
}

TEST_CASE("akm_from_openwrt_log - returns empty for missing file") {
	CHECK_EQ(openwrt::akm_from_openwrt_log("/tmp/openwrt_nonexistent_akm.log", {}), "");
}

TEST_CASE("akm_from_openwrt_log - only reads lines before window.start_tp") {
	const path tmp = temp_directory_path() / "openwrt_test_akm_window.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 21:02:50 2026 daemon.notice hostapd: phy0-ap0: AP-ENABLED\n"
		  << "Sat Sep 19 21:02:55 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED f0:a6:54:d0:ff:ed "
			 "auth_alg=sae\n";
	}
	const TimeWindow window{ log_time_to_epoch_ns("Sat Sep 19 21:02:52 2026"), {} };
	const string akm = openwrt::akm_from_openwrt_log(tmp, {}, window);
	remove(tmp);
	CHECK_EQ(akm, "");
}

// ------- mfp_from_openwrt_log
TEST_CASE("mfp_from_openwrt_log - returns REQUIRED for an SAE-associated STA") {
	const path tmp = temp_directory_path() / "openwrt_test_mfp_sae.log";
	write_sae_associated_log(tmp);
	const string mfp = openwrt::mfp_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(mfp, "REQUIRED");
}

TEST_CASE("mfp_from_openwrt_log - returns empty for a non-SAE-associated STA") {
	const path tmp = temp_directory_path() / "openwrt_test_mfp_open.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 21:02:58 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED 9c:b6:d0:12:34:56 "
			 "auth_alg=open\n";
	}
	const string mfp = openwrt::mfp_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(mfp, "");
}

TEST_CASE("mfp_from_openwrt_log - MAC filter picks the right STA's result") {
	const path tmp = temp_directory_path() / "openwrt_test_mfp_mac_filter.log";
	write_two_client_associated_log(tmp);
	CHECK_EQ(openwrt::mfp_from_openwrt_log(tmp, MacAddr("f0:a6:54:d0:ff:ed")), "REQUIRED");
	CHECK_EQ(openwrt::mfp_from_openwrt_log(tmp, MacAddr("9c:b6:d0:12:34:56")), "");
	CHECK_EQ(openwrt::mfp_from_openwrt_log(tmp, MacAddr("aa:bb:cc:dd:ee:ff")), "");
	remove(tmp);
}

TEST_CASE("mfp_from_openwrt_log - returns empty when no AP-STA-CONNECTED line is present") {
	const path tmp = temp_directory_path() / "openwrt_test_mfp_missing.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 20:56:46 2026 daemon.notice hostapd: phy0-ap0: AP-ENABLED\n";
	}
	const string mfp = openwrt::mfp_from_openwrt_log(tmp, {});
	remove(tmp);
	CHECK_EQ(mfp, "");
}

TEST_CASE("mfp_from_openwrt_log - returns empty for missing file") {
	CHECK_EQ(openwrt::mfp_from_openwrt_log("/tmp/openwrt_nonexistent_mfp.log", {}), "");
}

TEST_CASE("mfp_from_openwrt_log - only reads lines before window.start_tp") {
	const path tmp = temp_directory_path() / "openwrt_test_mfp_window.log";
	{
		ofstream f(tmp);
		f << "Sat Sep 19 21:02:50 2026 daemon.notice hostapd: phy0-ap0: AP-ENABLED\n"
		  << "Sat Sep 19 21:02:55 2026 daemon.notice hostapd: phy0-ap0: AP-STA-CONNECTED f0:a6:54:d0:ff:ed "
			 "auth_alg=sae\n";
	}
	const TimeWindow window{ log_time_to_epoch_ns("Sat Sep 19 21:02:52 2026"), {} };
	const string mfp = openwrt::mfp_from_openwrt_log(tmp, {}, window);
	remove(tmp);
	CHECK_EQ(mfp, "");
}

// ------- uci_get_option
static void write_uci_conf(const path &p) {
	ofstream f(p);
	f << "\n"
	  << "config wifi-device 'radio0'\n"
	  << "\toption type 'mac80211'\n"
	  << "\toption band '2g'\n"
	  << "\toption channel '6'\n"
	  << "\toption htmode 'HT20'\n"
	  << "\n"
	  << "config wifi-device 'radio1'\n"
	  << "\toption type 'mac80211'\n"
	  << "\toption band '5g'\n"
	  << "\toption channel '36'\n"
	  << "\toption htmode 'VHT20'\n"
	  << "\n"
	  << "config wifi-iface 'default_radio1'\n"
	  << "\toption device 'radio1'\n"
	  << "\toption encryption 'sae-mixed'\n"
	  << "\toption ieee80211w '1'\n"
	  << "\toption mode 'ap'\n"
	  << "\n"
	  << "config wifi-iface 'default_radio0'\n"
	  << "\toption device 'radio0'\n"
	  << "\toption encryption 'sae-mixed'\n"
	  << "\toption ieee80211w '2'\n"
	  << "\toption mode 'ap'\n";
}

TEST_CASE("uci_get_option (named block) - reads option from correct block") {
	const path tmp = temp_directory_path() / "openwrt_test_uci.conf";
	write_uci_conf(tmp);
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-device", "radio0", "band"), "2g");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-device", "radio1", "band"), "5g");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-device", "radio1", "channel"), "36");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "default_radio0", "ieee80211w"), "2");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "default_radio1", "ieee80211w"), "1");
	remove(tmp);
}

TEST_CASE("uci_get_option (named block) - returns empty for missing block or key") {
	const path tmp = temp_directory_path() / "openwrt_test_uci_miss.conf";
	write_uci_conf(tmp);
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-device", "radio99", "band"), "");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-device", "radio0", "nosuch"), "");
	remove(tmp);
}

TEST_CASE("uci_get_option (filter) - picks block by option value") {
	const path tmp = temp_directory_path() / "openwrt_test_uci_filter.conf";
	write_uci_conf(tmp);
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio0", "encryption"), "sae-mixed");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio1", "encryption"), "sae-mixed");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio0", "ieee80211w"), "2");
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio1", "ieee80211w"), "1");
	remove(tmp);
}

TEST_CASE("uci_get_option (filter) - works when key appears before filter option in block") {
	const path tmp = temp_directory_path() / "openwrt_test_uci_pending.conf";
	{
		ofstream f(tmp);
		f << "config wifi-iface 'x'\n"
		  << "\toption encryption 'psk2'\n" // key before filter
		  << "\toption device 'radio0'\n";
	}
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio0", "encryption"), "psk2");
	remove(tmp);
}

TEST_CASE("uci_get_option (filter) - returns empty when filter value not present") {
	const path tmp = temp_directory_path() / "openwrt_test_uci_nofilt.conf";
	write_uci_conf(tmp);
	CHECK_EQ(openwrt::uci_get_option(tmp, "wifi-iface", "device", "radio99", "encryption"), "");
	remove(tmp);
}

TEST_CASE("patch_hostapd_sae_groups - patches OpenWrt hostapd.sh idempotently") {
	string script = "hostapd_common_add_bss_config() {\n"
					"\tconfig_add_boolean sae_require_mfp\n"
					"\tconfig_add_int sae_pwe\n"
					"}\n"
					"\n"
					"hostapd_set_bss_options() {\n"
					"\tjson_get_vars \\\n"
					"\t\tbss_load_update_period sae_require_mfp sae_pwe \\\n"
					"\t\tmulti_ap\n"
					"\t[ -n \"$sae_require_mfp\" ] && append bss_conf \"sae_require_mfp=$sae_require_mfp\" \"$N\"\n"
					"\t[ -n \"$sae_pwe\" ] && append bss_conf \"sae_pwe=$sae_pwe\" \"$N\"\n"
					"}\n";
	CHECK_EQ(openwrt::patch_hostapd_sae_groups(script), openwrt::SaeGroupsPatchResult::Patched);
	CHECK_NE(script.find("\tconfig_add_string sae_groups\n"), string::npos);
	CHECK_NE(script.find("sae_require_mfp sae_pwe sae_groups \\"), string::npos);
	CHECK_NE(script.find("[ -n \"$sae_groups\" ] && append bss_conf \"sae_groups=$sae_groups\" \"$N\""), string::npos);
	CHECK_NE(script.find("sae_groups=\"$(cat \"/tmp/wpa3_tester_sae_groups_$_wpa3_ifname\")\""), string::npos);
	const auto fallback_pos = script.find("sae_groups=\"$(cat \"/tmp/wpa3_tester_sae_groups_$_wpa3_ifname\")\"");
	const auto append_pos = script.find("[ -n \"$sae_groups\" ] && append bss_conf");
	CHECK_LT(fallback_pos, append_pos);
	string second = script;
	CHECK_EQ(openwrt::patch_hostapd_sae_groups(second), openwrt::SaeGroupsPatchResult::AlreadySupported);
	CHECK_EQ(second, script);
}

TEST_CASE("patch_hostapd_sae_groups - adds UCI fallback to script patched by older version") {
	string script = "hostapd_common_add_bss_config() {\n"
					"\tconfig_add_int sae_pwe\n"
					"\tconfig_add_string sae_groups\n"
					"}\n"
					"\n"
					"hostapd_set_bss_options() {\n"
					"\tjson_get_vars \\\n"
					"\t\tbss_load_update_period sae_require_mfp sae_pwe sae_groups \\\n"
					"\t\tmulti_ap\n"
					"\t[ -n \"$sae_require_mfp\" ] && append bss_conf \"sae_require_mfp=$sae_require_mfp\" \"$N\"\n"
					"\t[ -n \"$sae_pwe\" ] && append bss_conf \"sae_pwe=$sae_pwe\" \"$N\"\n"
					"\t[ -n \"$sae_groups\" ] && append bss_conf \"sae_groups=$sae_groups\" \"$N\"\n"
					"}\n";
	CHECK_EQ(openwrt::patch_hostapd_sae_groups(script), openwrt::SaeGroupsPatchResult::Patched);
	CHECK_NE(script.find("sae_groups=\"$(cat \"/tmp/wpa3_tester_sae_groups_$_wpa3_ifname\")\""), string::npos);
	CHECK_EQ(openwrt::patch_hostapd_sae_groups(script), openwrt::SaeGroupsPatchResult::AlreadySupported);
}

TEST_CASE("patch_hostapd_sae_groups - leaves unsupported script unchanged") {
	string script = "hostapd_set_bss_options() {\n\tjson_get_vars sae_pwe\n}\n";
	const string original = script;
	CHECK_EQ(openwrt::patch_hostapd_sae_groups(script), openwrt::SaeGroupsPatchResult::Unsupported);
	CHECK_EQ(script, original);
}
