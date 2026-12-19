#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include <filesystem>
#include <fstream>
#include <print>
#include "cache.h"
#include "kismet.h"
#include "report.h"
#include "types.h"
namespace fs = std::filesystem;

// Cache unit tests
TEST_CASE("cache round-trip empty") {
	fs::path tmp = fs::temp_directory_path() / "wids_test_cache_empty.json";
	fs::remove(tmp);
	Cache c;
	save_cache(c, tmp);
	Cache c2 = load_cache(tmp);
	CHECK(c2.empty());
	fs::remove(tmp);
}

TEST_CASE("cache store and hit") {
	// Create a real temp file so cache_hit can stat it.
	fs::path pcap = fs::temp_directory_path() / "wids_test_dummy.pcap";
	{
		std::ofstream f(pcap);
		f << "dummy";
	}
	fs::path cache_file = fs::temp_directory_path() / "wids_test_cache.json";
	fs::remove(cache_file);
	Alert a;
	a.ts_sec = 1000;
	a.header = "DEAUTHFLOOD";
	a.text = "flood detected";
	Cache c;
	cache_store(c, pcap, { a });
	CHECK(cache_hit(c, pcap));
	save_cache(c, cache_file);
	Cache c2 = load_cache(cache_file);
	REQUIRE(cache_hit(c2, pcap));
	REQUIRE_EQ(c2.at(pcap.string()).alerts.size(), 1U);
	CHECK_EQ(c2.at(pcap.string()).alerts[0].header, "DEAUTHFLOOD");
	fs::remove(pcap);
	fs::remove(cache_file);
}

TEST_CASE("cache miss after file change") {
	fs::path pcap = fs::temp_directory_path() / "wids_test_stale.pcap";
	{
		std::ofstream f(pcap);
		f << "v1";
	}
	Cache c;
	cache_store(c, pcap, {});
	CHECK(cache_hit(c, pcap));
	// Overwrite file - size changes.
	{
		std::ofstream f(pcap);
		f << "version2_longer";
	}
	CHECK_FALSE(cache_hit(c, pcap));
	fs::remove(pcap);
}

TEST_CASE("load_cache tolerates missing file") {
	Cache c = load_cache("/tmp/wids_test_nonexistent_cache_12345.json");
	CHECK(c.empty());
}

TEST_CASE("filter_protected_deauth_alerts drops encrypted false positive") {
	fs::path pcap = fs::path(WIDS_TEST_DATA_DIR) / "protected_deauth_filter.pcap";
	Alert fp;
	fp.header = "DEAUTHCODEINVALID";
	fp.devmac = "90:DE:80:DE:FF:7B";
	fp.text = "Unknown deauthentication code ef from network 90:DE:80:DE:FF:7B";
	Alert fp_le16 = fp;
	fp_le16.text = "Unknown deauthentication code 3ef from network 90:DE:80:DE:FF:7B";
	Alert other_code = fp;
	other_code.text = "Unknown deauthentication code 00 from network 90:DE:80:DE:FF:7B";
	Alert other_bssid = fp;
	other_bssid.devmac = "AA:BB:CC:DD:EE:FF";
	other_bssid.text = "Unknown deauthentication code ef from network AA:BB:CC:DD:EE:FF";
	std::vector<Alert> alerts{ fp, fp_le16, other_code, other_bssid };
	filter_protected_deauth_alerts(pcap, alerts);
	REQUIRE_EQ(alerts.size(), 2U);
	CHECK_EQ(alerts[0].header, "DEAUTHCODEINVALID");
	CHECK(alerts[0].text.find("code 00") != std::string::npos);
	CHECK(alerts[1].text.find("AA:BB:CC:DD:EE:FF") != std::string::npos);
}

TEST_CASE("build_html collapses unary path chains") {
	PcapRecord rec;
	rec.path = "sa_query_dos/client_filler/all_actors/run1/observer/tshark/attacker_capture.pcap";
	Alert a;
	a.header = "SAQUERYFLOOD";
	a.text = "test";
	rec.alerts.push_back(a);
	const std::string html = build_html({ rec });
	CHECK(html.find("sa_query_dos/client_filler/all_actors/run1/observer/tshark/attacker_capture.pcap") !=
		std::string::npos);
	CHECK(html.find(">client_filler/</summary>") == std::string::npos);
}

static const fs::path TD = WIDS_TEST_DATA_DIR;

TEST_CASE("kismet_alerts_batch sae_flood + sa_query_dos") {
	auto results = kismet_alerts_batch({
		TD / "sae_flood/attack.pcap",
		TD / "sa_query_dos/attack.pcap",
	});
	REQUIRE_EQ(results.size(), 2U);
	std::println(stderr, "  sae_flood:    {} alert(s)", results[0].size());
	std::println(stderr, "  sa_query_dos: {} alert(s)", results[1].size());
	CHECK_GE(results[0].size(), 0U);
	CHECK_GE(results[1].size(), 0U);
}
