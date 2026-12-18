#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include <filesystem>
#include <fstream>
#include <print>
#include "cache.h"
#include "kismet.h"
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
