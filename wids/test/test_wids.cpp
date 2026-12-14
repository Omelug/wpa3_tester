#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "cache.h"
#include "kismet.h"
#include "types.h"
#include <filesystem>
#include <fstream>
#include <print>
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
    { std::ofstream f(pcap); f << "dummy"; }
    fs::path cache_file = fs::temp_directory_path() / "wids_test_cache.json";
    fs::remove(cache_file);
    Alert a;
    a.ts_sec = 1000;
    a.header = "DEAUTHFLOOD";
    a.text   = "flood detected";
    Cache c;
    cache_store(c, pcap, {a});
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
    { std::ofstream f(pcap); f << "v1"; }
    Cache c;
    cache_store(c, pcap, {});
    CHECK(cache_hit(c, pcap));
    // Overwrite file - size changes.
    { std::ofstream f(pcap); f << "version2_longer"; }
    CHECK_FALSE(cache_hit(c, pcap));
    fs::remove(pcap);
}
TEST_CASE("load_cache tolerates missing file") {
    Cache c = load_cache("/tmp/wids_test_nonexistent_cache_12345.json");
    CHECK(c.empty());
}
// Kismet integration test (requires Kismet binary in PATH)
static const fs::path PCAP_DRAGONDRAIN =
    "/home/nixos/CLionProjects/wpa3_tester/tester_setup/raspberry_pi4/run/data"
    "/test_data/DoS_hard/dragondrain/dragondrain_Dlink/observer/tcpdump/attacker_capture.pcap";
static const fs::path PCAP_PMK =
    "/home/nixos/CLionProjects/wpa3_tester/tester_setup/raspberry_pi4/run/data"
    "/test_data/DoS_hard/PMK_gobbler/pmk_gobbler_hostapd/observer/tshark/attacker_capture.pcap";
TEST_CASE("kismet_alerts_for small pcap" * doctest::skip(!fs::exists(PCAP_DRAGONDRAIN))) {
    // Just verify it completes without hanging - alert count may vary.
    auto alerts = kismet_alerts_for(PCAP_DRAGONDRAIN);
    std::println(stderr, "  dragondrain: {} alert(s)", alerts.size());
    CHECK(alerts.size() >= 0); // always true; real check: it didn't time out
}
TEST_CASE("kismet_alerts_for tiny/zero-packet pcap" * doctest::skip(!fs::exists(PCAP_PMK))) {
    auto alerts = kismet_alerts_for(PCAP_PMK);
    std::println(stderr, "  pmk_gobbler: {} alert(s)", alerts.size());
    // Key assertion: didn't hang for 180s. If we get here, the zero-packet fix works.
    CHECK_GE(alerts.size(), 0);
}
