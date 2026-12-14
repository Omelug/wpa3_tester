#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include "config/Actor_Config/Actor_Config_external.h"
#include "pcap_helper.h"
#include "scan/active/scan_STA.h"
#include "scan/active/scan_active.h"

using namespace std;
using namespace wpa3_tester;
using namespace wpa3_tester::scan;

// beacon_test.pcapng: beacon, ch6/2437MHz, RSN (SAE only, MFP capable), HT20, no VHT/HE
// transmitter 24:ec:99:bf:b0:a1, SSID "mc_mitm_test"
// radiotap dBm Antenna Signal: -28
static constexpr auto PCAP_BEACON = "test_data/beacon_test.pcapng";
// assoc_resp.pcapng: association response (subtype 1), ch1/2412MHz, -50dBm, HT capable, no RSN IE at all
static constexpr auto PCAP_ASSOC_RESP = "test_data/assoc_resp.pcapng";
// assoc_req.pcapng: real association request (subtype 0)
// frame 5, ch1/2412MHz, RSN (SAE only, MFP capable), HT capable (no HT Operation IE), no VHT/HE
// transmitter (station) 24:ec:99:bf:e0:cd
static constexpr auto PCAP_ASSOC_REQ = "test_data/assoc_req.pcapng";

// -------- fill_actor_caps_from_beacon

TEST_CASE("fill_actor_caps_from_beacon - fills mac/ssid/band/RSN/HT/role from a real beacon") {
	auto [hdr, raw] = test_helpers::read_one_frame(PCAP_BEACON);
	Actor_Config_external cfg;

	fill_actor_caps_from_beacon(raw, cfg);

	REQUIRE(cfg[SK::mac].has_value());
	CHECK_EQ(cfg[SK::mac].value(), "24:ec:99:bf:b0:a1");
	REQUIRE(cfg[SK::ssid].has_value());
	CHECK_EQ(cfg[SK::ssid].value(), "mc_mitm_test");
	REQUIRE(cfg[SK::channel].has_value());
	CHECK_EQ(cfg[SK::channel].value(), "6");
	REQUIRE(cfg[SK::signal].has_value());
	CHECK_EQ(cfg[SK::signal].value(), "-28");
	CHECK(cfg[BK::GHz2_4].value_or(false));

	// RSN: SAE only, MFP capable, no OCV, no beacon_prot
	CHECK(cfg[BK::MFP].value_or(false));
	CHECK_FALSE(cfg[BK::OCV].value_or(false));
	CHECK_FALSE(cfg[BK::beacon_prot].value_or(false));
	CHECK(cfg[BK::WPA3_SAE].value_or(false));
	CHECK_FALSE(cfg[BK::WPA_PSK].has_value());

	// HT: HT20, no VHT/HE
	CHECK(cfg[BK::w80211n].value_or(false));
	REQUIRE(cfg[SK::ht_mode].has_value());
	CHECK_EQ(cfg[SK::ht_mode].value(), "HT20");
	CHECK_FALSE(cfg[BK::w80211ac].value_or(true));
	CHECK_FALSE(cfg[BK::w80211ax].value_or(true));

	// role flags
	CHECK(cfg[BK::AP].value_or(false));
	CHECK_FALSE(cfg[BK::STA].value_or(true));
	CHECK_FALSE(cfg[BK::managed].value_or(true));
	CHECK_FALSE(cfg[BK::monitor].value_or(true));
}

TEST_CASE("fill_actor_caps_from_beacon - non-beacon frame leaves cfg untouched") {
	auto [hdr, raw] = test_helpers::read_one_frame(PCAP_ASSOC_RESP);
	Actor_Config_external cfg;

	CHECK_NOTHROW(fill_actor_caps_from_beacon(raw, cfg));

	CHECK_FALSE(cfg[SK::mac].has_value());
	CHECK_FALSE(cfg[BK::AP].has_value());
}

// -------- fill_actor_caps_from_assoc_req

TEST_CASE("fill_actor_caps_from_assoc_req - fills mac/band/RSN/HT/role from a real assoc-request") {
	auto [hdr, raw] = test_helpers::read_one_frame(PCAP_ASSOC_REQ);
	Actor_Config_external cfg;

	fill_actor_caps_from_assoc_req(raw, cfg);

	REQUIRE(cfg[SK::mac].has_value());
	CHECK_EQ(cfg[SK::mac].value(), "24:ec:99:bf:e0:cd");
	REQUIRE(cfg[SK::channel].has_value());
	CHECK_EQ(cfg[SK::channel].value(), "1");
	CHECK(cfg[BK::GHz2_4].value_or(false));
	REQUIRE(cfg[SK::signal].has_value());
	CHECK_EQ(cfg[SK::signal].value(), "-27");

	CHECK(cfg[BK::MFP].value_or(false));
	CHECK_FALSE(cfg[BK::OCV].value_or(false));
	CHECK(cfg[BK::WPA3_SAE].value_or(false));

	CHECK(cfg[BK::w80211n].value_or(false));
	// no HT Operation IE in an assoc-request -> falls back to HT20
	REQUIRE(cfg[SK::ht_mode].has_value());
	CHECK_EQ(cfg[SK::ht_mode].value(), "HT20");
	CHECK_FALSE(cfg[BK::w80211ac].value_or(true));
	CHECK_FALSE(cfg[BK::w80211ax].value_or(true));

	CHECK_FALSE(cfg[BK::AP].value_or(true));
	CHECK(cfg[BK::STA].value_or(false));
	CHECK_FALSE(cfg[BK::managed].value_or(true));
	CHECK_FALSE(cfg[BK::monitor].value_or(true));
}

TEST_CASE("fill_actor_caps_from_assoc_req - subtype guard rejects a real association-response frame") {
	auto [hdr, raw] = test_helpers::read_one_frame(PCAP_ASSOC_RESP);
	Actor_Config_external cfg;

	CHECK_NOTHROW(fill_actor_caps_from_assoc_req(raw, cfg));

	CHECK_FALSE(cfg[SK::mac].has_value());
	CHECK_FALSE(cfg[BK::STA].has_value());
}
