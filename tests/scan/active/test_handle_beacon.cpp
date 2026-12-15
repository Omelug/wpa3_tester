#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <algorithm>
#include <cstring>
#include <string_view>
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/mac_addr.h"
#include "scan/active/scan_AP.h"
using namespace std;
using namespace wpa3_tester;
using namespace wpa3_tester::scan;
// minimal radiotap (8 bytes, no fields) + MgmtHdr + 12-byte beacon fixed
static frame_raw_t make_mgmt_raw(const uint8_t subtype, const MacAddr &addr2) {
	constexpr uint16_t RT_LEN = 8;
	frame_raw_t raw(RT_LEN + sizeof(dot11::MgmtHdr), 0);
	raw[2] = static_cast<uint8_t>(RT_LEN);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data() + RT_LEN);
	hdr->fc.fc0 = dot11::make_fc0(dot11::TYPE_MGMT, subtype);
	fill(begin(hdr->addr1.bytes), end(hdr->addr1.bytes), uint8_t{0xFF});
	hdr->addr2 = addr2;
	hdr->addr3 = addr2;
	return raw;
}
static frame_raw_t make_beacon_raw(const string_view ssid, const MacAddr &mac) {
	frame_raw_t raw = make_mgmt_raw(dot11::MGMT_BEACON, mac);
	raw.resize(raw.size() + dot11::BEACON_FIXED, 0); // timestamp + interval + caps
	const auto ssid_bytes = span<const uint8_t>(reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size());
	dot11::push_ie(raw, dot11::IE_SSID, ssid_bytes);
	return raw;
}
TEST_SUITE("handle_beacon") {
	TEST_CASE("handle_beacon processes valid beacon") {
		const MacAddr mac("00:11:22:33:44:55");
		auto result = handle_beacon(make_beacon_raw("TestNetwork", mac), mac, nullopt);
		CHECK_NE(result, nullopt);
	}
	TEST_CASE("handle_beacon rejects different MAC") {
		const auto raw = make_beacon_raw("TestNetwork", MacAddr("00:11:22:33:44:55"));
		auto result = handle_beacon(raw, MacAddr("00:42:22:42:44:42"), nullopt);
		CHECK_EQ(result, nullopt);
	}
	TEST_CASE("handle_beacon rejects non-beacon PDUs") {
		const auto raw = make_mgmt_raw(dot11::MGMT_PROBE_REQ, MacAddr("00:11:22:33:44:55"));
		auto result = handle_beacon(raw, MacAddr("00:11:22:33:44:55"), nullopt);
		CHECK_EQ(result, nullopt);
	}
}
