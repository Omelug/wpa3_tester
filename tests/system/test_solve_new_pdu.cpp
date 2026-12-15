#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <array>
#include <memory>
#include <span>
#include <string_view>

#include "config/Actor_Config/Actor_Config_external.h"
#include "config/RunStatus.h"
#include "net_parser/byte_order.h"
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/radiotap_defs.h"
#include "system/hw_capabilities.h"

using namespace std;
using namespace wpa3_tester;

namespace {
frame_raw_t with_rx_radiotap(const frame_raw_t &body, const uint16_t freq, const int8_t signal) {
	constexpr size_t CHANNEL_FIELD_SIZE = sizeof(uint16_t) + sizeof(uint16_t);
	constexpr auto RT_LEN = static_cast<uint16_t>(
		radiotap::RT_HDR_SIZE + CHANNEL_FIELD_SIZE + sizeof(int8_t));
	const auto hdr = radiotap::concat(
		std::array<uint8_t, 2>{radiotap::VERSION, 0},
		byte_order::to_le(RT_LEN),
		byte_order::to_le<uint32_t>(radiotap::RT_CHANNEL | radiotap::RT_DBM_ANTSIGNAL),
		byte_order::to_le(freq),
		byte_order::to_le<uint16_t>(0),
		std::array{static_cast<uint8_t>(signal)});
	frame_raw_t out(hdr.begin(), hdr.end());
	out.insert(out.end(), body.begin(), body.end());
	return out;
}

frame_raw_t make_beacon_like(const uint8_t subtype, const MacAddr &ap, const string_view ssid) {
	frame_raw_t raw(sizeof(dot11::MgmtHdr) + sizeof(dot11::BeaconFixed), 0);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
	hdr->fc = {dot11::make_fc0(dot11::TYPE_MGMT, subtype), 0};
	hdr->addr1 = MacAddr::broadcast();
	hdr->addr2 = ap;
	hdr->addr3 = ap;
	const auto ssid_bytes = span(
		reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size());
	dot11::push_ie(raw, dot11::IE_SSID, ssid_bytes);
	return raw;
}

frame_raw_t make_beacon(const MacAddr &ap, const string_view ssid) {
	return make_beacon_like(dot11::MGMT_BEACON, ap, ssid);
}

frame_raw_t make_probe_resp(const MacAddr &ap, const string_view ssid) {
	return make_beacon_like(dot11::MGMT_PROBE_RESP, ap, ssid);
}
}

namespace wpa3_tester {
TEST_CASE("RunStatus::solve_new_pdu - Beacon frame") {
	ActorMACMap seen;
	AssocMap assoc;
	const frame_raw_t frame = with_rx_radiotap(
		make_beacon(MacAddr("00:11:22:33:44:55"), "TestNetwork"), 2437, -45);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 1);
	CHECK(seen.contains(MacAddr("00:11:22:33:44:55")));

	auto actor = seen.at(MacAddr("00:11:22:33:44:55"));
	CHECK_EQ(actor[SK::mac], "00:11:22:33:44:55");
	CHECK_EQ(actor[SK::source], "external");
	CHECK_EQ(actor[SK::ssid], "TestNetwork");
	CHECK_EQ(actor[SK::channel], "6");
	CHECK_EQ(actor[SK::signal], "-45");
	CHECK(actor[BK::AP]);
	CHECK(actor[BK::GHz2_4]);
}

TEST_CASE("RunStatus::solve_new_pdu - Probe Response") {
	ActorMACMap seen;
	AssocMap assoc;
	const frame_raw_t frame = with_rx_radiotap(
		make_probe_resp(MacAddr("AA:BB:CC:DD:EE:FF"), "HiddenNetwork"), 5500, -60);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 1);
	CHECK(seen.contains(MacAddr("aa:bb:cc:dd:ee:ff")));

	auto actor = seen.at(MacAddr("aa:bb:cc:dd:ee:ff"));
	CHECK_EQ(actor[SK::mac], "aa:bb:cc:dd:ee:ff");
	CHECK_EQ(actor[SK::ssid], "HiddenNetwork");
	CHECK_EQ(actor[SK::channel], "100");
	CHECK_EQ(actor[SK::signal], "-60");
	CHECK(actor[BK::AP]);
	CHECK(actor[BK::GHz5]);
}

TEST_CASE("RunStatus::solve_new_pdu - Probe Request") {
	ActorMACMap seen;
	AssocMap assoc;
	constexpr string_view ssid = "MyNetwork";
	const auto ssid_bytes = span(
		reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size());
	const frame_raw_t frame = with_rx_radiotap(
		dot11::make_probe_request(MacAddr::broadcast(), MacAddr("12:22:33:44:55:66"), 0, ssid_bytes),
		2412, -70);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 1);
	CHECK(seen.contains(MacAddr("12:22:33:44:55:66")));

	auto actor = seen.at(MacAddr("12:22:33:44:55:66"));
	CHECK_EQ(actor[SK::mac], "12:22:33:44:55:66");
	CHECK_EQ(actor[SK::ssid], "MyNetwork");
	CHECK_EQ(actor[BK::AP], false);
	CHECK(actor[BK::GHz2_4]);
}

TEST_CASE("RunStatus::solve_new_pdu - Data frame STA->AP") {
	ActorMACMap seen;
	AssocMap assoc;
	const MacAddr sta("22:33:44:55:66:77");
	const MacAddr ap("AA:BB:CC:DD:EE:FF");
	const frame_raw_t frame = with_rx_radiotap(
		dot11::make_data_frame(ap, sta, ap, 0, 0, true, false, false), 5180, -55);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 2);
	CHECK(seen.contains(MacAddr("22:33:44:55:66:77")));
	CHECK(seen.contains(MacAddr("aa:bb:cc:dd:ee:ff")));

	auto sta_actor = seen.at(MacAddr("22:33:44:55:66:77"));
	CHECK_EQ(sta_actor[BK::AP], false);
	CHECK_EQ(sta_actor[SK::channel], "36");

	auto ap_actor = seen.at(MacAddr("aa:bb:cc:dd:ee:ff"));
	CHECK(ap_actor[BK::AP]);
	CHECK_EQ(ap_actor[SK::channel], "36");
}

TEST_CASE("RunStatus::solve_new_pdu - Data frame AP->STA") {
	ActorMACMap seen;
	AssocMap assoc;
	const MacAddr ap("aa:bb:cc:dd:ee:ff");
	const MacAddr sta("22:33:44:55:66:77");
	const frame_raw_t frame = with_rx_radiotap(
		dot11::make_data_frame(sta, ap, ap, 0, 0, false, true, false), 5885, -40);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 2);
	CHECK(seen.contains(MacAddr("aa:bb:cc:dd:ee:ff")));
	CHECK(seen.contains(MacAddr("22:33:44:55:66:77")));

	auto ap_actor = seen.at(MacAddr("aa:bb:cc:dd:ee:ff"));
	CHECK(ap_actor[BK::AP]);
	CHECK_EQ(ap_actor[SK::channel], "177");
	CHECK(ap_actor[BK::GHz5]);
}

TEST_CASE("RunStatus::solve_new_pdu - Update existing entity") {
	ActorMACMap seen;
	AssocMap assoc;
	const MacAddr ap("00:11:22:33:44:55");
	auto actor = ActorPtr(make_shared<Actor_Config_external>());
	actor->set(SK::mac, ap);
	seen.emplace(ap, ActorPtr(actor));

	const frame_raw_t frame = with_rx_radiotap(make_beacon(ap, "UpdatedSSID"), 2472, -50);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 1);
	auto updated_actor = seen.at(ap);
	CHECK_EQ(updated_actor[SK::ssid], "UpdatedSSID");
	CHECK_EQ(updated_actor[SK::channel], "13");
	CHECK_EQ(updated_actor[SK::signal], "-50");
}

TEST_CASE("RunStatus::solve_new_pdu - No RadioTap is ignored") {
	ActorMACMap seen;
	AssocMap assoc;
	const frame_raw_t frame = make_beacon(MacAddr("00:11:22:33:44:55"), "NoRadioTap");
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 0);
}

TEST_CASE("RunStatus::solve_new_pdu - 6 GHz band") {
	ActorMACMap seen;
	AssocMap assoc;
	const frame_raw_t frame = with_rx_radiotap(
		make_beacon(MacAddr("66:77:88:99:AA:BB"), "SixGHzNetwork"), 6455, -65);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	CHECK_EQ(seen.size(), 1);
	auto actor = seen.at(MacAddr("66:77:88:99:aa:bb"));
	CHECK_EQ(actor[SK::channel], "101");
	CHECK(actor[BK::GHz6]);
}

TEST_CASE("RunStatus::solve_new_pdu - WDS/IBSS frames ignored") {
	ActorMACMap seen;
	AssocMap assoc;
	const MacAddr sta("00:11:22:33:44:55");
	const MacAddr ap("66:77:88:99:aa:bb");
	const frame_raw_t frame = with_rx_radiotap(
		dot11::make_data_frame(ap, sta, ap, 0, 0, true, true, false), 2437, 0);
	RunStatus::solve_new_pdu(frame, seen, assoc);

	// Should be ignored, no entities added
	CHECK_EQ(seen.size(), 0);
}
}
