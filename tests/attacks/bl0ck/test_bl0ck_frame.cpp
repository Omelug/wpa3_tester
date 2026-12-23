#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <cstring>
#include <doctest.h>
#include "attacks/DoS_soft/bl0ck/bl0ck.h"
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/mac_addr.h"
#include "net_parser/radiotap_defs.h"
using namespace std;
using namespace wpa3_tester;
using namespace wpa3_tester::bl0ck_attack;

namespace wpa3_tester {
TEST_CASE("get_BAR_frame - control frame type/subtype and RA match") {
	const MacAddr ap_mac("00:11:22:33:44:55");
	const MacAddr sta_mac("AA:BB:CC:DD:EE:FF");
	const frame_raw_t raw = get_BAR_frame(ap_mac, sta_mac);
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	REQUIRE_GE(raw.size(), rt_len + 10u);
	const auto fc = dot11::FrameControl::from_raw(raw.data() + rt_len, raw.size() - rt_len);
	REQUIRE(fc.has_value());
	CHECK_EQ(fc->type(), dot11::TYPE_CTRL);
	CHECK_EQ(fc->subtype(), dot11::CTRL_BAR);
	// RA (addr1) is at offset +4 from start of dot11 frame
	const MacAddr ra(raw.data() + rt_len + 4);
	CHECK_EQ(ra, ap_mac);
}

TEST_CASE("get_BA_frame - control frame type/subtype and RA match") {
	const MacAddr ap_mac("00:11:22:33:44:55");
	const MacAddr sta_mac("AA:BB:CC:DD:EE:FF");
	const frame_raw_t raw = get_BA_frame(ap_mac, sta_mac);
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	REQUIRE_GE(raw.size(), rt_len + 10u);
	const auto fc = dot11::FrameControl::from_raw(raw.data() + rt_len, raw.size() - rt_len);
	REQUIRE(fc.has_value());
	CHECK_EQ(fc->type(), dot11::TYPE_CTRL);
	CHECK_EQ(fc->subtype(), dot11::CTRL_BA);
	const MacAddr ra(raw.data() + rt_len + 4);
	CHECK_EQ(ra, ap_mac);
}

TEST_CASE("get_BARS_frame - 20-byte BAR with exact sniffed Sequence Control") {
	const MacAddr ap_mac("00:11:22:33:44:55");
	const MacAddr sta_mac("AA:BB:CC:DD:EE:FF");
	constexpr uint16_t seq_ctl = dot11::make_seq_ctl(2801, 0);
	const frame_raw_t raw = get_BARS_frame(ap_mac, sta_mac, seq_ctl);
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	// BAR_SC.py sends FC+duration+RA+TA + BAR control + exact SSC, with no trailing payload.
	REQUIRE_EQ(raw.size(), rt_len + sizeof(dot11::BARHdr));
	const auto fc = dot11::FrameControl::from_raw(raw.data() + rt_len, raw.size() - rt_len);
	REQUIRE(fc.has_value());
	CHECK_EQ(fc->type(), dot11::TYPE_CTRL);
	CHECK_EQ(fc->subtype(), dot11::CTRL_BAR);
	dot11::BARHdr hdr{};
	std::memcpy(&hdr, raw.data() + rt_len, sizeof(hdr));
	CHECK_EQ(hdr.ctrl.addr1, ap_mac);
	CHECK_EQ(hdr.ctrl.addr2, sta_mac);
	CHECK_EQ(hdr.bar_ctrl, dot11::BAR_CTRL_COMPRESSED);
	CHECK_EQ(hdr.ssc, seq_ctl);
}
}
