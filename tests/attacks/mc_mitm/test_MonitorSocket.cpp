#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include "attacks/mc_mitm/MonitorSocket.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "net_parser/dot11/ie.h"
#include "net_parser/dot11/mgmt.h"
#include "pcap_helper.h"
#include "system/hw_capabilities.h"

using namespace std;
using namespace wpa3_tester;

static constexpr auto PCAP_NO_FCS = "test_data/monitor_socket/radiotap_no_fcs.pcapng";
static constexpr auto PCAP_WITH_FCS = "test_data/monitor_socket/radiotap_with_fcs.pcapng";
static constexpr auto PCAP_MULTI = "test_data/monitor_socket/radiotap_multi.pcapng";

// ------- unit tests ---------

TEST_SUITE("MonitorSocket::parse_frame") {

	TEST_CASE("valid RadioTap frame (no FCS) returns non-empty raw frame") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		auto result = MonitorSocket::parse_frame(raw);

		REQUIRE_UNARY(static_cast<bool>(result));
		CHECK_UNARY_FALSE(result.raw.empty());
	}

	TEST_CASE("raw bytes match input size when no FCS present") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		auto result = MonitorSocket::parse_frame(raw);

		CHECK_EQ(result.raw.size(), raw.size());
	}

	TEST_CASE("FCS strip: raw output is 4 bytes shorter than input") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_WITH_FCS);
		auto result = MonitorSocket::parse_frame(raw);

		REQUIRE_UNARY(static_cast<bool>(result));
		CHECK_EQ(result.raw.size(), raw.size() - 4);
	}

	TEST_CASE("parsed frame keeps a RadioTap header") {
		auto raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		auto result = MonitorSocket::parse_frame(raw);

		REQUIRE_UNARY(static_cast<bool>(result));
		REQUIRE_GE(result.raw.size(), radiotap::RT_HDR_SIZE);
		CHECK_EQ(result.raw[0], radiotap::VERSION);
	}

	TEST_CASE("garbage bytes return empty result") {
		const frame_raw_t garbage = { 0x00, 0xFF, 0xAA, 0x42 };
		auto result = MonitorSocket::parse_frame(garbage);
		CHECK_UNARY_FALSE(static_cast<bool>(result));
		CHECK(result.raw.empty());
	}

	TEST_CASE("zero caplen returns empty result") {
		constexpr frame_raw_t raw = {};
		auto result = MonitorSocket::parse_frame(raw);
		CHECK_UNARY_FALSE(static_cast<bool>(result));
		CHECK(result.raw.empty());
	}
}

TEST_SUITE("MonitorSocket::build_inject_frame") {

	TEST_CASE("too short input returns empty") {
		const vector<uint8_t> short_buf = { 0x00, 0x00 };
		Channel ch{ 6, WifiBand::BAND_2_4, nullopt };
		const auto out = MonitorSocket::build_inject_frame(short_buf, ch);
		CHECK_UNARY(out.empty());
	}

	TEST_CASE("rt_len larger than buffer returns empty") {
		// bytes 2-3 claim rt_len = 0xFFFF
		const vector<uint8_t> bad = { 0x00, 0x00, 0xFF, 0xFF, 0xAA, 0xBB };
		Channel ch{ 6, WifiBand::BAND_2_4, nullopt };
		const auto out = MonitorSocket::build_inject_frame(bad, ch);
		CHECK_UNARY(out.empty());
	}

	TEST_CASE("payload after old RadioTap is preserved byte-for-byte") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		const uint16_t rt_len = radiotap::get_rt_len(raw);

		Channel ch{ 6, WifiBand::BAND_2_4, nullopt };
		const auto out = MonitorSocket::build_inject_frame(raw, ch);
		REQUIRE_UNARY_FALSE(out.empty());

		const uint16_t new_rt_len = radiotap::get_rt_len(out);
		CHECK_EQ(new_rt_len, radiotap::TX_HDR_LEN);
		const vector old_payload(raw.begin() + rt_len, raw.end());
		const vector new_payload(out.begin() + new_rt_len, out.end());

		REQUIRE_EQ(old_payload.size(), new_payload.size());
		CHECK_EQ(old_payload, new_payload);
	}

// -- Sequence test: multiple frames from a single pcap file ---

	TEST_SUITE("MonitorSocket::parse_frame sequence") {

		TEST_CASE("all frames in multi-frame pcap parse without error") {
			const auto frames = test_helpers::read_all_frames(PCAP_MULTI);
			REQUIRE_UNARY_FALSE(frames.empty());

			for(const auto &raw: frames) {
				auto result = MonitorSocket::parse_frame(raw);
				CHECK_UNARY(static_cast<bool>(result));
			}
		}
}
}

// -----------------

static vector<uint8_t> make_assoc_req_raw(const string &ssid) {
	return dot11::make_assoc_req(MacAddr("11:22:33:44:55:66"), MacAddr("aa:bb:cc:dd:ee:ff"), ssid);
}

static size_t rt_offset(const frame_raw_t &raw) {
	if(raw.size() >= radiotap::RT_HDR_SIZE && raw[0] == radiotap::VERSION) {
		const uint16_t rt_len = radiotap::get_rt_len(raw);
		if(rt_len >= radiotap::RT_HDR_SIZE && rt_len <= raw.size()) return rt_len;
	}
	return 0;
}

static string ssid_from_frame(const frame_raw_t &raw) {
	const size_t rt_off = rt_offset(raw);
	if(raw.size() < rt_off + sizeof(dot11::MgmtHdr)) return "";
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_off);
	const size_t fixed = hdr->subtype() == dot11::MGMT_BEACON ? dot11::BEACON_FIXED : dot11::ASSOC_REQ_FIXED;
	const size_t ie_start = rt_off + sizeof(dot11::MgmtHdr) + fixed;
	if(raw.size() < ie_start + dot11::IE_HDR_SIZE) return "";
	const auto opt = dot11::find_ie(raw.data() + ie_start, raw.size() - ie_start, dot11::IE_SSID);
	return { reinterpret_cast<const char *>(opt.data()), opt.size() };
}

static frame_raw_t make_beacon_raw(const string &ssid) {
	frame_raw_t raw(sizeof(dot11::MgmtHdr) + sizeof(dot11::BeaconFixed), 0);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
	hdr->fc = {dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_BEACON), 0};
	hdr->addr1 = MacAddr::broadcast();
	hdr->addr2 = MacAddr("aa:bb:cc:dd:ee:ff");
	hdr->addr3 = MacAddr("aa:bb:cc:dd:ee:ff");
	dot11::push_ie(raw, dot11::IE_SSID,
		span<const uint8_t>(reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size()));
	return raw;
}

TEST_SUITE("rewrite_ssid_in_frame") {

	TEST_CASE("replaces SSID in bare AssocRequest") {
		auto raw = make_assoc_req_raw("SafeNet");
		rewrite_ssid_in_frame(raw, "WrongNet");
		CHECK_EQ(ssid_from_frame(raw), "WrongNet");
	}

	TEST_CASE("replaces SSID when RadioTap header is present") {
		auto bare = make_assoc_req_raw("SafeNet");
		auto raw = ensure_radiotap(bare);
		rewrite_ssid_in_frame(raw, "WrongNet");
		CHECK_EQ(ssid_from_frame(raw), "WrongNet");
	}

	TEST_CASE("replaces SSID in Beacon frame (subtype 8, 12-byte fixed fields)") {
		auto raw = make_beacon_raw("SafeNet");
		rewrite_ssid_in_frame(raw, "WrongNet");
		CHECK_EQ(ssid_from_frame(raw), "WrongNet");
	}

	TEST_CASE("no-op when malformed IE precedes SSID") {
		// bare AssocRequest: 24B mgmt hdr + 4B fixed fields
		// IEs: SupportedRates(valid) + VendorIE(len=200, only 1 byte present) + SSID(unreachable)
		vector<uint8_t> frame(28, 0x00); // FC=0x00 (AssocRequest subtype 0)
		const vector<uint8_t> ies = {
			0x01, 0x01, 0x82,                            // SupportedRates: ok
			0xDD, 200, 0xAA,                             // VendorIE: len=200, only 1 byte (malformed)
			0x00, 0x07, 'S','a','f','e','N','e','t',     // SSID: unreachable
		};
		frame.insert(frame.end(), ies.begin(), ies.end());
		const auto orig = frame;
		rewrite_ssid_in_frame(frame, "WrongNet");
		CHECK_EQ(frame, orig);
	}

	TEST_CASE("truncates new SSID to 32 bytes") {
		auto raw = make_assoc_req_raw("SafeNet");
		const string long_ssid(40, 'X');
		rewrite_ssid_in_frame(raw, long_ssid);
		CHECK_EQ(ssid_from_frame(raw).size(), 32u);
	}

	TEST_CASE("no-op on frame too short to contain IEs") {
		vector<uint8_t> tiny = { 0x00, 0x04, 0xFF, 0xFF };
		const auto orig = tiny;
		rewrite_ssid_in_frame(tiny, "WrongNet");
		CHECK_EQ(tiny, orig);
	}
}

// -----------------

TEST_SUITE("ensure_radiotap") {

	TEST_CASE("idempotent on frame that already has RadioTap") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		const auto once = ensure_radiotap(raw);
		const auto twice = ensure_radiotap(once);
		CHECK_EQ(once, twice);
	}

	TEST_CASE("adds RadioTap to bare 802.11 frame; second call is no-op") {
		frame_raw_t raw = test_helpers::read_one_frame(PCAP_NO_FCS);
		const uint16_t rt_len = radiotap::get_rt_len(raw);
		const vector bare(raw.begin() + rt_len, raw.end());

		const auto with_rt = ensure_radiotap(bare);
		CHECK_NE(with_rt, bare);
		CHECK_EQ(with_rt[0], 0x00); // RadioTap revision byte
		CHECK_EQ(ensure_radiotap(with_rt), with_rt);
	}

	TEST_CASE("invalid frame type (FC type=3) throws") {
		CHECK_THROWS(ensure_radiotap({ 0xFF, 0xFF, 0xFF, 0xFF }));
	}
}
