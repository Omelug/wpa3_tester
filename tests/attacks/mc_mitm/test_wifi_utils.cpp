#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <algorithm>
#include <doctest.h>
#include <vector>
#include "net_parser/dot11/dot11_defs.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "net_parser/mac_addr.h"
#include "net_parser/radiotap_defs.h"
#include "pcap_helper.h"
using namespace std;
using namespace wpa3_tester;
static frame_raw_t make_raw_beacon(const MacAddr &bssid, uint8_t ds_channel) {
	frame_raw_t raw(sizeof(dot11::MgmtHdr) + dot11::BEACON_FIXED, 0);
	raw[0] = dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_BEACON);
	ranges::copy(bssid.bytes, raw.begin() + offsetof(dot11::MgmtHdr, addr2));
	ranges::copy(bssid.bytes, raw.begin() + offsetof(dot11::MgmtHdr, addr3));
	// beacon interval = 100 at offset sizeof(MgmtHdr)+8 (after timestamp)
	raw[sizeof(dot11::MgmtHdr) + 8] = 100;
	dot11::push_ie(raw, dot11::IE_SSID, span<const uint8_t>(reinterpret_cast<const uint8_t *>("TestNet"), 7));
	uint8_t ds = ds_channel;
	dot11::push_ie(raw, dot11::IE_DS_PARAM_SET, span<const uint8_t>(&ds, 1));
	// TIM IE: minimal (4 bytes)
	const uint8_t tim_data[] = { 0, 1, 0, 0 };
	dot11::push_ie(raw, dot11::IE_TIM, span<const uint8_t>(tim_data, 4));
	return raw;
}
TEST_CASE("beacon_to_probe_resp") {
	const MacAddr bssid("aa:bb:cc:dd:ee:ff");
	const frame_raw_t beacon = make_raw_beacon(bssid, 6);
	Channel ch{ 11, WifiBand::BAND_2_4_or_5, nullopt };
	const frame_raw_t probe = beacon_to_probe_resp(beacon, ch);
	REQUIRE_FALSE(probe.empty());
	// FC subtype = ProbeResp
	CHECK_EQ(probe[0], dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_PROBE_RESP));
	// addr1 = broadcast (no radiotap prefix, so direct MgmtHdr offsets)
	const MacAddr addr1_out(probe.data() + offsetof(dot11::MgmtHdr, addr1));
	CHECK_EQ(addr1_out, MacAddr::broadcast());
	const MacAddr addr2_out(probe.data() + offsetof(dot11::MgmtHdr, addr2));
	CHECK_EQ(addr2_out, bssid);
	// DS_SET channel patched to rogue channel
	const uint8_t *ies = probe.data() + sizeof(dot11::MgmtHdr) + dot11::BEACON_FIXED;
	const size_t ies_len = probe.size() - sizeof(dot11::MgmtHdr) - dot11::BEACON_FIXED;
	const auto ds_data = dot11::find_ie(ies, ies_len, dot11::IE_DS_PARAM_SET);
	REQUIRE_FALSE(ds_data.empty());
	CHECK_EQ(ds_data[0], 11);
	// TIM IE removed
	CHECK(dot11::find_ie(ies, ies_len, dot11::IE_TIM).empty());
	// SSID still present
	CHECK_FALSE(dot11::find_ie(ies, ies_len, dot11::IE_SSID).empty());
}
// ------ get_addrs
static constexpr auto PCAP_BEACON = "test_data/wifi_util/beacon.pcapng";
static MacAddr BEACON_ADDR1 = MacAddr::broadcast(); // always broadcast
static MacAddr BEACON_ADDR2 = "24:ec:99:bf:b0:a1"; // AP BSSID from your capture
static constexpr auto PCAP_DATA_QOS = "test_data/wifi_util/data_qos.pcapng";
static MacAddr DATA_ADDR1 = "78:98:e8:55:3e:8d"; // receiver MAC
static MacAddr DATA_ADDR2 = "24:ec:99:bf:e0:cd"; // transmitter MAC
static constexpr auto PCAP_CTRL_ACTION_PROTECTED = "test_data/wifi_util/action_protected.pcapng";
static MacAddr ACTION_ADDR1 = "78:98:e8:55:3e:8d"; // receiver MAC (in raw bytes)
static MacAddr ACTION_ADDR2 = "24:ec:99:bf:e0:cd"; // transmitter MAC (in raw bytes)
TEST_SUITE("get_addrs") {
	TEST_CASE("management frame: addr2 from raw MgmtHdr") {
		auto raw = test_helpers::load_frame(PCAP_BEACON).second;
		const auto [addr1, addr2] = get_addrs(raw);
		CHECK_EQ(addr1, BEACON_ADDR1);
		CHECK_EQ(addr2, BEACON_ADDR2);
	}
	TEST_CASE("data frame: addr2 from raw MgmtHdr") {
		auto raw = test_helpers::load_frame(PCAP_DATA_QOS).second;
		const auto [addr1, addr2] = get_addrs(raw);
		CHECK_EQ(addr1, DATA_ADDR1);
		CHECK_EQ(addr2, DATA_ADDR2);
	}
	TEST_CASE("action protected frame: addr2 from raw MgmtHdr") {
		auto raw = test_helpers::load_frame(PCAP_CTRL_ACTION_PROTECTED).second;
		const auto addrs = get_addrs(raw);
		CHECK_EQ(addrs.addr1, ACTION_ADDR1);
		CHECK_EQ(addrs.addr2, ACTION_ADDR2);
	}
	TEST_CASE("empty raw returns zero addresses") {
		const auto addrs = get_addrs({});
		CHECK_EQ(addrs.addr1, MacAddr());
		CHECK_EQ(addrs.addr2, MacAddr());
	}
}
// --- get_eapol_msg_num
static constexpr auto PCAP_EAPOL_M1 = "test_data/wifi_util/eapol_m1.pcapng";
static constexpr auto PCAP_EAPOL_M2 = "test_data/wifi_util/eapol_m2.pcapng";
static constexpr auto PCAP_EAPOL_M3 = "test_data/wifi_util/eapol_m3.pcapng";
static constexpr auto PCAP_EAPOL_M4 = "test_data/wifi_util/eapol_m4.pcapng";
TEST_SUITE("get_eapol_msg_num") {
	TEST_CASE("M1: key_ack=1 key_mic=0 install=0 secure=0") {
		auto raw = test_helpers::load_frame(PCAP_EAPOL_M1).second;
		REQUIRE(is_eapol(raw));
		CHECK_EQ(get_eapol_msg_num(raw), EapolMsg::Msg1);
	}
	TEST_CASE("M2: key_mic=1 key_ack=0 install=0 secure=0") {
		auto raw = test_helpers::load_frame(PCAP_EAPOL_M2).second;
		REQUIRE(is_eapol(raw));
		CHECK_EQ(get_eapol_msg_num(raw), EapolMsg::Msg2);
	}
	TEST_CASE("M3: key_mic=1 key_ack=1 install=1 secure=1") {
		auto raw = test_helpers::load_frame(PCAP_EAPOL_M3).second;
		REQUIRE(is_eapol(raw));
		CHECK_EQ(get_eapol_msg_num(raw), EapolMsg::Msg3);
	}
	TEST_CASE("M4: key_mic=1 key_ack=0 install=0 secure=1") {
		auto raw = test_helpers::load_frame(PCAP_EAPOL_M4).second;
		REQUIRE(is_eapol(raw));
		CHECK_EQ(get_eapol_msg_num(raw), EapolMsg::Msg4);
	}
	TEST_CASE("non-EAPOL frame returns Unknown") {
		auto raw = test_helpers::load_frame(PCAP_BEACON).second;
		CHECK_EQ(get_eapol_msg_num(raw), EapolMsg::Unknown);
	}
	TEST_CASE("bytes with no EAPOL ethertype returns Unknown") {
		const frame_raw_t not_eapol(32, 0xAB);
		CHECK_EQ(get_eapol_msg_num(not_eapol), EapolMsg::Unknown);
	}
}
// -----------------
// Helpers for raw 802.11 frame construction (no radiotap)
static constexpr size_t ASSOC_REQ_FIXED  = dot11::ASSOC_REQ_FIXED;
static constexpr size_t ASSOC_RESP_FIXED = dot11::ASSOC_RESP_FIXED;
static frame_raw_t mgmt_frame_with_ies(uint8_t subtype, size_t fixed_size, const frame_raw_t &ies) {
	frame_raw_t f(sizeof(dot11::MgmtHdr) + fixed_size + ies.size(), 0);
	f[0] = static_cast<uint8_t>(subtype << dot11::FC_SUBTYPE_SHIFT);
	std::copy(ies.begin(), ies.end(), f.begin() + static_cast<ptrdiff_t>(sizeof(dot11::MgmtHdr) + fixed_size));
	return f;
}
// Minimal RSN IE: version(2)+group(4)+pw_count=0+akm_count=0+caps(2)+pmkid_count+pmkids filled 0xBB
static frame_raw_t rsn_ie_with_pmkids(uint16_t pmkid_count) {
	using namespace dot11;
	const size_t data_len = RSN_VERSION_SIZE + RSN_GROUP_SIZE
	    + RSN_COUNT_SIZE + RSN_COUNT_SIZE + RSN_CAPS_SIZE
	    + RSN_COUNT_SIZE + pmkid_count * RSN_PMKID_SIZE;
	frame_raw_t ie(IE_HDR_SIZE + data_len, 0);
	ie[0] = IE_RSN;
	ie[1] = static_cast<uint8_t>(data_len);
	ie[2] = 0x01; // RSN version = 1
	constexpr size_t pmkid_off = IE_HDR_SIZE + RSN_VERSION_SIZE + RSN_GROUP_SIZE
	    + RSN_COUNT_SIZE + RSN_COUNT_SIZE + RSN_CAPS_SIZE;
	ie[pmkid_off]     = static_cast<uint8_t>(pmkid_count & 0xFF);
	ie[pmkid_off + 1] = static_cast<uint8_t>(pmkid_count >> 8);
	std::fill(ie.begin() + (pmkid_off + RSN_COUNT_SIZE), ie.end(), uint8_t{0xBB});
	return ie;
}
// -----------------
TEST_SUITE("strip_pmkid_from_rsn_ie") {
	TEST_CASE("strips PMKID when present") {
		const auto ie = rsn_ie_with_pmkids(1);
		auto frame = mgmt_frame_with_ies(dot11::MGMT_ASSOC_REQ, ASSOC_REQ_FIXED, ie);
		const size_t original_size = frame.size();
		strip_pmkid_from_rsn_ie(frame);
		CHECK_EQ(frame.size(), original_size - dot11::RSN_PMKID_SIZE);
		// PMKID count field zeroed
		constexpr size_t pmkid_count_off = sizeof(dot11::MgmtHdr) + ASSOC_REQ_FIXED
		    + dot11::IE_HDR_SIZE + dot11::RSN_VERSION_SIZE + dot11::RSN_GROUP_SIZE
		    + dot11::RSN_COUNT_SIZE + dot11::RSN_COUNT_SIZE + dot11::RSN_CAPS_SIZE;
		CHECK_EQ(frame[pmkid_count_off],     0);
		CHECK_EQ(frame[pmkid_count_off + 1], 0);
	}
	TEST_CASE("no-op when PMKID count is zero") {
		const auto ie = rsn_ie_with_pmkids(0);
		auto frame = mgmt_frame_with_ies(dot11::MGMT_ASSOC_REQ, ASSOC_REQ_FIXED, ie);
		const auto original = frame;
		strip_pmkid_from_rsn_ie(frame);
		CHECK_EQ(frame, original);
	}
	TEST_CASE("no-op when RSN IE absent") {
		auto frame = mgmt_frame_with_ies(dot11::MGMT_ASSOC_REQ, ASSOC_REQ_FIXED, {});
		const auto original = frame;
		strip_pmkid_from_rsn_ie(frame);
		CHECK_EQ(frame, original);
	}
}
TEST_SUITE("patch_ht_operation_in_frame") {
	TEST_CASE("patches primary channel byte") {
		frame_raw_t ht_ie(dot11::IE_HDR_SIZE + 22, 0); // HT Operation IE is 22 bytes of data
		ht_ie[0] = dot11::IE_HT_OPERATION;
		ht_ie[1] = 22;
		ht_ie[2] = 6; // current primary channel
		auto frame = mgmt_frame_with_ies(dot11::MGMT_ASSOC_RESP, ASSOC_RESP_FIXED, ht_ie);
		patch_ht_operation_in_frame(frame, 11);
		constexpr size_t ch_off = sizeof(dot11::MgmtHdr) + ASSOC_RESP_FIXED + dot11::IE_HDR_SIZE;
		CHECK_EQ(frame[ch_off], 11);
	}
	TEST_CASE("no-op when HT Operation IE absent") {
		auto frame = mgmt_frame_with_ies(dot11::MGMT_ASSOC_RESP, ASSOC_RESP_FIXED, {});
		const auto original = frame;
		patch_ht_operation_in_frame(frame, 11);
		CHECK_EQ(frame, original);
	}
}