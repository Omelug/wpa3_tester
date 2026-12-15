#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include "net_parser/dot11/ie.h"
#include "net_parser/dot11/mgmt.h"
#include "net_parser/radiotap_defs.h"
#include "attacks/mc_mitm/mc_mitm.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "config/Actor_Config/Actor_Config_internal.h"
#include "mitm_helpers.h"
#include "pcap_helper.h"
using namespace std;
using namespace wpa3_tester;
namespace wpa3_tester {
namespace {
// create fixture with AP/client MACs taken directly from a pcap frame (for EAPOL tests)
// rogue channel: addr1=AP(dst), addr2=STA(src)
unique_ptr<McMitmTestable> make_rogue_eapol_fixture(const char *pcap_path, MacAddr &out_a1, MacAddr &out_a2) {
	const auto raw = test_helpers::read_pcap_file(pcap_path);
	const auto addrs = get_addrs(raw);
	out_a1 = addrs.addr1;
	out_a2 = addrs.addr2;
	auto r_sta = ActorPtr(make_shared<Actor_Config_internal>());
	auto r_ap = ActorPtr(make_shared<Actor_Config_internal>());
	auto sta = ActorPtr(make_shared<Actor_Config_internal>());
	auto ap = ActorPtr(make_shared<Actor_Config_internal>());
	r_sta->set(SK::iface, "wlan1");
	r_sta->set(SK::channel, std::to_string(random_channel_2_4()));
	r_sta->set(BK::GHz2_4, true);
	r_ap->set(SK::iface, "wlan2");
	r_ap->set(SK::channel, std::to_string(random_channel_2_4()));
	r_ap->set(BK::GHz2_4, true);
	sta->set(SK::mac, addrs.addr2.to_string()); // STA = src
	ap->set(SK::mac, addrs.addr1.to_string());	// AP  = dst
	ap->set(SK::ssid, string("test"));
	return make_unique<McMitmTestable>(r_sta, r_ap, sta, ap);
}
frame_raw_t make_probe_resp_raw() {
	frame_raw_t raw(sizeof(dot11::MgmtHdr) + sizeof(dot11::BeaconFixed), 0);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
	hdr->fc = {dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_PROBE_RESP), 0};
	hdr->addr1 = MacAddr::broadcast();
	hdr->addr2 = MacAddr(AP_MAC);
	hdr->addr3 = MacAddr(AP_MAC);
	return raw;
}
frame_raw_t make_probe_req_raw(const MacAddr &addr1, const MacAddr &addr2, const string &ssid) {
	frame_raw_t raw(sizeof(dot11::MgmtHdr), 0);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
	hdr->fc = {dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_PROBE_REQ), 0};
	hdr->addr1 = addr1;
	hdr->addr2 = addr2;
	hdr->addr3 = addr1;
	dot11::push_ie(raw, dot11::IE_SSID,
		span<const uint8_t>(reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size()));
	return raw;
}
}
TEST_SUITE("handle_probe") {
	TEST_CASE("ProbeRequest broadcast (wildcard) -> STOP, 1 rogue send, state=Finding") {
		auto m = make_fixture();
		m->probe_resp = make_probe_resp_raw();
		m->client_state.update_state(ClientState::Sent_to_rogue);
		const auto req = ensure_radiotap(make_probe_req_raw(MacAddr::broadcast(), MacAddr(CLIENT_MAC), ""));
		CHECK_EQ(m->handle_probe(MacAddr(CLIENT_MAC), req), STOP);
		CHECK_EQ(m->rogue_send_count, 1);
		CHECK_GT(m-, client_state.is_state(ClientState::Finding));
	}
	TEST_CASE("ProbeRequest addr1 = other AP MAC -> STOP, no send (filtered)") {
		auto m = make_fixture();
		m->probe_resp = make_probe_resp_raw();
		const auto req = ensure_radiotap(make_probe_req_raw(MacAddr("de:ad:be:ef:00:01"), MacAddr(CLIENT_MAC), ""));
		CHECK_EQ(m->handle_probe(MacAddr(CLIENT_MAC), req), STOP);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("ProbeRequest addr1 == AP_MAC -> STOP, 1 rogue send, state=Finding") {
		auto m = make_fixture();
		m->probe_resp = make_probe_resp_raw();
		m->client_state.update_state(ClientState::Sent_to_rogue);
		const auto req = ensure_radiotap(make_probe_req_raw(MacAddr(AP_MAC), MacAddr(CLIENT_MAC), "test_mc_mitm"));
		CHECK_EQ(m->handle_probe(MacAddr(CLIENT_MAC), req), STOP);
		CHECK_EQ(m->rogue_send_count, 1);
		CHECK_GT(m-, client_state.is_state(ClientState::Finding));
	}
	TEST_CASE("ProbeResponse -> STOP, no send") {
		auto m = make_fixture();
		const auto resp = ensure_radiotap(make_probe_resp_raw());
		CHECK_EQ(m->handle_probe(MacAddr(AP_MAC), resp), STOP);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("Beacon -> CONTINUE") {
		auto m = make_fixture();
		const auto beacon = ensure_radiotap(make_test_beacon("test"));
		CHECK_EQ(m->handle_probe(MacAddr(AP_MAC), beacon), CONTINUE);
	}
}
TEST_SUITE("handle_open_auth") {
	TEST_CASE("Auth seq=1 algo=0 -> STOP, rogue send, state=Authenticated") {
		auto m = make_fixture();
		m->client_state.update_state(ClientState::Sent_to_rogue);
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_REQ));
		CHECK_EQ(m->handle_open_auth(MacAddr(CLIENT_MAC), auth), STOP);
		CHECK_EQ(m->rogue_send_count, 1); // seq=2 reply to rogue
		CHECK_EQ(m->real_send_count, 0);  // not forwarded to real (rogue terminates auth itself)
		CHECK_GT(m-, client_state.is_state(ClientState::Authenticated));
	}
	TEST_CASE("Auth seq=2 -> CONTINUE, no send") {
		auto m = make_fixture();
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_RESP));
		CHECK_EQ(m->handle_open_auth(MacAddr(CLIENT_MAC), auth), CONTINUE);
		CHECK_EQ(m->rogue_send_count, 0);
		CHECK_EQ(m->real_send_count, 0);
	}
	TEST_CASE("Auth algo=1 (SAE) seq=1 -> CONTINUE, no send") {
		auto m = make_fixture();
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_SAE, dot11::AUTH_SEQ_REQ));
		CHECK_EQ(m->handle_open_auth(MacAddr(CLIENT_MAC), auth), CONTINUE);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("Non-auth frame -> CONTINUE") {
		auto m = make_fixture();
		const auto beacon = ensure_radiotap(make_test_beacon("test"));
		CHECK_EQ(m->handle_open_auth(MacAddr(CLIENT_MAC), beacon), CONTINUE);
	}
}
TEST_SUITE("handle_assoc_request") {
	TEST_CASE("AssocRequest -> STOP, 1 rogue send, state=Associated") {
		auto m = make_fixture();
		m->client_state.update_state(ClientState::Authenticated);
		const auto req = ensure_radiotap(dot11::make_assoc_req(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), "test_mc_mitm"));
		CHECK_EQ(m->handle_assoc_request(MacAddr(CLIENT_MAC), req), STOP);
		CHECK_EQ(m->rogue_send_count, 1);
		CHECK_GT(m-, client_state.is_state(ClientState::Associated));
	}
	TEST_CASE("ReAssocRequest -> STOP, 1 rogue send, state=Associated") {
		auto m = make_fixture();
		m->client_state.update_state(ClientState::Authenticated);
		frame_raw_t raw(sizeof(dot11::MgmtHdr) + dot11::REASSOC_REQ_FIXED, 0);
		auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
		hdr->fc = {dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_REASSOC_REQ), 0};
		hdr->addr1 = MacAddr(AP_MAC);
		hdr->addr2 = MacAddr(CLIENT_MAC);
		hdr->addr3 = MacAddr(AP_MAC);
		const auto req = ensure_radiotap(raw);
		CHECK_EQ(m->handle_assoc_request(MacAddr(CLIENT_MAC), req), STOP);
		CHECK_EQ(m->rogue_send_count, 1);
		CHECK_GT(m-, client_state.is_state(ClientState::Associated));
	}
	TEST_CASE("Beacon -> CONTINUE, no send") {
		auto m = make_fixture();
		const auto beacon = ensure_radiotap(make_test_beacon("test"));
		CHECK_EQ(m->handle_assoc_request(MacAddr(CLIENT_MAC), beacon), CONTINUE);
		CHECK_EQ(m->rogue_send_count, 0);
	}
}
TEST_SUITE("handle_eapol_rogue") {
	TEST_CASE("addr1 != AP_MAC -> CONTINUE") {
		auto m = make_fixture();
		CHECK_EQ(m->handle_eapol_rogue(MacAddr("00:00:00:00:00:01"), MacAddr(CLIENT_MAC), {}), CONTINUE);
		CHECK_EQ(m->real_send_count, 0);
	}
	TEST_CASE("addr2 != client MAC -> CONTINUE") {
		auto m = make_fixture();
		CHECK_EQ(m->handle_eapol_rogue(MacAddr(AP_MAC), MacAddr("00:00:00:00:00:02"), {}), CONTINUE);
		CHECK_EQ(m->real_send_count, 0);
	}
	TEST_CASE("correct addrs, non-EAPOL -> CONTINUE") {
		auto m = make_fixture();
		CHECK_EQ(m->handle_eapol_rogue(MacAddr(AP_MAC), MacAddr(CLIENT_MAC), {}), CONTINUE);
	}
	TEST_CASE("EAPOL M2 from pcap, correct addrs -> STOP, 1 real send") {
		MacAddr addr1, addr2;
		auto m = make_rogue_eapol_fixture("test_data/wifi_util/eapol_m2.pcapng", addr1, addr2);
		REQUIRE_NE(addr2, MacAddr());
		const auto raw = test_helpers::read_pcap_file("test_data/wifi_util/eapol_m2.pcapng");
		REQUIRE(is_eapol(raw));
		CHECK_EQ(m->handle_eapol_rogue(addr1, addr2, raw), STOP);
		CHECK_EQ(m->real_send_count, 1); // M2 forwarded to real
	}
	TEST_CASE("EAPOL M4 from pcap, state=Associated -> STOP, GotMitm") {
		MacAddr addr1, addr2;
		auto m = make_rogue_eapol_fixture("test_data/wifi_util/eapol_m4.pcapng", addr1, addr2);
		m->client_state.update_state(ClientState::Associated);
		REQUIRE_NE(addr2, MacAddr());
		const auto raw = test_helpers::read_pcap_file("test_data/wifi_util/eapol_m4.pcapng");
		REQUIRE(is_eapol(raw));
		CHECK_EQ(m->handle_eapol_rogue(addr1, addr2, raw), STOP);
		CHECK_EQ(m->real_send_count, 1); // M4 forwarded
		CHECK_GT(m-, client_state.is_state(ClientState::GotMitm));
	}
}
}
