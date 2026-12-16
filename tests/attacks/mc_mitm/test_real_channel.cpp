#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include "net_parser/dot11/data.h"
#include "net_parser/dot11/dot11_defs.h"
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
// real channel EAPOL: addr1=STA(dst), addr2=AP(src) - fixture sta=addr1, ap=addr2
unique_ptr<McMitmTestable> make_real_eapol_fixture(const char *pcap_path, MacAddr &out_a1, MacAddr &out_a2) {
	const auto raw = test_helpers::read_pcap_file(pcap_path);
	const auto addrs = get_addrs(raw);
	out_a1 = addrs.addr1; // STA (destination)
	out_a2 = addrs.addr2; // AP  (source)
	auto rsta = ActorPtr(make_shared<Actor_Config_internal>());
	auto rap = ActorPtr(make_shared<Actor_Config_internal>());
	auto sta = ActorPtr(make_shared<Actor_Config_internal>());
	auto ap = ActorPtr(make_shared<Actor_Config_internal>());
	rsta->set(SK::iface, "wlan1");
	rsta->set(SK::channel, std::to_string(random_channel_2_4()));
	rsta->set(BK::GHz2_4, true);
	rap->set(SK::iface, "wlan2");
	rap->set(SK::channel, std::to_string(random_channel_2_4()));
	rap->set(BK::GHz2_4, true);
	sta->set(SK::mac, addrs.addr1.to_string()); // STA = dst
	ap->set(SK::mac, addrs.addr2.to_string());	// AP  = src
	ap->set(SK::ssid, string("test"));
	return make_unique<McMitmTestable>(rsta, rap, sta, ap);
}
}
TEST_SUITE("handle_auth_from_client_real") {
	TEST_CASE("addr1 == AP_MAC, Auth from unknown MAC -> CONTINUE") {
		auto m = make_fixture();
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr("de:ad:be:ef:00:01"), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_REQ));
		CHECK_EQ(m->handle_auth_from_client_real(MacAddr(AP_MAC), auth), CONTINUE);
		CHECK_EQ(m->real_send_count, 0);
	}
	TEST_CASE("addr1 != AP_MAC -> CONTINUE, no send") {
		auto m = make_fixture();
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_REQ));
		CHECK_EQ(m->handle_auth_from_client_real(MacAddr("00:00:00:00:00:01"), auth), CONTINUE);
		CHECK_EQ(m->real_send_count, 0);
	}
	TEST_CASE("addr1 == AP_MAC, Auth from our client -> STOP, CSA beacons sent, state=Sent_to_rogue") {
		auto m = make_fixture();
		m->beacon = make_test_beacon("test");
		m->init_csa_frames(); // populate csa_frames before handler uses them
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(AP_MAC), MacAddr(CLIENT_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_REQ));
		CHECK_EQ(m->handle_auth_from_client_real(MacAddr(AP_MAC), auth), STOP);
		CHECK_GT(m->real_send_count, 0); // at least one CSA beacon injected
		CHECK_GT(m-, client_state.is_state(ClientState::Sent_to_rogue));
	}
}
TEST_SUITE("handle_eapol_real") {
	TEST_CASE("addr1 != STA MAC -> CONTINUE") {
		auto m = make_fixture();
		CHECK_EQ(m->handle_eapol_real(MacAddr("00:00:00:00:00:01"), MacAddr(AP_MAC), {}), CONTINUE);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("addr2 != AP MAC -> CONTINUE") {
		auto m = make_fixture();
		CHECK_EQ(m->handle_eapol_real(MacAddr(CLIENT_MAC), MacAddr("00:00:00:00:00:02"), {}), CONTINUE);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("EAPOL M1 from pcap, correct addrs -> STOP, 1 rogue send") {
		MacAddr addr1, addr2;
		auto m = make_real_eapol_fixture("test_data/wifi_util/eapol_m1.pcapng", addr1, addr2);
		REQUIRE_NE(addr2, MacAddr());
		const auto raw = test_helpers::read_pcap_file("test_data/wifi_util/eapol_m1.pcapng");
		REQUIRE(is_eapol(raw));
		CHECK_EQ(m->handle_eapol_real(addr1, addr2, raw), STOP);
		CHECK_EQ(m->rogue_send_count, 1); // M1 forwarded to rogue
	}
}
TEST_SUITE("handle_from_ap_real") {
	TEST_CASE("Beacon -> no forward, no state change") {
		auto m = make_fixture();
		const auto beacon = ensure_radiotap(make_test_beacon("test"));
		m->handle_rx_real_chan(beacon);
		CHECK_EQ(m->rogue_send_count, 0);
		CHECK_GT(m-, client_state.is_state(ClientState::GotMitm)); // unchanged
	}
	TEST_CASE("Auth seq=2 to client -> dropped (not forwarded)") {
		auto m = make_fixture();
		const auto auth = ensure_radiotap(dot11::make_auth(
			MacAddr(CLIENT_MAC), MacAddr(AP_MAC), MacAddr(AP_MAC),
			dot11::AUTH_ALG_OPEN, dot11::AUTH_SEQ_RESP));
		m->handle_from_ap_real(MacAddr(CLIENT_MAC), auth);
		CHECK_EQ(m->rogue_send_count, 0);
	}
	TEST_CASE("Data frame to client -> forwarded to rogue") {
		auto m = make_fixture();
		const auto data = ensure_radiotap(dot11::make_data_frame(
			MacAddr(CLIENT_MAC), MacAddr(AP_MAC), MacAddr(AP_MAC), 0));
		m->handle_from_ap_real(MacAddr(CLIENT_MAC), data);
		CHECK_EQ(m->rogue_send_count, 1);
	}
}
}
