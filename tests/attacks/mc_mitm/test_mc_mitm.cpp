#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <pcap/pcap.h>
#include <vector>
#include "attacks/mc_mitm/mc_mitm.h"
#include "net_parser/dot11/mgmt.h"
#include "net_parser/radiotap_defs.h"
#include "pcap_helper.h"

using namespace std;
using namespace wpa3_tester;

static bool auth_addrs(const frame_raw_t &raw, MacAddr &addr1, MacAddr &addr2) {
	if(raw.size() < radiotap::RT_HDR_SIZE || raw[0] != radiotap::VERSION) return false;
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	if(rt_len < radiotap::RT_HDR_SIZE || rt_len > raw.size()) return false;
	if(raw.size() < rt_len + sizeof(dot11::MgmtHdr) + dot11::AUTH_FIXED_SIZE) return false;
	const auto *mgmt = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
	if(mgmt->type() != dot11::TYPE_MGMT || mgmt->subtype() != dot11::MGMT_AUTH) return false;
	addr1 = mgmt->addr1;
	addr2 = mgmt->addr2;
	return true;
}

TEST_CASE("MonitorSocket receives all auth frames from pcap") {
	const string pcap_path = "./test_data/rogue_client_capture.pcapng";

	const MacAddr ap_mac("78:98:e8:55:3e:8d");
	const MacAddr client_mac("24:ec:99:bf:c7:cf");

	int expected_ap_to_client = 0;
	int expected_client_to_ap = 0;

	const auto frames = test_helpers::read_all_frames(pcap_path);
	for(const auto &raw: frames) {
		MacAddr addr1, addr2;
		if(!auth_addrs(raw, addr1, addr2)) continue;
		if(addr2 == ap_mac && addr1 == client_mac) expected_ap_to_client++;
		else if(addr2 == client_mac && addr1 == ap_mac) expected_client_to_ap++;
	}

	REQUIRE_GT(expected_ap_to_client, 0);
	REQUIRE_GT(expected_client_to_ap, 0);

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *handle = pcap_open_offline(pcap_path.c_str(), errbuf);
	REQUIRE_NE(handle, nullptr);

	int got_ap_to_client = 0;
	int got_client_to_ap = 0;

	pcap_pkthdr *header;
	const u_char *frame;
	while(pcap_next_ex(handle, &header, &frame) == 1) {
		frame_raw_t raw(frame, frame + header->caplen);
		MacAddr addr1, addr2;
		if(!auth_addrs(raw, addr1, addr2)) continue;
		if(addr2 == ap_mac && addr1 == client_mac) got_ap_to_client++;
		else if(addr2 == client_mac && addr1 == ap_mac) got_client_to_ap++;
	}

	pcap_close(handle);
	CHECK_EQ(got_ap_to_client, expected_ap_to_client);
	CHECK_EQ(got_client_to_ap, expected_client_to_ap);
}
