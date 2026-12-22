#pragma once
#include <pcap/pcap.h>
#include <random>
#include <span>
#include "attacks/DoS_soft/channel_switch/channel_switch.h"
#include "attacks/mc_mitm/mc_mitm.h"
#include "config/Actor_Config/Actor_Config_internal.h"
#include "net_parser/dot11/ie.h"
#include "net_parser/dot11/mgmt.h"

namespace wpa3_tester {
// minimal McMitm fixture
constexpr auto AP_MAC = "11:22:33:44:55:66";
constexpr auto CLIENT_MAC = "aa:bb:cc:dd:ee:ff";

inline frame_raw_t make_test_beacon(const std::string &ssid = "test") {
	frame_raw_t raw(sizeof(dot11::MgmtHdr) + sizeof(dot11::BeaconFixed), 0);
	auto *hdr = reinterpret_cast<dot11::MgmtHdr *>(raw.data());
	hdr->fc = { dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_BEACON), 0 };
	hdr->addr1 = MacAddr::broadcast();
	hdr->addr2 = MacAddr(AP_MAC);
	hdr->addr3 = MacAddr(AP_MAC);
	dot11::push_ie(raw, dot11::IE_SSID, std::span(reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size()));
	return raw;
}

class McMitmTestable: public McMitm {
public:
	using McMitm::McMitm;
	mutable int real_send_count = 0;
	mutable int rogue_send_count = 0;
	mutable std::vector<frame_raw_t> real_sent_frames;
	mutable std::vector<frame_raw_t> rogue_sent_frames;
	std::string real_pcap_path = "/tmp/mc_mitm_.pcap";
	std::string rogue_pcap_path = "/tmp/mc_mitm_test_rogue.pcap";

	void init_csa_frames() {
		csa_frames = CSA_attack::get_CSA_frames(MacAddr(ap->get(SK::mac)),
			netconfig.real_channel,
			netconfig.rogue_channel,
			&beacon,
			MacAddr(sta->get(SK::mac)));
	}

	void send_to_real(const frame_raw_t &raw) const override {
		++real_send_count;
		real_sent_frames.push_back(raw);
		append_to_pcap(real_pcap_path);
	}

	void send_to_rogue(const frame_raw_t &raw) const override {
		++rogue_send_count;
		rogue_sent_frames.push_back(raw);
		append_to_pcap(rogue_pcap_path);
	}
private:
	// rewrites the entire file each time - guarantees no stale data across test cases
	void append_to_pcap(const std::string &path) const {
		// collect the right frame list for this path
		const auto &frames = (path == real_pcap_path) ? real_sent_frames : rogue_sent_frames;
		pcap_t *dead = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
		if(!dead) { return; }
		pcap_dumper_t *dumper = pcap_dump_open(dead, path.c_str()); // truncates if exists
		if(!dumper) {
			pcap_close(dead);
			return;
		}
		for(const auto &f: frames) {
			pcap_pkthdr hdr{};
			hdr.caplen = hdr.len = static_cast<uint32_t>(f.size());
			pcap_dump(reinterpret_cast<u_char *>(dumper), &hdr, f.data());
		}
		pcap_dump_close(dumper);
		pcap_close(dead);
	}
};

inline int random_channel_2_4() {
	static std::mt19937 rng{ std::random_device{}() };
	static std::uniform_int_distribution dist{ 1, 11 };
	return dist(rng);
}

inline std::unique_ptr<McMitmTestable> make_fixture() {
	auto r_sta_actor = ActorPtr(std::make_shared<Actor_Config_internal>());
	auto r_ap_actor = ActorPtr(std::make_shared<Actor_Config_internal>());
	auto sta_actor = ActorPtr(std::make_shared<Actor_Config_internal>());
	auto ap_actor = ActorPtr(std::make_shared<Actor_Config_internal>());
	r_sta_actor->set(SK::iface, "wlan1");
	r_sta_actor->set(SK::channel, std::to_string(random_channel_2_4()));
	r_sta_actor->set(BK::GHz2_4, true);
	r_ap_actor->set(SK::iface, "wlan2");
	r_ap_actor->set(SK::channel, std::to_string(random_channel_2_4()));
	r_ap_actor->set(BK::GHz2_4, true);
	r_ap_actor->set(SK::mac, std::string(AP_MAC));
	sta_actor->set(SK::mac, std::string(CLIENT_MAC));
	ap_actor->set(SK::mac, std::string(AP_MAC));
	ap_actor->set(SK::ssid, std::string("test_mc_mitm"));
	auto m = std::make_unique<McMitmTestable>(r_sta_actor, r_ap_actor, sta_actor, ap_actor);
	m->client_state.update_state(ClientState::GotMitm);
	m->beacon = make_test_beacon("test_mc_mitm");
	return m;
}
}
