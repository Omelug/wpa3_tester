#include "scan/active/scan_AP.h"

#include <future>
#include "attacks/DoS_hard/cookie_guzzler/cookie_guzzler.h"
#include "attacks/components/sniffer_helper.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "config/Actor_Config/Actor_Config_external.h"
#include "config/RunStatus.h"
#include "net_parser/dot11_defs.h"
#include "net_parser/radiotap_defs.h"
#include "scan/active/scan_active.h"
#include "system/netlink_guards.h"

namespace wpa3_tester::scan {

using namespace std;
using namespace filesystem;
using namespace Tins;
using namespace chrono;

void ScanAP::print_AKMs(stringstream &ss, const RSNInformation::akm_type &akms) {
	ss << "AKM Suites: ";
	for(auto &akm: akms) {
		print_AKM(ss, akm);
		ss << " ";
	}
}

void ScanAP::print_AKM(stringstream &ss, const RSNInformation::AKMSuites akm) {
	const auto full = static_cast<dot11::Akm>(uint32_t{0x000FAC00} | static_cast<uint8_t>(akm));
	const auto name = dot11::to_string(full);
	ss << (name.empty() ? format("UNKNOWN(0x{:08x})", static_cast<uint32_t>(full)) : string(name));
}

void print_capabilities(stringstream &ss, const uint16_t caps) {
	const auto flags = parse_rsn_caps(caps);

	ss << "--- RSN Capabilities ---\n";
	ss << "MFP: " << (flags.mfp_required ? "REQUIRED" : (flags.mfp_capable ? "Capable" : "No")) << "\n";
	ss << "OCV: " << flags.ocvc << "\n";
}

string ScanAP::to_str() const {
	stringstream ss;
	ss << "SSID: " << ssid << "\n";

	if(rsn.has_value()) {
		print_capabilities(ss, rsn->capabilities());
		print_AKMs(ss, rsn->akm_cyphers());
		ss << "\n";
	}

	ss << "Stations: " << stations.size() << "\n";
	for(const auto &station: stations) { ss << "  [STATION] " << station.to_string() << "\n"; }
	return ss.str();
}

bool ScanAP::is_enterprise() const {
	if(!rsn) return false;
	for(const auto &s : rsn->akm_cyphers()) {
		const auto akm = static_cast<dot11::Akm>(uint32_t{0x000FAC00} | static_cast<uint8_t>(s));
		switch(akm) {
		case dot11::Akm::EAP:
		case dot11::Akm::EAP_FT:
		case dot11::Akm::EAP_SHA256:
		case dot11::Akm::EAP_SUITE_B_128:
		case dot11::Akm::EAP_SUITE_B_192:
		case dot11::Akm::EAP_FT_SHA384:
			return true;
		default: break;
		}
	}
	return false;
}

string ScanAP::mfp_str() const {
	if(!rsn) return "?";
	const uint16_t caps = rsn->capabilities();
	if(caps & dot11::RSN_CAPS_MFP_REQUIRED) return "REQUIRED";
	if(caps & dot11::RSN_CAPS_MFP_CAPABLE)  return "Capable";
	return "No";
}

vector<string> ScanAP::akm_strings() const {
	if(!rsn) return {};
	vector<string> result;
	result.reserve(rsn->akm_cyphers().size());
	for(const auto &a : rsn->akm_cyphers()) {
		stringstream ss;
		print_AKM(ss, a);
		result.push_back(ss.str());
	}
	return result;
}

void ScanAP::load(const unique_ptr<Dot11Beacon> &beacon_to_load) {
	ssid = beacon_to_load->ssid();
	bssid = from_tins(beacon_to_load->addr2());
	this->beacon = *beacon_to_load->clone();
	rsn = beacon_to_load->rsn_information();
}

optional<unique_ptr<Dot11Beacon>> handle_beacon(
	PDU &pdu, const MacAddr &ap_mac, const optional<path> &beacon_pcap) {
	const auto *beacon = pdu.find_pdu<Dot11Beacon>();
	if(!beacon) return nullopt;

	try {
		if(ap_mac != from_tins(beacon->addr2())) return nullopt;
	} catch(...) { return nullopt; }
	if(beacon_pcap) PacketWriter(beacon_pcap->string(), DataLinkType<RadioTap>()).write(pdu);

	return unique_ptr<Dot11Beacon>(beacon->clone());
}

unique_ptr<Dot11Beacon> RSN_scan(const string &interface, const int timeout_sec, const MacAddr &ap_mac,
	const optional<path> &beacon_pcap, const optional<string> &netns) {
	const string filter =
		"(type mgt subtype beacon or type mgt subtype probe-resp) and ether addr2 " + ap_mac.to_string();

	netlink_helper::NetNSContext ns_guard(netns);
	auto result = components::poll_sniffer_pdu<unique_ptr<Dot11Beacon>>(
		[&](PDU &pdu) { return handle_beacon(pdu, ap_mac, beacon_pcap); }, interface, filter, seconds(timeout_sec));

	if(auto *val = get_if<unique_ptr<Dot11Beacon>>(&result)) return std::move(*val);
	return nullptr;
}

void fill_actor_caps_from_beacon(const frame_raw_t &frame, Actor_Config_external &cfg) {
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len) return;
	if(frame.size() < rt_len + sizeof(dot11::MgmtHdr)) return;
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(frame.data() + rt_len);
	if(hdr->type() != dot11::TYPE_MGMT ||
	   (hdr->subtype() != dot11::MGMT_BEACON && hdr->subtype() != dot11::MGMT_PROBE_RESP)) return;

	const int8_t  signal = radiotap::get_signal(frame, rt_len);
	const uint16_t freq  = radiotap::get_channel_freq(frame, rt_len);

	cfg.set(SK::mac, MacAddr(hdr->addr2));

	const uint8_t *body     = frame.data() + rt_len + sizeof(dot11::MgmtHdr);
	const size_t   body_len = frame.size() - rt_len - sizeof(dot11::MgmtHdr);
	if(body_len < dot11::BEACON_FIXED) return;

	const uint8_t *ies     = body + dot11::BEACON_FIXED;
	const size_t   ies_len = body_len - dot11::BEACON_FIXED;

	const auto ssid_ie = dot11::find_ie(ies, ies_len, dot11::IE_SSID);
	if(!ssid_ie.empty()) cfg.set(SK::ssid, string(reinterpret_cast<const char *>(ssid_ie.data()), ssid_ie.size()));

	fill_caps_from_ies(ies, ies_len, signal, freq, cfg);

	if(!cfg[SK::channel].has_value()) {
		const auto ds = dot11::find_ie(ies, ies_len, dot11::IE_DS_PARAM_SET);
		if(!ds.empty()) cfg.set(SK::channel, to_string(ds[0]));
	}

	set_role_flags(cfg, true);
}

Actor_Config_external scan_ap_actor(const string &iface, const string &bssid, const int timeout_sec) {
	Actor_Config_external cfg;
	cfg.set(SK::mac, bssid);

	const string filter = "(type mgt subtype beacon or type mgt subtype probe-resp) and ether addr2 " + bssid;
	components::poll_sniffer<monostate>(nullptr, seconds(timeout_sec),
		[&](const frame_raw_t &frame) -> optional<monostate> {
			fill_actor_caps_from_beacon(frame, cfg);
			return monostate{};
		},
		iface, filter);

	log(LogLevel::INFO, "scan_ap_actor {}: {}", bssid, cfg.to_str());
	return cfg;
}
}