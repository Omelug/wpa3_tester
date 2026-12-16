#include "scan/active/scan_AP.h"
#include <format>
#include <pcap/pcap.h>
#include <sstream>
#include <sys/time.h>
#include "net_parser/dot11/dot11_defs.h"
#include "attacks/components/sniffer_helper.h"
#include "config/Actor_Config/Actor_Config_external.h"
#include "logger/log_util.h"
#include "net_parser/radiotap_defs.h"
#include "scan/active/scan_active.h"
#include "system/netlink_guards.h"
namespace wpa3_tester::scan {
using namespace std;
using namespace filesystem;
using namespace chrono;
static optional<RsnInfo> parse_rsn_ie(const uint8_t *ies, const size_t ies_len) {
	const auto rsn_data = dot11::find_ie(ies, ies_len, dot11::IE_RSN);
	if(rsn_data.empty()) return nullopt;
	RsnInfo info{};
	size_t off = dot11::RSN_VERSION_SIZE + dot11::RSN_GROUP_SIZE;
	if(off + dot11::RSN_COUNT_SIZE <= rsn_data.size()) {
		const auto pw_n = static_cast<uint16_t>(rsn_data[off] | (uint16_t{rsn_data[off + 1]} << 8));
		off += dot11::RSN_COUNT_SIZE + pw_n * dot11::RSN_SUITE_SIZE;
	}
	if(off + dot11::RSN_COUNT_SIZE <= rsn_data.size()) {
		const auto akm_n = static_cast<uint16_t>(rsn_data[off] | (uint16_t{rsn_data[off + 1]} << 8));
		off += dot11::RSN_COUNT_SIZE;
		for(uint16_t i = 0; i < akm_n && off + sizeof(dot11::Akm) <= rsn_data.size(); ++i, off += sizeof(dot11::Akm)) {
			info.akms.push_back(static_cast<dot11::Akm>(
				(uint32_t{rsn_data[off]} << 24) | (uint32_t{rsn_data[off + 1]} << 16) |
				(uint32_t{rsn_data[off + 2]} << 8) | rsn_data[off + 3]));
		}
	}
	if(off + dot11::RSN_CAPS_SIZE <= rsn_data.size())
		info.caps = static_cast<uint16_t>(rsn_data[off] | (uint16_t{rsn_data[off + 1]} << 8));
	return info;
}
void ScanAP::load(const frame_raw_t &raw) {
	beacon_raw = raw;
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	if(raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return;
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
	bssid = MacAddr(hdr->addr2);
	const uint8_t *body = raw.data() + rt_len + sizeof(dot11::MgmtHdr);
	const size_t body_len = raw.size() - rt_len - sizeof(dot11::MgmtHdr);
	if(body_len < dot11::BEACON_FIXED) return;
	const uint8_t *ies = body + dot11::BEACON_FIXED;
	const size_t ies_len = body_len - dot11::BEACON_FIXED;
	const auto ssid_ie = dot11::find_ie(ies, ies_len, dot11::IE_SSID);
	if(!ssid_ie.empty()) ssid = string(reinterpret_cast<const char *>(ssid_ie.data()), ssid_ie.size());
	rsn = parse_rsn_ie(ies, ies_len);
}
static string akm_name(const dot11::Akm akm) {
	const auto name = dot11::to_string(akm);
	return name.empty() ? format("UNKNOWN(0x{:08x})", static_cast<uint32_t>(akm)) : string(name);
}
string ScanAP::to_str() const {
	stringstream ss;
	ss << "SSID: " << ssid << "\n";
	if(rsn) {
		const auto flags = parse_rsn_caps(rsn->caps);
		ss << "--- RSN Capabilities ---\n";
		ss << "MFP: " << (flags.mfp_required ? "REQUIRED" : flags.mfp_capable ? "Capable" : "No") << "\n";
		ss << "OCV: " << flags.ocvc << "\n";
		ss << "AKM Suites: ";
		for(const auto akm : rsn->akms) ss << akm_name(akm) << " ";
		ss << "\n";
	}
	ss << "Stations: " << stations.size() << "\n";
	for(const auto &s : stations) ss << "  [STATION] " << s.to_string() << "\n";
	return ss.str();
}
bool ScanAP::is_enterprise() const {
	if(!rsn) return false;
	for(const auto akm : rsn->akms) {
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
	if(rsn->caps & dot11::RSN_CAPS_MFP_REQUIRED) return "REQUIRED";
	if(rsn->caps & dot11::RSN_CAPS_MFP_CAPABLE)  return "Capable";
	return "No";
}
vector<string> ScanAP::akm_strings() const {
	if(!rsn) return {};
	vector<string> result;
	result.reserve(rsn->akms.size());
	for(const auto akm : rsn->akms) result.push_back(akm_name(akm));
	return result;
}
optional<frame_raw_t> handle_beacon(
	const frame_raw_t &raw, const MacAddr &ap_mac,
	const optional<path> &beacon_pcap) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	if(raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return nullopt;
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
	if(hdr->type() != dot11::TYPE_MGMT) return nullopt;
	if(hdr->subtype() != dot11::MGMT_BEACON && hdr->subtype() != dot11::MGMT_PROBE_RESP) return nullopt;
	if(MacAddr(hdr->addr2) != ap_mac) return nullopt;
	if(beacon_pcap) {
		if(pcap_t *pd = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535)) { //FIXME hardcoded
			if(pcap_dumper_t *dp = pcap_dump_open(pd, beacon_pcap->c_str())) {
				timeval ts{};
				gettimeofday(&ts, nullptr);
				const pcap_pkthdr ph{ ts, static_cast<bpf_u_int32>(raw.size()), static_cast<bpf_u_int32>(raw.size()) };
				pcap_dump(reinterpret_cast<u_char *>(dp), &ph, raw.data());
				pcap_dump_close(dp);
			}
			pcap_close(pd);
		}
	}
	return raw;
}
frame_raw_t RSN_scan(const string &interface, const int timeout_sec, const MacAddr &ap_mac,
	const optional<path> &beacon_pcap, const optional<string> &netns) {
	const string filter =
		"(type mgt subtype beacon or type mgt subtype probe-resp) and ether addr2 " + ap_mac.to_string();
	netlink_helper::NetNSContext ns_guard(netns);
	auto result = components::poll_sniffer<frame_raw_t>(nullptr, seconds(timeout_sec),
		[&](const frame_raw_t &raw) -> optional<frame_raw_t> { return handle_beacon(raw, ap_mac, beacon_pcap); },
		interface, filter);
	if(auto *val = get_if<frame_raw_t>(&result)) return std::move(*val);
	return {};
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
