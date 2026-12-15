#include <chrono>
#include <pcap/pcap.h>
#include <sys/poll.h>
#include <sys/time.h>
#include <variant>
#include "net_parser/dot11/dot11_defs.h"
#include "attacks/components/sniffer_helper.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "config/Actor_Config/Actor_Config_external.h"
#include "logger/log.h"
#include "net_parser/radiotap_defs.h"
#include "scan/active/scan_AP.h"
#include "scan/active/scan_active.h"
#include "system/hw_capabilities.h"
using namespace std;
using namespace chrono;
namespace wpa3_tester::scan{
// --------SCAN stations for AP --------------
namespace{
bool add_station(ScanAP &scan_ap, const MacAddr &mac, const char *via){
	if(!scan_ap.stations.emplace(mac).second) return false;
	log(LogLevel::DEBUG, "Station found via {}: {}", via, mac);
	return true;
}
}
bool parse_control_frame(const dot11::CtrlHdr *ctrl, ScanAP &scan_ap){
	// bug fix: original checked ManagementSubtypes::AUTH (==11) on a ctrl frame; correct enum is CTRL_RTS (==11)
	if(ctrl->fc.subtype() == dot11::CTRL_RTS){
		if(ctrl->addr1 == scan_ap.bssid) return add_station(scan_ap, ctrl->addr2, "RTS");
	}
	return false;
}
bool parse_data_frame(const dot11::MgmtHdr *data, ScanAP &scan_ap){
	const MacAddr &src = data->addr2;
	const MacAddr &dst = data->addr1;
	if(src == scan_ap.bssid || dst == scan_ap.bssid){
		const MacAddr &potential_sta = (src == scan_ap.bssid) ? dst : src;
		if(!potential_sta.is_broadcast() && potential_sta != scan_ap.bssid)
			return add_station(scan_ap, potential_sta, "data frame");
	}
	return false;
}
bool parse_mgmt_frame(const dot11::MgmtHdr *mgmt, ScanAP &scan_ap){
	if(mgmt->subtype() == dot11::MGMT_PROBE_REQ) return add_station(scan_ap, mgmt->addr2, "Probe Request");
	if(mgmt->subtype() == dot11::MGMT_ASSOC_REQ ||
		mgmt->subtype() == dot11::MGMT_AUTH) return add_station(scan_ap, mgmt->addr2, "Assoc Req/Auth");
	return false;
}
bool station_frame_parse(const frame_raw_t &frame, ScanAP &scan_ap){
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len) return false;
	if(frame.size() < rt_len + sizeof(dot11::CtrlHdr)) return false;
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(frame.data() + rt_len);
	if(hdr->type() == dot11::TYPE_CTRL)
		return parse_control_frame(reinterpret_cast<const dot11::CtrlHdr *>(hdr), scan_ap);
	if(frame.size() < rt_len + sizeof(dot11::MgmtHdr)) return false;
	if(hdr->type() == dot11::TYPE_MGMT) return parse_mgmt_frame(hdr, scan_ap);
	if(hdr->type() == dot11::TYPE_DATA) return parse_data_frame(hdr, scan_ap);
	return false;
}
void station_scan(ScanAP &scan_ap, const string &interface, const int timeout_sec, const filesystem::path &stations_pcap
){
	const string filter = "wlan addr1 " + scan_ap.bssid.to_string() + " or wlan addr2 " + scan_ap.bssid.to_string();
	pcap_t *dead = pcap_open_dead(DLT_IEEE802_11_RADIO, 2000);
	if(!dead) throw run_err("pcap_open_dead failed");
	const unique_ptr<pcap_t, void(*)(pcap_t*)> dead_guard(dead, pcap_close);
	pcap_dumper_t *dumper = pcap_dump_open(dead, stations_pcap.c_str());
	if(!dumper) throw run_err("pcap_dump_open failed: " + string(pcap_geterr(dead)));
	const unique_ptr<pcap_dumper_t, void(*)(pcap_dumper_t*)> dump_guard(dumper, pcap_dump_close);
	log(LogLevel::INFO, "Starting station scan for AP {} (timeout: {}s)", scan_ap.bssid, timeout_sec);
	components::poll_sniffer<monostate>(nullptr, seconds(timeout_sec),
		[&](const frame_raw_t &frame) -> optional<monostate>{
			station_frame_parse(frame, scan_ap);
			timeval tv{};
			gettimeofday(&tv, nullptr);
			pcap_pkthdr ph{};
			ph.ts = tv;
			ph.caplen = ph.len = static_cast<bpf_u_int32>(frame.size());
			pcap_dump(reinterpret_cast<u_char *>(dumper), &ph, frame.data());
			return nullopt;
		},
		interface, filter);
	log(LogLevel::INFO, "Station scan finished. Found {} stations.", scan_ap.stations.size());
}
void fill_actor_caps_from_assoc_req(const frame_raw_t &frame, Actor_Config_external &cfg){
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len) return;
	if(frame.size() < rt_len + sizeof(dot11::MgmtHdr)) return;
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(frame.data() + rt_len);
	if(hdr->type() != dot11::TYPE_MGMT ||
	   (hdr->subtype() != dot11::MGMT_ASSOC_REQ && hdr->subtype() != dot11::MGMT_REASSOC_REQ)) return;
	const int8_t  signal = radiotap::get_signal(frame, rt_len);
	const uint16_t freq  = radiotap::get_channel_freq(frame, rt_len);
	cfg.set(SK::mac, MacAddr(hdr->addr2));
	cfg.set(SK::permanent_mac, MacAddr(hdr->addr2));
	const uint8_t *body     = frame.data() + rt_len + sizeof(dot11::MgmtHdr);
	const size_t   body_len = frame.size() - rt_len - sizeof(dot11::MgmtHdr);
	const size_t   fixed    = (hdr->subtype() == dot11::MGMT_ASSOC_REQ) ? dot11::ASSOC_REQ_FIXED : dot11::REASSOC_REQ_FIXED;
	if(body_len <= fixed) return;
	fill_caps_from_ies(body + fixed, body_len - fixed, signal, freq, cfg);
	set_role_flags(cfg, false);
}
Actor_Config_external scan_sta_actor(const string &iface, const string &bssid, const int timeout_sec){
	Actor_Config_external cfg;
	const string filter = "type mgt subtype assoc-req and ether addr1 " + bssid;
	components::poll_sniffer<monostate>(nullptr, seconds(timeout_sec),
		[&](const frame_raw_t &frame) -> optional<monostate> {
			fill_actor_caps_from_assoc_req(frame, cfg);
			return monostate{};
		},
		iface, filter);
	log(LogLevel::INFO, "scan_sta_actor {}: {}", bssid, cfg.to_str());
	return cfg;
}
}
