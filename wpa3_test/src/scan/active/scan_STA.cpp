#include <chrono>
#include <sys/poll.h>
#include <tins/sniffer.h>
#include <variant>
#include "../../../include/net_parser/dot11/dot11_defs.h"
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
using namespace Tins;
namespace wpa3_tester::scan{
// --------SCAN stations for AP --------------
namespace{
bool add_station(ScanAP &scan_ap, const MacAddr &mac, const char *via){
	if(!scan_ap.stations.emplace(mac).second) return false;
	log(LogLevel::DEBUG, "Station found via {}: {}", via, mac);
	return true;
}
}
bool parse_control_frame(const Dot11Control *ctrl, ScanAP &scan_ap){
	// RTS addr1 and addr2
	if(ctrl->subtype() == Dot11::ManagementSubtypes::AUTH){
		const auto *d11rts = dynamic_cast<const Dot11RTS *>(ctrl);
		if(d11rts && from_tins(d11rts->addr1()) == scan_ap.bssid) return add_station(scan_ap, from_tins(d11rts->target_addr()), "RTS");
	}
	return false;
}
bool parse_data_frame(const Dot11Data *data, ScanAP &scan_ap){
	const MacAddr src = from_tins(data->addr2());
	const MacAddr dst = from_tins(data->addr1());
	if(src == scan_ap.bssid || dst == scan_ap.bssid){
		const MacAddr potential_sta = (src == scan_ap.bssid) ? dst : src;
		if(!potential_sta.is_broadcast() && potential_sta != scan_ap.bssid)
			return add_station(scan_ap, potential_sta, "data frame");
	}
	return false;
}
bool parse_mgmt_frame(const Dot11ManagementFrame *mgmt, ScanAP &scan_ap){
	// Subtype 4 = Probe Request; 0/11 = Assoc Req / Auth
	if(mgmt->subtype() == Dot11::ManagementSubtypes::PROBE_REQ) return add_station(scan_ap, from_tins(mgmt->addr2()), "Probe Request");
	if(mgmt->subtype() == Dot11::ManagementSubtypes::ASSOC_REQ ||
		mgmt->subtype() == Dot11::ManagementSubtypes::AUTH) return add_station(scan_ap, from_tins(mgmt->addr2()), "Assoc Req/Auth");
	return false;
}
bool station_frame_parse(PDU &pdu, ScanAP &scan_ap){
	if(!pdu.find_pdu<Dot11>()) return false;
	bool capture = false;
	if(const auto mgmt = pdu.find_pdu<Dot11ManagementFrame>()){
		// management frames (beacon excluded)
		capture |= parse_mgmt_frame(mgmt, scan_ap);
	} else if(const auto data = pdu.find_pdu<Dot11Data>()){
		// data frames (Null function frames included)
		capture |= parse_data_frame(data, scan_ap);
	} else if(const auto ctrl = pdu.find_pdu<Dot11Control>()){
		// control frames (ACK, RTS, CTS)
		capture |= parse_control_frame(ctrl, scan_ap);
	}
	return capture;
}
void station_scan(ScanAP &scan_ap, const string &interface, const int timeout_sec, const filesystem::path &stations_pcap
){
	SnifferConfiguration sniff_config;
	sniff_config.set_snap_len(2000); //TODO magic numbers
	sniff_config.set_timeout(1000);
	// addr1 = receiver, addr2 = transmitter, addr3 = bssid
	const string filter = "wlan addr1 " + scan_ap.bssid.to_string() + " or wlan addr2 " + scan_ap.bssid.to_string();
	sniff_config.set_filter(filter);
	PacketWriter writer(stations_pcap, DataLinkType<RadioTap>());
	Sniffer sniffer(interface, sniff_config);
	log(LogLevel::INFO, "Starting station scan for AP {} (timeout: {}s)", scan_ap.bssid, timeout_sec);
	components::poll_sniffer<monostate>(sniffer.get_pcap_handle(), seconds(timeout_sec),
		[&](const frame_raw_t &frame) ->optional<monostate>{
			try{
				RadioTap pdu(frame.data(), frame.size());
				station_frame_parse(pdu, scan_ap);
				writer.write(pdu);
			} catch(const exception &e){
				log(LogLevel::WARNING, "station_scan: failed to parse frame: {}", e.what());
			}
			return nullopt; // keep scanning until timeout/interrupt
		});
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
