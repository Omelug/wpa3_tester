#pragma once
#include <algorithm>
#include <cstdint>
#include <string>
#include <tins/tins.h>
#include <vector>
#include "../../net_parser/dot11/dot11_defs.h"
#include "config/RunStatus.h"
#include "net_parser/eap_defs.h"
#include "net_parser/mac_addr.h"
#include "system/wifi_channel.h"
namespace wpa3_tester {
using eap::EapolMsg;
using eap::eapol_msg_labels;
// ponytail: bridge helpers until Tins is fully removed
inline MacAddr from_tins(const Tins::HWAddress<6> &hw) { return MacAddr(hw.begin()); }
inline Tins::HWAddress<6> tins_mac(const MacAddr &m) { return Tins::HWAddress<6>(m.bytes.data()); }
inline bool operator==(const MacAddr &m, const Tins::HWAddress<6> &h) { return m == from_tins(h); }
inline bool operator==(const Tins::HWAddress<6> &h, const MacAddr &m) { return from_tins(h) == m; }
int get_channel(const std::string &iface);
int chan2freq(Channel ch);
struct Dot11Addrs {
	MacAddr addr1;
	MacAddr addr2;
};
Dot11Addrs get_addrs(const frame_raw_t &raw);
frame_raw_t beacon_to_probe_resp(const frame_raw_t &beacon_raw, const Channel &rogue_channel);
void patch_ht_operation_in_frame(frame_raw_t &raw, uint8_t channel);
void patch_ds_param_in_frame(frame_raw_t &raw, uint8_t channel);
void patch_vht_center_in_frame(frame_raw_t &raw, uint8_t center_ch);
bool is_eapol(const frame_raw_t &raw);
EapolMsg get_eapol_msg_num(const frame_raw_t &raw, bool print = false);
std::string eap_description(const frame_raw_t &raw);
// return raw bytes guaranteed to start with a RadioTap header
// idempotent: if RT is already present, returns the input unchanged
// throw run_err if bytes are not a valid 802.11 frame (not valid after add of radiotap)
frame_raw_t ensure_radiotap(const frame_raw_t &raw);
void start_ap(RunStatus &rs, const std::string &ap_iface, const ActorPtr &base_actor, const Channel &channel,
	const frame_raw_t &beacon_raw, std::optional<MacAddr> mac = std::nullopt, int interval = 100,
	int dtim_period = 1);
void start_ap_hostapd(RunStatus &rs, const std::string &ap_iface, const ActorPtr &base_actor, const Channel &channel,
	std::optional<MacAddr> bssid = std::nullopt);
void stop_ap(const std::string &iface, const std::optional<std::string> &netns);
void set_station_authorized(const std::string &ap_iface, const MacAddr &mac, const std::optional<std::string> &netns);
void add_station_authorized(const std::string &ap_iface, const MacAddr &mac, const std::optional<std::string> &netns);
// Set up hardware ACK mechanism: active monitor if prefer_active + cache allows, else start_ap.
// Returns true if active monitor was used (no AP VIF created).
bool setup_ack_iface(RunStatus &rs, const ActorPtr &actor, const MacAddr &mac,
	const Channel &channel, bool prefer_active,
	const std::string &ap_iface, const frame_raw_t &beacon_raw);
void remove_ie(frame_raw_t &raw, dot11::IE tag);
void rewrite_ssid_in_frame(frame_raw_t &raw, const std::string &new_ssid);
void rewrite_bssid_in_frame(frame_raw_t &raw, const MacAddr &bssid);
void strip_pmkid_from_rsn_ie(frame_raw_t &raw);
// strip all power-management capabilities from a raw Assoc{Req,Resp}
// - Capability Info APSD bit, QoS Capability IE, WME Info/Param IE  (U-APSD)
// - TSPEC IE                                                          (S-APSD)
// - Extended Capabilities IE bit 17                                   (WNM Sleep)
// - HE Capabilities Extended IE TWT Requester/Responder bits          (TWT)
void strip_power_mgmt_caps(frame_raw_t &raw);
}
