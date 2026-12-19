#include "attacks/mc_mitm/wifi_util.h"
#include <fstream>
#include <iomanip>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/genl/ctrl.h>
#include <netlink/netlink.h>
#include <span>
#include <sstream>
#include "attacks/two_iface/TwoIfaceActive.h"
#include "config/Actor_Config/actor_keys.h"
#include "ex_program/hostapd/hostapd_helper.h"
#include "interrupt.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "net_parser/channel_defs.h"
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/eap_defs.h"
#include "net_parser/radiotap_defs.h"
#include "system/hw_capabilities.h"
#include "system/netlink_guards.h"
#include "system/netlink_helper.h"
using namespace std;

namespace wpa3_tester {
Dot11Addrs get_addrs(const frame_raw_t &raw) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	constexpr size_t addr1_end = offsetof(dot11::MgmtHdr, addr1) + MacAddr::len;
	constexpr size_t addr2_end = offsetof(dot11::MgmtHdr, addr2) + MacAddr::len;
	if(raw.size() < rt_len + addr1_end) { return {}; }
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
	const MacAddr addr1(hdr->addr1.bytes.data());
	if(hdr->type() == dot11::TYPE_CTRL) {
		if(raw.size() < rt_len + addr2_end) { return { addr1, MacAddr{} }; }
		return { addr1, MacAddr(hdr->addr2.bytes.data()) };
	}
	if(raw.size() < rt_len + sizeof(dot11::MgmtHdr)) { return {}; }
	return { addr1, MacAddr(hdr->addr2.bytes.data()) };
}

frame_raw_t beacon_to_probe_resp(const frame_raw_t &beacon_raw, const Channel &rogue_channel) {
	const bool has_rt = beacon_raw.size() >= radiotap::RT_HDR_SIZE && beacon_raw[0] == radiotap::VERSION;
	const uint16_t rt_len = has_rt ? radiotap::get_rt_len(beacon_raw) : 0;
	if(has_rt && (rt_len < radiotap::RT_HDR_SIZE || rt_len > beacon_raw.size())) { return {}; }
	const size_t fixed_start = rt_len + sizeof(dot11::MgmtHdr);
	if(beacon_raw.size() < fixed_start + dot11::BEACON_FIXED) { return {}; }
	const size_t ie_start = fixed_start + dot11::BEACON_FIXED;
	frame_raw_t resp;
	resp.reserve(beacon_raw.size());
	// MgmtHdr: copy from beacon, patch FC subtype to ProbeResp, addr1 = broadcast
	resp.insert(resp.end(),
		beacon_raw.begin() + rt_len,
		beacon_raw.begin() + static_cast<ptrdiff_t>(rt_len + sizeof(dot11::MgmtHdr)));
	resp[0] = dot11::make_fc0(dot11::TYPE_MGMT, dot11::MGMT_PROBE_RESP);
	ranges::fill(span(resp.data() + offsetof(dot11::MgmtHdr, addr1), 6), uint8_t{ 0xFF });
	// beacon fixed fields (timestamp + interval + caps): copy verbatim, set timestamp to placeholder
	resp.insert(resp.end(),
		beacon_raw.begin() + static_cast<ptrdiff_t>(fixed_start),
		beacon_raw.begin() + static_cast<ptrdiff_t>(ie_start));
	ranges::fill(span(resp.data() + sizeof(dot11::MgmtHdr), sizeof(dot11::Timestamp)), uint8_t{ 0xAA });
	// IEs: skip TIM, patch DS_SET and HT_OPERATION channel
	const uint8_t *ies = beacon_raw.data() + ie_start;
	const size_t ies_len = beacon_raw.size() - ie_start;
	dot11::foreach_ie(ies, ies_len, [&](const uint8_t tag, const std::span<const uint8_t> data) {
		if(tag == dot11::IE_TIM) { return; }
		if(tag == dot11::IE_DS_PARAM_SET) {
			resp.push_back(tag);
			resp.push_back(1);
			resp.push_back(rogue_channel.ch_num);
			return;
		}
		if(tag == dot11::IE_HT_OPERATION && data.size() >= 1) {
			resp.push_back(tag);
			resp.push_back(static_cast<uint8_t>(data.size()));
			resp.push_back(rogue_channel.ch_num);
			resp.insert(resp.end(), data.begin() + 1, data.end());
			return;
		}
		resp.push_back(tag);
		resp.push_back(static_cast<uint8_t>(data.size()));
		resp.insert(resp.end(), data.begin(), data.end());
	});
	return resp;
}

// returns byte offset of the EAPOL packet (past LLC/SNAP header) in a full frame with radiotap
// returns raw.size() if the frame is not a valid EAPOL data frame.
static size_t eapol_data_offset(const frame_raw_t &raw) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	if(raw.size() < rt_len + sizeof(dot11::MgmtHdr)) { return raw.size(); }
	const auto *h = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
	if(h->type() != dot11::TYPE_DATA) { return raw.size(); }
	const size_t data_hdr = h->fc.is_qos() ? sizeof(dot11::Dot11QoSDataHdr) : sizeof(dot11::MgmtHdr);
	const size_t snap_off = rt_len + data_hdr;
	if(raw.size() < snap_off + sizeof(llc_snap::EAPOL_HEADER_BYTES)) { return raw.size(); }
	if(!std::equal(llc_snap::EAPOL_HEADER_BYTES.begin(), llc_snap::EAPOL_HEADER_BYTES.end(), raw.data() + snap_off)) {
		return raw.size();
	}
	return snap_off + sizeof(llc_snap::EAPOL_HEADER_BYTES);
}

bool is_eapol(const frame_raw_t &raw) { return eapol_data_offset(raw) < raw.size(); }

EapolMsg get_eapol_msg_num(const frame_raw_t &raw, const bool print) {
	const size_t off = eapol_data_offset(raw);
	if(off >= raw.size()) { return EapolMsg::Unknown; }
	if(off + offsetof(eap::EapolKeyFixed, key_information) + sizeof(eap::KeyInformation) > raw.size()) {
		return EapolMsg::Unknown;
	}
	if(raw[off + offsetof(eap::EapolHeader, type)] != eap::EAPOL_KEY) { return EapolMsg::Unknown; }
	constexpr size_t ki_off = offsetof(eap::EapolKeyFixed, key_information);
	const uint8_t ki_hi = raw[off + ki_off + offsetof(eap::KeyInformation, high)];
	const uint8_t ki_lo = raw[off + ki_off + offsetof(eap::KeyInformation, low)];
	const bool key_type = ki_lo & eap::KI_LO_TYPE;
	const bool key_ack = ki_lo & eap::KI_LO_ACK;
	const bool install = ki_lo & eap::KI_LO_INSTALL;
	const bool key_mic = ki_hi & eap::KI_HI_MIC;
	const bool secure = ki_hi & eap::KI_HI_SECURE;
	if(print) {
		log(LogLevel::DEBUG,
			"EAPOL key_info bits: type={} mic={} ack={} install={} secure={}",
			key_type,
			key_mic,
			key_ack,
			install,
			secure);
	}
	if(!key_type) {
		log(LogLevel::DEBUG, "EAPOL: Group Key Handshake frame");
		return EapolMsg::Group;
	}
	if(!key_mic && key_ack && !install && !secure) { return EapolMsg::Msg1; }
	if(key_mic && !key_ack && !install && !secure) { return EapolMsg::Msg2; }
	if(key_mic && key_ack && install && secure) { return EapolMsg::Msg3; }
	// NOLINTNEXTLINE(clang-diagnostic-tautological-overlap-compare)
	if(key_mic && !key_ack && !install && secure) { return EapolMsg::Msg4; }
	return EapolMsg::Unknown;
}

string eap_description(const frame_raw_t &raw) {
	using namespace eap;
	const size_t off = eapol_data_offset(raw);
	if(off >= raw.size() || off + sizeof(EapolHeader) > raw.size()) { return "EAPOL?"; }
	const uint8_t type = raw[off + offsetof(EapolHeader, type)];
	if(type != EAPOL_EAP) { return "EAPOL type=" + std::to_string(type); }
	constexpr size_t code_off = offsetof(EapPwdPduHeader, eap) + offsetof(EapHeader, code);
	if(off + code_off >= raw.size()) { return "EAP"; }
	const auto code = static_cast<EapCode>(raw[off + code_off]);
	if(code == CODE_SUCCESS || code == CODE_FAILURE) { return "EAP " + string(to_string(code)); }
	if(code == CODE_REQUEST || code == CODE_RESPONSE) {
		constexpr size_t eap_type_off = offsetof(EapPwdPduHeader, type);
		if(off + eap_type_off >= raw.size()) { return "EAP " + string(to_string(code)); }
		return "EAP " + string(to_string(code)) + " " +
			string(to_string(static_cast<EapType>(raw[off + eap_type_off])));
	}
	return "EAP code=" + std::to_string(raw[off + code_off]);
}

vector<uint8_t> ensure_radiotap(const frame_raw_t &raw) {
	if(raw.size() < radiotap::RT_HDR_SIZE) { throw run_err("ensure_radiotap: frame too short ({} bytes)", raw.size()); }
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	if(raw[0] == radiotap::VERSION && rt_len >= radiotap::RT_HDR_SIZE && raw.size() >= rt_len) { return raw; }
	if(reinterpret_cast<const dot11::MgmtHdr *>(raw.data())->type() > dot11::TYPE_DATA) {
		throw run_err("ensure_radiotap: not a valid 802.11 frame, FC=0x{:02x}", raw[0]);
	}
	vector<uint8_t> result;
	result.reserve(radiotap::MINIMAL_INJECT_HDR.size() + raw.size());
	result.insert(result.end(), radiotap::MINIMAL_INJECT_HDR.begin(), radiotap::MINIMAL_INJECT_HDR.end());
	result.insert(result.end(), raw.begin(), raw.end());
	return result;
}

void start_ap(RunStatus &rs, const string &ap_iface, const ActorPtr &base_actor, const Channel &channel,
	const frame_raw_t &beacon_raw, optional<MacAddr> mac, const int interval, const int dtim_period) {
	const uint16_t rt_len = radiotap::get_rt_len(beacon_raw);
	const size_t fixed_start = rt_len + sizeof(dot11::MgmtHdr);
	if(beacon_raw.size() < fixed_start + dot11::BEACON_FIXED) { throw run_err("start_ap: beacon too short"); }
	const size_t ie_start = fixed_start + dot11::BEACON_FIXED;
	const uint8_t *ies = beacon_raw.data() + ie_start;
	const size_t ies_len = beacon_raw.size() - ie_start;
	// extract SSID
	const auto ssid_span = dot11::find_ie(ies, ies_len, dot11::IE_SSID);
	if(ssid_span.empty()) { throw run_err("invalid beacon for start ap"); }
	const string ap_ssid(reinterpret_cast<const char *>(ssid_span.data()), ssid_span.size());
	const optional<string> &netns = base_actor[SK::netns];
	// build head: 802.11 frame from start up to (not incl.) TIM IE
	frame_raw_t head_bytes(beacon_raw.begin() + rt_len, beacon_raw.begin() + static_cast<ptrdiff_t>(ie_start));
	if(mac.has_value()) {
		ranges::copy(mac->bytes, head_bytes.begin() + offsetof(dot11::MgmtHdr, addr2));
		ranges::copy(mac->bytes, head_bytes.begin() + offsetof(dot11::MgmtHdr, addr3));
	}
	frame_raw_t tail_bytes;
	bool past_tim = false;
	dot11::foreach_ie(ies, ies_len, [&](const uint8_t tag, const std::span<const uint8_t> data) {
		if(tag == dot11::IE_TIM) {
			past_tim = true;
			return;
		}
		auto &dst = past_tim ? tail_bytes : head_bytes;
		dst.push_back(tag);
		dst.push_back(static_cast<uint8_t>(data.size()));
		dst.insert(dst.end(), data.begin(), data.end());
	});
	auto to_hex = [](const frame_raw_t &b) {
		ostringstream ss;
		for(const uint8_t x: b) { ss << hex << setw(2) << setfill('0') << static_cast<int>(x); }
		return ss.str();
	};
	// some drivers (possibly ath_htc/mt7) drop kernel during sub-iface change to __ap
	// with ssid=nullopt; pre-fetching netlink fd avoids it
	netlink_helper::NetlinkRegistry::get_fd(netns);
	base_actor->set_iface_down();
	base_actor->set_wifi_type(NL80211_IFTYPE_MONITOR, {}); //FIXME duplicate?
	// add AP virtual interface
	hw_capabilities::run_cmd(
		{ "iw", "dev", base_actor.get(SK::iface), "interface", "add", ap_iface, "type", "managed" },
		netns,
		RunPrint::PRINT);
	if(netlink_helper::wait_for_iface_appear(ap_iface, netns)) {
		throw setup_err("Interface {} did not appear", ap_iface);
	}
	interruptible_sleep(2000ms); //FIXME not nice , but stable
	hw_capabilities::set_iface_down(ap_iface, netns);
	hw_capabilities::set_wifi_type(ap_iface, NL80211_IFTYPE_AP, netns);
	if(mac.has_value()) { hw_capabilities::set_mac_address(ap_iface, mac.value(), netns); }
	hw_capabilities::set_iface_up(ap_iface, netns);
	base_actor->set_iface_up();
	// start ap command
	vector<string> cmd = { "iw",
		"dev",
		ap_iface,
		"ap",
		"start",
		ap_ssid,
		to_string(dot11::channel_to_freq(channel)),
		to_string(interval),
		to_string(dtim_period),
		"head",
		to_hex(head_bytes) };
	if(!tail_bytes.empty()) {
		cmd.emplace_back("tail");
		cmd.push_back(to_hex(tail_bytes));
	}
	if(netns.has_value()) { cmd.insert(cmd.begin(), { "ip", "netns", "exec", *netns }); }
	interruptible_sleep(chrono::milliseconds(200)); // firmware settle time after nl80211 "ap start"
	rs.process_manager.run(ap_iface + "_start", cmd);
	// With rt2800usb we need "ifconfig up" after "ap start" to make the interface //TODO rewritten from python, try
	// acknowledge received frames and send ACKs
	//interruptible_sleep(chrono::milliseconds(100));
	base_actor->set_iface_up();
	hw_capabilities::set_iface_up(ap_iface, netns);
	//hw_capabilities::run_cmd({"iw", "dev", ap_iface, "set", "power_save", "off"}, netns); //TODO disable for test ?
}

void start_ap_hostapd(RunStatus &rs, const string &ap_iface, const ActorPtr &base_actor, const Channel &channel,
	optional<MacAddr> bssid) {
	if(ap_iface.size() >= IFNAMSIZ) {
		throw std::runtime_error("start_ap_hostapd: iface name '" + ap_iface + "' is " +
			std::to_string(ap_iface.size()) + " chars, exceeds IFNAMSIZ-1=" + std::to_string(IFNAMSIZ - 1));
	}
	const optional<string> &netns = base_actor[SK::netns];
	netlink_helper::NetlinkRegistry::get_fd(netns);
	base_actor->set_iface_down();
	base_actor->set_wifi_type(NL80211_IFTYPE_MONITOR, {});
	hw_capabilities::run_cmd(
		{ "iw", "dev", base_actor.get(SK::iface), "interface", "add", ap_iface, "type", "managed" }, netns);
	if(netlink_helper::wait_for_iface_appear(ap_iface, netns)) {
		throw setup_err("Interface " + ap_iface + " did not appear");
	}
	interruptible_sleep(2s); //TODO hardcoded timeout
	// Leave VIF in managed+down state - hostapd sets the mode and brings it up itself
	hw_capabilities::set_iface_down(ap_iface, netns);
	base_actor->set_iface_up();
	const string hw_mode = channel.band == WifiBand::BAND_2_4 ? "g" : "a";
	const auto conf = rs.run_folder() / ("hostapd_" + ap_iface + ".conf");
	{
		ofstream f(conf);
		f << "interface=" << ap_iface << "\n"
		  << "ssid=start_ap_hostapd\n"
		  << "channel=" << static_cast<int>(channel.ch_num) << "\n"
		  << "hw_mode=" << hw_mode << "\n";
		if(bssid) { f << "bssid=" << bssid->to_string() << "\n"; }
	}
	set_public_perms(conf);
	vector<string> cmd;
	if(netns) { cmd.insert(cmd.end(), { "ip", "netns", "exec", netns.value() }); }
	cmd.insert(cmd.end(), { hostapd::get_hostapd("2_9"), conf.string(), "-d" });
	rs.process_manager.run(ap_iface + "_hostapd", cmd, rs.run_folder());
	rs.process_manager.wait_for(ap_iface + "_hostapd", "AP-ENABLED", chrono::seconds(20));
}

void stop_ap(const string &iface, const optional<string> &netns) {
	log(LogLevel::INFO, "Stopping AP: iw dev {} del", iface);
	hw_capabilities::run_cmd({ "iw", "dev", iface, "del" }, netns, RunPrint::PRINT);
}

bool setup_ack_iface(RunStatus &rs, const ActorPtr &actor, const MacAddr &mac, const Channel &channel,
	const bool prefer_active, const string &ap_iface, const frame_raw_t &beacon_raw) {
	if(prefer_active) {
		if(const auto needs_active = TwoIfaceActive::find_cache_needs_active(actor)) {
			if(*needs_active) {
				actor->set(BK::active_monitor, true);
			} else {
				log(LogLevel::INFO, "prefer_active: active monitor works without active_monitor hw flag");
			}
			// mode change first; some drivers reset MAC on type switch so set MAC after
			actor->set_monitor_mode(true);
			actor->set_mac_address(mac);
			actor->set_iface_up();
			actor->set_channel(channel);
			return true;
		}
		log(LogLevel::WARNING, "prefer_active: no cache for {}, using AP VIF fallback", actor.get(SK::iface));
	}
	actor->set_mac_address(mac);
	// strip RSN IE so this ack-only VIF runs as open AP - prevents mac80211 from applying
	// dot11RSNAConfigSATimeout (30s deauth) when no PTK is ever installed via this VIF
	frame_raw_t open_beacon = beacon_raw;
	remove_ie(open_beacon, dot11::IE_RSN);
	start_ap(rs, ap_iface, actor, channel, open_beacon, mac);
	return false;
}

// Returns the byte offset of the first IE in a raw management frame (past radiotap + 802.11 header + fixed fields).
// Returns raw.size() on error (frame too short or unrecognised).
static size_t mgmt_ie_start(const frame_raw_t &raw) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	const size_t hdr =
		(rt_len >= radiotap::RT_HDR_SIZE && raw.size() >= rt_len && raw[0] == radiotap::VERSION) ? rt_len : 0;
	if(hdr + sizeof(dot11::MgmtHdr) > raw.size()) { return raw.size(); }
	const auto *dot11hdr = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + hdr);
	const uint8_t sub = dot11hdr->subtype();
	const size_t fixed = (sub == dot11::MGMT_REASSOC_REQ)					 ? dot11::REASSOC_REQ_FIXED
		: (sub == dot11::MGMT_PROBE_RESP || sub == dot11::MGMT_BEACON)		 ? dot11::BEACON_FIXED
		: (sub == dot11::MGMT_ASSOC_RESP || sub == dot11::MGMT_REASSOC_RESP) ? sizeof(dot11::AssocRespFixed)
																			 : dot11::ASSOC_REQ_FIXED;
	return hdr + sizeof(dot11::MgmtHdr) + fixed;
}

void patch_ht_operation_in_frame(frame_raw_t &raw, const uint8_t channel) {
	const auto data = dot11::find_ie(raw, mgmt_ie_start(raw), dot11::IE_HT_OPERATION);
	if(!data.empty()) { data[0] = channel; }
}

void patch_ds_param_in_frame(frame_raw_t &raw, const uint8_t channel) {
	const auto data = dot11::find_ie(raw, mgmt_ie_start(raw), dot11::IE_DS_PARAM_SET);
	if(!data.empty()) { data[0] = channel; }
}

void patch_vht_center_in_frame(frame_raw_t &raw, const uint8_t center_ch) {
	const auto data = dot11::find_ie(raw, mgmt_ie_start(raw), dot11::IE_VHT_OPERATION);
	if(data.size() >= dot11::VHT_OP_MIN_SIZE && data[0] == dot11::VHT_OP_WIDTH_80MHZ) {
		data[dot11::VHT_OP_CENTER_CH0_OFF] = center_ch;
	}
}

void remove_ie(frame_raw_t &raw, const dot11::IE tag) {
	bool done = false;
	dot11::foreach_ie(raw, mgmt_ie_start(raw), [&](const uint8_t t, std::span<uint8_t>) -> bool {
		if(!done && t == static_cast<uint8_t>(tag)) {
			done = true;
			return true;
		}
		return false;
	});
}

void rewrite_ssid_in_frame(frame_raw_t &raw, const string &new_ssid) {
	const auto data = dot11::find_ie(raw, mgmt_ie_start(raw), dot11::IE_SSID);
	if(data.data() == nullptr) { return; }
	const size_t new_len = min(new_ssid.size(), dot11::SSID_MAX_LEN);
	const size_t off = static_cast<size_t>(data.data() - raw.data());
	auto it =
		raw.erase(raw.begin() + static_cast<ptrdiff_t>(off), raw.begin() + static_cast<ptrdiff_t>(off + data.size()));
	raw.insert(it,
		reinterpret_cast<const uint8_t *>(new_ssid.data()),
		reinterpret_cast<const uint8_t *>(new_ssid.data()) + new_len);
	raw[off - 1] = static_cast<uint8_t>(new_len);
}

void rewrite_bssid_in_frame(frame_raw_t &raw, const MacAddr &bssid) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	const size_t hdr =
		(rt_len >= radiotap::RT_HDR_SIZE && raw.size() >= rt_len && raw[0] == radiotap::VERSION) ? rt_len : 0;
	if(hdr + offsetof(dot11::MgmtHdr, seq_ctl) > raw.size()) { return; }
	ranges::copy(bssid.bytes, raw.begin() + static_cast<ptrdiff_t>(hdr + offsetof(dot11::MgmtHdr, addr2)));
	ranges::copy(bssid.bytes, raw.begin() + static_cast<ptrdiff_t>(hdr + offsetof(dot11::MgmtHdr, addr3)));
}

// strip PMKID list from RSN IE in a raw management frame
// zeroes PMKID count and removes the 16-byte entries
// fixes IE length field
void strip_pmkid_from_rsn_ie(frame_raw_t &raw) {
	const auto ie_data = dot11::find_ie(raw, mgmt_ie_start(raw), dot11::IE_RSN);
	if(ie_data.data() == nullptr) { return; }
	const size_t ie_len = ie_data.size();
	const size_t base = static_cast<size_t>(ie_data.data() - raw.data());
	// version+group+pw_count+pw(4n)+akm_count+akm(4n)+caps+pmkid_count
	size_t off = dot11::RSN_VERSION_SIZE + dot11::RSN_GROUP_SIZE;
	if(off + dot11::RSN_COUNT_SIZE > ie_len) { return; }
	off += dot11::RSN_COUNT_SIZE + byte_order::load_le<uint16_t>(ie_data, off) * dot11::RSN_SUITE_SIZE;
	if(off + dot11::RSN_COUNT_SIZE > ie_len) { return; }
	off += dot11::RSN_COUNT_SIZE + byte_order::load_le<uint16_t>(ie_data, off) * dot11::RSN_SUITE_SIZE;
	off += dot11::RSN_CAPS_SIZE;
	if(off + dot11::RSN_COUNT_SIZE > ie_len) { return; }
	const uint16_t pmkid_cnt = byte_order::load_le<uint16_t>(ie_data, off);
	if(pmkid_cnt == 0) { return; }
	raw[base + off] = 0;
	raw[base + off + 1] = 0;
	const size_t pmkid_bytes = pmkid_cnt * dot11::RSN_PMKID_SIZE;
	raw.erase(raw.begin() + static_cast<ptrdiff_t>(base + off + dot11::RSN_COUNT_SIZE),
		raw.begin() + static_cast<ptrdiff_t>(base + off + dot11::RSN_COUNT_SIZE + pmkid_bytes));
	raw[base - 1] = static_cast<uint8_t>(ie_len - pmkid_bytes);
}

// strip all power-management capabilities from a raw Assoc{Req,Resp} frame
// works on both directions (STA->AP and AP->STA)
void strip_power_mgmt_caps(frame_raw_t &raw) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	const size_t hdr =
		rt_len >= radiotap::RT_HDR_SIZE && raw.size() >= rt_len && raw[0] == radiotap::VERSION ? rt_len : 0;
	// capability information is always the first fixed field in Assoc{Req,Resp} (2 bytes)
	const size_t cap_off = hdr + sizeof(dot11::MgmtHdr);
	if(cap_off + sizeof(uint16_t) <= raw.size()) {
		raw[cap_off + 1] &= static_cast<uint8_t>(~static_cast<uint8_t>(dot11::CAP_APSD >> 8)); // clear APSD (B11)
	}
	dot11::foreach_ie(raw, mgmt_ie_start(raw), [](const uint8_t ie_id, std::span<uint8_t> data) -> bool {
		// S-APSD: remove TSPEC IE entirely
		if(ie_id == dot11::IE_TSPEC) { return true; }
		// U-APSD: QoS Capability IE - clear per-AC U-APSD bits
		if(ie_id == dot11::IE_QOS_CAPABILITY && !data.empty()) {
			data[0] &= static_cast<uint8_t>(~dot11::QOS_INFO_UAPSD_AC_MASK);
		}
		// U-APSD: WME Information (STA->AP, subtype 0x00) or Parameter (AP->STA, subtype 0x01) IE
		else if(ie_id == dot11::IE_VENDOR_SPECIFIC && data.size() >= dot11::WME_MIN_LEN) {
			if(std::equal(dot11::WME_OUI_TYPE.begin(), dot11::WME_OUI_TYPE.end(), data.data()) &&
				(data[4] == dot11::WME_SUBTYPE_INFO || data[4] == dot11::WME_SUBTYPE_PARAM)) {
				data[dot11::WME_QOS_INFO_OFF] &= static_cast<uint8_t>(~(dot11::QOS_INFO_UAPSD_AC_MASK | 0x80u));
			}
		}
		// WNM Sleep: clear bit 17 of Extended Capabilities IE
		else if(ie_id == dot11::IE_EXTENDED_CAPS && data.size() > dot11::EXTENDED_CAPS_WNM_SLEEP_BYTE) {
			data[dot11::EXTENDED_CAPS_WNM_SLEEP_BYTE] &= static_cast<uint8_t>(~dot11::EXTENDED_CAPS_WNM_SLEEP_MASK);
		}
		// TWT: clear Requester/Responder bits in HE Capabilities Extended IE
		else if(ie_id == dot11::IE_EXT_TAG && data.size() >= 2 &&
			data[0] == static_cast<uint8_t>(dot11::IE_EXT_HE_CAPS)) {
			data[1] &= static_cast<uint8_t>(~(dot11::HE_MAC_TWT_REQUESTER | dot11::HE_MAC_TWT_RESPONDER));
		}
		return false;
	});
}
}
