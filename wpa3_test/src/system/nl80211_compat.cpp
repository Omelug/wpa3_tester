#include "logger/error_log.h"
#include "net_parser/channel_defs.h"
#include "net_parser/dot11/ie.h"
#include "system/hw_capabilities.h"
#include <fcntl.h>
#include <fstream>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>
#include <nl80211.h>
#include <string>
namespace wpa3_tester{
using namespace std;
void check_iftypes(nlattr **attrs, NlCaps *caps){
	if(!attrs[NL80211_ATTR_SUPPORTED_IFTYPES]) return;
	nlattr *nl_mode;
	int rem;
	nla_for_each_nested(nl_mode, attrs[NL80211_ATTR_SUPPORTED_IFTYPES], rem){
		switch(nla_type(nl_mode)){
			case NL80211_IFTYPE_STATION: caps->sta     = true; break;
			case NL80211_IFTYPE_AP:      caps->ap      = true; break;
			case NL80211_IFTYPE_MONITOR: caps->monitor = true; break;
			default: break;
		}
	}
}
void check_active_monitor(nlattr **attrs, NlCaps *caps){
	if(!attrs[NL80211_ATTR_FEATURE_FLAGS]) return;
	const uint32_t features = nla_get_u32(attrs[NL80211_ATTR_FEATURE_FLAGS]);
	caps->active_monitor = (features & NL80211_FEATURE_ACTIVE_MONITOR) != 0;
}
// probably useless because can be falsely positive/negative
void check_CSA(nlattr **attrs, NlCaps *caps){
	if(!attrs[NL80211_ATTR_SUPPORTED_COMMANDS]) return;
	nlattr *cmd;
	int rem;
	nla_for_each_nested(cmd, attrs[NL80211_ATTR_SUPPORTED_COMMANDS], rem)
	{
		if(nla_get_u32(cmd) == NL80211_CMD_CHANNEL_SWITCH){
			caps->csa = true;
			return;
		}
	}
}
void check_beacon_prot(nlattr * attrs[], NlCaps * caps){
	if(!attrs[NL80211_ATTR_EXT_FEATURES]) return;
	const uint8_t *ext_features = static_cast<uint8_t *>(nla_data(attrs[NL80211_ATTR_EXT_FEATURES]));
	const int len = nla_len(attrs[NL80211_ATTR_EXT_FEATURES]);
	constexpr int feature = NL80211_EXT_FEATURE_BEACON_PROTECTION;
	if(feature / 8 < len) caps->beacon_prot = ext_features[feature / 8] >> (feature % 8) & 1;
}
void check_OCV(nlattr **attrs, NlCaps *caps){
	if(!attrs[NL80211_ATTR_EXT_FEATURES]) return;
	const uint8_t *ext = static_cast<uint8_t *>(nla_data(attrs[NL80211_ATTR_EXT_FEATURES]));
	const int len = nla_len(attrs[NL80211_ATTR_EXT_FEATURES]);
	constexpr int feature = NL80211_EXT_FEATURE_OPERATING_CHANNEL_VALIDATION;
	if(feature / 8 < len) caps->ocv = ext[feature / 8] >> (feature % 8) & 1;
}
void check_MFP(nlattr **attrs, NlCaps *caps){
	if(!attrs[NL80211_ATTR_CIPHER_SUITES]) return;
	const auto *ciphers = static_cast<uint32_t *>(nla_data(attrs[NL80211_ATTR_CIPHER_SUITES]));
	const ulong num = nla_len(attrs[NL80211_ATTR_CIPHER_SUITES]) / sizeof(uint32_t);
	for(ulong i = 0; i < num; i++){
		if(ciphers[i] == static_cast<uint32_t>(dot11::Cipher::BIP_CMAC_128)){ // hardware IGTK/BIGTK support
			caps->mfp = true;
			return;
		}
	}
}
void check_WPA2_PSK(nlattr **attrs, NlCaps *caps){
	if(attrs[NL80211_ATTR_CIPHER_SUITES]){
		const auto *ciphers = static_cast<uint32_t *>(nla_data(attrs[NL80211_ATTR_CIPHER_SUITES]));
		const ulong num = nla_len(attrs[NL80211_ATTR_CIPHER_SUITES]) / sizeof(uint32_t);
		for(ulong i = 0; i < num; i++){
			if(ciphers[i] == static_cast<uint32_t>(dot11::Cipher::CCMP)) caps->wpa2_psk = true;
		}
	}
}
void check_OWE(nlattr **attrs, NlCaps *caps){
	// AKM suites advertised by driver (some drivers omit this even when OWE works in SW)
	if(attrs[NL80211_ATTR_AKM_SUITES]){
		const auto *akms = static_cast<const uint32_t *>(nla_data(attrs[NL80211_ATTR_AKM_SUITES]));
		const ulong num = nla_len(attrs[NL80211_ATTR_AKM_SUITES]) / sizeof(uint32_t);
		for(ulong i = 0; i < num; i++){
			if(akms[i] == static_cast<uint32_t>(dot11::Akm::OWE)){ caps->owe = true; return; }
		}
	}
	// OWE offload ext_features (STA: OWE_OFFLOAD_PEER, AP: OWE_OFFLOAD_AP)
	if(attrs[NL80211_ATTR_EXT_FEATURES]){
		const auto *ext = static_cast<const uint8_t *>(nla_data(attrs[NL80211_ATTR_EXT_FEATURES]));
		const size_t ext_len = nla_len(attrs[NL80211_ATTR_EXT_FEATURES]);
		for(const uint32_t feat : {
			static_cast<uint32_t>(NL80211_EXT_FEATURE_OWE_OFFLOAD),
			static_cast<uint32_t>(NL80211_EXT_FEATURE_OWE_OFFLOAD_AP)
		}){
			const uint32_t byte_idx = feat / 8; // TODO simplify near functions
			const uint8_t  bit_mask = 1u << (feat % 8);
			if(ext_len > byte_idx && (ext[byte_idx] & bit_mask)){ caps->owe = true; return; }
		}
	}
}
void check_WPA3_SAE(nlattr **attrs, NlCaps *caps){
	if(attrs[NL80211_ATTR_FEATURE_FLAGS]){
		const uint32_t feature_flags = nla_get_u32(attrs[NL80211_ATTR_FEATURE_FLAGS]);
		if(feature_flags & NL80211_FEATURE_SAE_MASK){
			caps->wpa3_sae = true; //STA WPA3 supported by driver (old interface)
		}
	}
	if(attrs[NL80211_ATTR_EXT_FEATURES]){
		void *ext_features_data = nla_data(attrs[NL80211_ATTR_EXT_FEATURES]);
		const size_t ext_features_len = nla_len(attrs[NL80211_ATTR_EXT_FEATURES]);
		constexpr uint32_t STA_BYTE_INDEX = NL80211_EXT_FEATURE_SAE_OFFLOAD / 8;      // 7
		constexpr uint32_t STA_BIT_MASK = 1 << (NL80211_EXT_FEATURE_SAE_OFFLOAD % 8); // 1 << 4 (16)
		if(ext_features_len > STA_BYTE_INDEX){
			const uint8_t target_byte = static_cast<uint8_t *>(ext_features_data)[STA_BYTE_INDEX];
			if(target_byte & STA_BIT_MASK){
				caps->wpa3_sae = true; //SAE supported by hardware (can be accelerated with chip)
			}
		}
		constexpr uint32_t AP_BYTE_INDEX = NL80211_EXT_FEATURE_SAE_OFFLOAD_AP / 8;
		constexpr uint32_t AP_BIT_MASK = 1 << (NL80211_EXT_FEATURE_SAE_OFFLOAD_AP % 8);
		if(ext_features_len > AP_BYTE_INDEX){
			if(const uint8_t target_byte = static_cast<uint8_t *>(ext_features_data)[AP_BYTE_INDEX]; target_byte &
				AP_BIT_MASK){
				caps->wpa3_sae = true; // AP can use WPA3, STA not //FIXME separate?
			}
		}
	}
}
void hw_capabilities::check_band_caps(nlattr * attrs[], NlCaps * caps){
	if(!attrs[NL80211_ATTR_WIPHY_BANDS]) return;
	nlattr *band;
	int rem_band;
	nla_for_each_nested(band, attrs[NL80211_ATTR_WIPHY_BANDS], rem_band)
	{
		nlattr *band_attrs[NL80211_BAND_ATTR_MAX + 1]{};
		nla_parse(band_attrs, NL80211_BAND_ATTR_MAX, static_cast<nlattr *>(nla_data(band)), nla_len(band), nullptr);
		// --- 802.11n (HT) ---
		if(band_attrs[NL80211_BAND_ATTR_HT_CAPA]) caps->_80211n = true;
		// --- 802.11ac (VHT) ---
		if(band_attrs[NL80211_BAND_ATTR_VHT_CAPA]) caps->_80211ac = true;
		// --- 802.11ax (HE) --- per iftype
		if(band_attrs[NL80211_BAND_ATTR_IFTYPE_DATA]){
			nlattr *iftype_data;
			int rem_iftype;
			nla_for_each_nested(iftype_data, band_attrs[NL80211_BAND_ATTR_IFTYPE_DATA], rem_iftype)
			{
				nlattr *iftype_attrs[NL80211_BAND_IFTYPE_ATTR_MAX + 1]{};
				nla_parse(iftype_attrs, NL80211_BAND_IFTYPE_ATTR_MAX, static_cast<nlattr *>(nla_data(iftype_data)),
						nla_len(iftype_data), nullptr);
				if(iftype_attrs[NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY]) caps->_80211ax = true;
			}
		}
		// --- Frequency bands ---
		if(!band_attrs[NL80211_BAND_ATTR_FREQS]) continue;
		nlattr *freq;
		int rem_freq;
		nla_for_each_nested(freq, band_attrs[NL80211_BAND_ATTR_FREQS], rem_freq)
		{
			nlattr *freq_attrs[NL80211_FREQUENCY_ATTR_MAX + 1]{};
			nla_parse(freq_attrs, NL80211_FREQUENCY_ATTR_MAX, static_cast<nlattr *>(nla_data(freq)), nla_len(freq),
					nullptr);
			if(!freq_attrs[NL80211_FREQUENCY_ATTR_FREQ]) continue;
			if(freq_attrs[NL80211_FREQUENCY_ATTR_DISABLED]) continue;
			const uint32_t mhz = nla_get_u32(freq_attrs[NL80211_FREQUENCY_ATTR_FREQ]);
			if(freq_attrs[NL80211_FREQUENCY_ATTR_NO_IR]){
				if(mhz >= dot11::FREQ_2_4_MIN && mhz <= dot11::FREQ_2_4_MAX) caps->no_ir_24ghz++;
				if(mhz >= dot11::FREQ_5_MIN   && mhz <= dot11::FREQ_5_MAX)   caps->no_ir_5ghz++;
				if(mhz >= dot11::FREQ_6_MIN   && mhz <= dot11::FREQ_6_MAX)   caps->no_ir_6ghz++;
			}
			//TODO  NO_IR = passive-scan only until a beacon is heard, not "unsupported" - band is still usable.
			if(mhz >= dot11::FREQ_2_4_MIN && mhz <= dot11::FREQ_2_4_MAX) caps->band24 = true;
			if(mhz >= dot11::FREQ_5_MIN   && mhz <= dot11::FREQ_5_MAX)   caps->band5  = true;
			if(mhz >= dot11::FREQ_6_MIN   && mhz <= dot11::FREQ_6_MAX)   caps->band6  = true;
		}
	}
}
uint32_t parse_phy_index(const std::string& phy_name) {
	if (phy_name.rfind("phy", 0) == 0) {
		return stoul(phy_name.substr(3));
	}
	return stoul(phy_name);
}
void check_netns_support(nlattr **attrs, NlCaps *caps) {
	if (!attrs[NL80211_ATTR_SUPPORTED_COMMANDS]) return;
	nlattr *cmd;
	int rem;
	nla_for_each_nested(cmd, attrs[NL80211_ATTR_SUPPORTED_COMMANDS], rem) {
		if (nla_get_u32(cmd) == NL80211_CMD_SET_WIPHY_NETNS) {
			caps->netns_change = true;
			return;
		}
	}
}
void apply_nl_caps(const ActorPtr &cfg, const NlCaps &caps){
	cfg->set(BK::AP, caps.ap);
	cfg->set(BK::STA, caps.sta);
	cfg->set(BK::managed, caps.sta);
	cfg->set(BK::monitor, caps.monitor);
	cfg->set(BK::active_monitor, caps.active_monitor);
	cfg->set(BK::GHz2_4, caps.band24);
	cfg->set(BK::GHz5, caps.band5);
	cfg->set(BK::GHz6, caps.band6);
	cfg->set(BK::w80211n, caps._80211n);
	cfg->set(BK::w80211ac, caps._80211ac);
	cfg->set(BK::w80211ax, caps._80211ax);
	cfg->set(BK::netns_change, caps.netns_change);
	cfg->set(BK::beacon_prot, caps.beacon_prot);
	cfg->set(BK::PBAC, caps.pbac);
	cfg->set(BK::CSA, caps.csa);
	cfg->set(BK::OCV, caps.ocv);
	cfg->set(BK::MFP, caps.mfp);
	cfg->set(BK::WPA_PSK, caps.wpa2_psk);
	cfg->set(BK::WPA3_SAE, caps.wpa3_sae);
	cfg->set(BK::OWE, caps.owe);
}
int hw_capabilities::nl80211_cb(nl_msg *msg, void *arg){
	auto *caps = static_cast<NlCaps *>(arg);
	const auto *gnlh = static_cast<genlmsghdr *>(nlmsg_data(nlmsg_hdr(msg)));
	nlattr *attrs[NL80211_ATTR_MAX + 1]{};
	nla_parse(attrs, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), nullptr);
	check_WPA3_SAE(attrs, caps);
	check_WPA2_PSK(attrs, caps);
	check_OWE(attrs, caps);
	check_iftypes(attrs, caps);
	check_active_monitor(attrs, caps);
	check_band_caps(attrs, caps);
	check_netns_support(attrs, caps);
	check_beacon_prot(attrs, caps);
	check_CSA(attrs, caps);
	check_OCV(attrs, caps);
	check_MFP(attrs, caps);
	return NL_SKIP;
}
uint32_t get_wiphy_idx_by_ifname(const string &ifname){
	const string path = "/sys/class/net/" + ifname + "/phy80211/index";
	ifstream file(path);
	if(uint32_t idx = 0; file >> idx) return idx;
	return 0;
}
void hw_capabilities::get_nl80211_caps(ActorPtr &cfg){
	if(!cfg[SK::driver_name].has_value() || cfg[SK::driver_name]->empty())
		cfg->set(SK::driver_name, get_driver_name(cfg->get(SK::iface), cfg[SK::netns]));
	/* ---------- nl80211 dynamic capabilities ---------- */
	nl_sock *sock = nl_socket_alloc();
	if(!sock) return;
	if(genl_connect(sock) != 0){
		nl_socket_free(sock);
		return;
	}
	// id of nl80211 (dynamic, ask kernel)
	const int nl80211_id = genl_ctrl_resolve(sock, "nl80211");
	if(nl80211_id < 0){
		nl_socket_free(sock);
		return;
	}
	// alloc message to get data from kernel
	nl_msg *msg = nlmsg_alloc();
	if(!msg){
		nl_socket_free(sock);
		return;
	}
	genlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ, nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0);
	// query by wiphy index - ensures full physical radio attributes (incl. ext_features) are returned
	const uint32_t phy_idx = get_wiphy_idx_by_ifname(cfg->get(SK::iface));
	nla_put_u32(msg, NL80211_ATTR_WIPHY, phy_idx);
	// without split dump, the kernel silently truncates large replies (e.g. 6GHz band HE iftype data)
	// instead of fragmenting them, so unsplit dumps can drop bands entirely.
	nla_put_flag(msg, NL80211_ATTR_SPLIT_WIPHY_DUMP);
	NlCaps caps{};
	nl_socket_modify_cb(sock, NL_CB_VALID, NL_CB_CUSTOM, &hw_capabilities::nl80211_cb, &caps);
	nl_send_auto(sock, msg);   // send message to kernel
	nl_recvmsgs_default(sock); // get answer
	apply_nl_caps(cfg, caps);
	nlmsg_free(msg);
	nl_socket_free(sock);
	if(caps.no_ir_5ghz > 0 && !caps.band5){
		log(LogLevel::WARNING,
			"{}: {} 5 GHz channel(s) excluded by regulatory (NO_IR) - set regulatory_domain in global_config.yaml",
			cfg->get(SK::iface), caps.no_ir_5ghz);
	}
	if(caps.no_ir_6ghz > 0 && !caps.band6){
		log(LogLevel::WARNING,
			"{}: {} 6 GHz channel(s) excluded by regulatory (NO_IR) - set regulatory_domain in global_config.yaml",
			cfg->get(SK::iface), caps.no_ir_6ghz);
	}
	if(caps.no_ir_24ghz > 0 && !caps.band24){
		log(LogLevel::DEBUG, "{}: {} 2.4 GHz channel(s) excluded by regulatory (NO_IR)", cfg->get(SK::iface),
			caps.no_ir_24ghz);
	}
}
}
