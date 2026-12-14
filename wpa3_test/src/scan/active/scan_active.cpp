#include "scan/active/scan_active.h"

#include "config/Actor_Config/actor_keys.h"
#include "logger/log.h"
#include "net_parser/channel_defs.h"
#include "net_parser/dot11_defs.h"
using namespace std;
using namespace filesystem;
using namespace Tins;
using namespace chrono;

namespace wpa3_tester::scan {
// ----------- Fill Actor_Config ------------------
void apply_radiotap(PDU &pdu, Actor_Config_external &cfg) {
	const auto *rt = pdu.find_pdu<RadioTap>();
	if(!rt) return;
	try {
		cfg.set(SK::signal, to_string(rt->dbm_signal()));
	} catch(const exception &e) { log(LogLevel::WARNING, "apply_radiotap: signal option not found: {}", e.what()); }
	try {
		const int freq = rt->channel_freq();
		if(freq > 0) {
			cfg.set(SK::channel, to_string(dot11::freq_to_channel(freq)));
			if(freq >= dot11::FREQ_2_4_MIN && freq <= dot11::FREQ_2_4_MAX) cfg.set(BK::GHz2_4, true);
			if(freq >= dot11::FREQ_5_MIN   && freq <= dot11::FREQ_5_MAX)   cfg.set(BK::GHz5,   true);
			if(freq >= dot11::FREQ_6_MIN   && freq <= dot11::FREQ_6_MAX)   cfg.set(BK::GHz6,   true);
		}
	} catch(const exception &e) { log(LogLevel::WARNING, "apply_radiotap: channel option not found: {}", e.what()); }
}

RSNCapFlags parse_rsn_caps(const uint16_t caps) {
	return { // 80211-2024 / 9.4.2.23.4 RSN Capabilities
		.mfp_capable = static_cast<bool>(caps & 1u << 7),
		.mfp_required = static_cast<bool>(caps & 1u << 6),
		.ocvc = static_cast<bool>(caps & 1u << 14)
	};
}

void set_role_flags(Actor_Config_external &cfg, const bool is_ap) {
	cfg.set(BK::AP, is_ap);
	cfg.set(BK::STA, !is_ap);
	cfg.set(BK::managed, false);
	cfg.set(BK::monitor, false);
}

bool parse_beacon_protection(const Dot11ManagementFrame &mgmt) {
	const auto *opt = mgmt.search_option(Dot11::OptionTypes::EXT_CAP);
	if(!opt) return false;

	const auto data = opt->data_ptr();
	const size_t data_size = opt->data_size();

	// 80211-2024 / 9.4.2.25 Extended RSN Capabilities

	// get id 84
	constexpr size_t byte_idx = 84 / 8;			 // 10
	constexpr uint8_t bit_mask = 1u << (84 % 8); // 1 << 4 = 0x10

	if(data_size > byte_idx) { return (data[byte_idx] & bit_mask) != 0; }
	return false;
}

void apply_ht_vht_he(const Dot11ManagementFrame &mgmt, Actor_Config_external &cfg) {
	using OT = Dot11ManagementFrame::OptionTypes;

	// HT Capabilities (IE 45) -> 802.11n
	const bool has_ht = mgmt.search_option(OT::HT_CAPABILITY) != nullptr;
	cfg.set(BK::w80211n, has_ht);

	if(has_ht) {
		// HT Operation (IE 61): byte 1 bits 0-1 = secondary channel offset
		// 0=none(HT20), 1=above(HT40+), 3=below(HT40-)
		const auto *ht_op = mgmt.search_option(OT::HT_OPERATION);
		if(ht_op && ht_op->data_size() >= 2) {
			switch(ht_op->data_ptr()[1] & 0x03) {
			case 1: cfg.set(SK::ht_mode, "HT40+"); break;
			case 3: cfg.set(SK::ht_mode, "HT40-"); break;
			default: cfg.set(SK::ht_mode, "HT20"); break;
			}
		} else {
			cfg.set(SK::ht_mode, "HT20");
		}
	}

	// VHT Capabilities (IE 191) -> 802.11ac
	cfg.set(BK::w80211ac, mgmt.search_option(OT::VHT_CAP) != nullptr);

	// HE Capabilities: extension element (IE 255, ext ID 35) -> 802.11ax
	// Iterate all options to find the multi-occurrence extension element.
	bool has_he = false;
	for(const auto &opt: mgmt.options()) {
		if(opt.option() == static_cast<OT>(255) && opt.data_size() > 0 && opt.data_ptr()[0] == 35) {
			has_he = true;
			break;
		}
	}
	cfg.set(BK::w80211ax, has_he);
}
void fill_caps_from_ies(const uint8_t *ies, const size_t ies_len, const int8_t signal, const uint16_t freq,
                        Actor_Config_external &cfg) {
	if(signal != 0) cfg.set(SK::signal, to_string(signal));
	if(freq != 0) {
		try { cfg.set(SK::channel, to_string(dot11::freq_to_channel(freq))); } catch(...) {}
		if(freq >= dot11::FREQ_2_4_MIN && freq <= dot11::FREQ_2_4_MAX)      cfg.set(BK::GHz2_4, true);
		else if(freq >= dot11::FREQ_5_MIN && freq <= dot11::FREQ_5_MAX)     cfg.set(BK::GHz5,   true);
		else if(freq >= dot11::FREQ_6_MIN && freq <= dot11::FREQ_6_MAX)     cfg.set(BK::GHz6,   true);
	}
	// HT Caps -> w80211n; HT Operation byte[1] bits 0-1 -> ht_mode
	const bool has_ht = !dot11::find_ie(ies, ies_len, dot11::IE_HT_CAPS).empty();
	cfg.set(BK::w80211n, has_ht);
	if(has_ht) {
		const auto ht_op = dot11::find_ie(ies, ies_len, dot11::IE_HT_OPERATION);
		dot11::HtSecChanOffset sec_chan = dot11::HT_SEC_CHAN_NONE;
		if(ht_op.size() >= sizeof(dot11::HtOperationData)) {
			const auto *d = reinterpret_cast<const dot11::HtOperationData *>(ht_op.data());
			sec_chan = static_cast<dot11::HtSecChanOffset>(d->info1 & dot11::HT_SEC_CHAN_MASK);
		}
		cfg.set(SK::ht_mode, string(dot11::to_string(sec_chan)));
	}
	// VHT Caps (IE 191) -> w80211ac; HE Caps (ext IE 35) -> w80211ax
	cfg.set(BK::w80211ac, !dot11::find_ie(ies, ies_len, dot11::IE_VHT_CAPS).empty());
	cfg.set(BK::w80211ax, !dot11::find_ext_ie(ies, ies_len, dot11::IE_EXT_HE_CAPS).empty());
	// RSN IE -> MFP, OCV, WPA_PSK/WPA3_SAE AKM suites
	// Format: Version(2) + GroupCipher(4) + PairwiseCount(2) + Nx4 + AKMCount(2) + Mx4 + Caps(2)
	const auto rsn = dot11::find_ie(ies, ies_len, dot11::IE_RSN);
	if(!rsn.empty()) {
		size_t off = dot11::RSN_VERSION_SIZE + dot11::RSN_GROUP_SIZE;
		if(off + dot11::RSN_COUNT_SIZE <= rsn.size()) {
			const auto pw_n = static_cast<uint16_t>(rsn[off] | (uint16_t{rsn[off + 1]} << 8));
			off += dot11::RSN_COUNT_SIZE + pw_n * dot11::RSN_SUITE_SIZE;
		}
		if(off + dot11::RSN_COUNT_SIZE <= rsn.size()) {
			const auto akm_n = static_cast<uint16_t>(rsn[off] | (uint16_t{rsn[off + 1]} << 8));
			off += dot11::RSN_COUNT_SIZE;
			for(uint16_t i = 0; i < akm_n && off + sizeof(dot11::Akm) <= rsn.size();
			    ++i, off += sizeof(dot11::Akm)) {
				const auto akm = static_cast<dot11::Akm>(
					(uint32_t{rsn[off]} << 24) | (uint32_t{rsn[off + 1]} << 16) |
					(uint32_t{rsn[off + 2]} << 8) | rsn[off + 3]);
				if(akm == dot11::Akm::PSK || akm == dot11::Akm::PSK_FT || akm == dot11::Akm::PSK_SHA256)
					cfg.set(BK::WPA_PSK, true);
				if(akm == dot11::Akm::SAE || akm == dot11::Akm::SAE_FT)
					cfg.set(BK::WPA3_SAE, true);
			}
		}
		if(off + dot11::RSN_CAPS_SIZE <= rsn.size()) {
			const auto caps = static_cast<uint16_t>(rsn[off] | (uint16_t{rsn[off + 1]} << 8));
			const auto f = parse_rsn_caps(caps);
			cfg.set(BK::MFP, f.mfp_capable);
			cfg.set(BK::OCV, f.ocvc);
		}
	}
	// Beacon Protection: Extended Capabilities IE bit 84
	const auto ext_caps = dot11::find_ie(ies, ies_len, dot11::IE_EXTENDED_CAPS);
	cfg.set(BK::beacon_prot,
		ext_caps.size() > dot11::EXTENDED_CAPS_BEACON_PROT_BYTE &&
		(ext_caps[dot11::EXTENDED_CAPS_BEACON_PROT_BYTE] & dot11::EXTENDED_CAPS_BEACON_PROT_MASK) != 0);
}
void apply_rsn(const Dot11ManagementFrame &mgmt, Actor_Config_external &cfg) {
	try {
		const auto rsn = mgmt.rsn_information();
		const auto flags = parse_rsn_caps(rsn.capabilities());
		cfg.set(BK::MFP, flags.mfp_capable);
		cfg.set(BK::OCV, flags.ocvc);
		cfg.set(BK::beacon_prot, parse_beacon_protection(mgmt));

		for(const auto &akm: rsn.akm_cyphers()) {
			if(akm == RSNInformation::PSK || akm == RSNInformation::PSK_FT || akm == RSNInformation::PSK_SHA256)
				cfg.set(BK::WPA_PSK, true);
			if(akm == RSNInformation::SAE_SHA256 || akm == RSNInformation::SAE_FT) cfg.set(BK::WPA3_SAE, true);
		}
	} catch(const exception &e) { log(LogLevel::WARNING, "apply_rsn: RSN information not found: {}", e.what()); }
}
}
