#include "scan/active/scan_active.h"
#include "net_parser/dot11/dot11_defs.h"
#include "config/Actor_Config/actor_keys.h"
#include "net_parser/channel_defs.h"
using namespace std;
namespace wpa3_tester::scan {
RSNCapFlags parse_rsn_caps(const uint16_t caps) {
	return {
		.mfp_capable = static_cast<bool>(caps & dot11::RSN_CAPS_MFP_CAPABLE),
		.mfp_required = static_cast<bool>(caps & dot11::RSN_CAPS_MFP_REQUIRED),
		.ocvc = static_cast<bool>(caps & dot11::RSN_CAPS_OCVC),
	};
}
void set_role_flags(Actor_Config_external &cfg, const bool is_ap) {
	cfg.set(BK::AP, is_ap);
	cfg.set(BK::STA, !is_ap);
	cfg.set(BK::managed, false);
	cfg.set(BK::monitor, false);
}
void set_freq_flags(Actor_config &cfg, const uint16_t freq) {
	if(freq == 0) return;
	try { cfg.set(SK::channel, to_string(dot11::freq_to_channel(freq))); } catch(...) {}
	switch(dot11::freq_to_band(freq).value_or(WifiBand::BAND_2_4_or_5)) {
	case WifiBand::BAND_2_4: cfg.set(BK::GHz2_4, true); break;
	case WifiBand::BAND_5:   cfg.set(BK::GHz5,   true); break;
	case WifiBand::BAND_6:   cfg.set(BK::GHz6,   true); break;
	default: break;
	}
}
void fill_caps_from_ies(const uint8_t *ies, const size_t ies_len, const int8_t signal, const uint16_t freq,
                        Actor_Config_external &cfg) {
	if(signal != 0) cfg.set(SK::signal, to_string(signal));
	set_freq_flags(cfg, freq);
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
}
