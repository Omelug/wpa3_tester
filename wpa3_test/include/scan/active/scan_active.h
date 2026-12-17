#pragma once
#include <cstddef>
#include <cstdint>
#include "config/Actor_Config/Actor_Config_external.h"
namespace wpa3_tester::scan {
// RSN capabilities field (802.11 $9.4.2.24.4), decoded once and shared by ScanAP::to_str()
struct RSNCapFlags {
	bool mfp_capable;
	bool mfp_required;
	bool ocvc;
};
RSNCapFlags parse_rsn_caps(uint16_t caps);
// AP/STA/managed/monitor are mutually exclusive role flags set the same way for every scanned actor
void set_role_flags(Actor_Config_external &cfg, bool is_ap);
// set channel number and GHz band flags from a radiotap frequency; freq=0 is a no-op
void set_freq_flags(Actor_config &cfg, uint16_t freq);
// fill capabilities from a raw IE section: signal/freq/channel/band, HT/VHT/HE, RSN (MFP/OCV/AKMs), beacon protection
// signal=0 or freq=0 means the field was absent in the radiotap header.
void fill_caps_from_ies(const uint8_t *ies, size_t ies_len, int8_t signal, uint16_t freq,
                        Actor_Config_external &cfg);
}
