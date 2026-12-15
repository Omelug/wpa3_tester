#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include "system/wifi_channel.h"
// IEEE 802.11-2024 channel utilities shared between CSA and other components.
namespace wpa3_tester::dot11 {
// Valid channel number ranges per band - IEEE 802.11-2024, Annex E
constexpr uint8_t CH_2_4_MIN =   1; constexpr uint8_t CH_2_4_MAX =  14;
constexpr uint8_t CH_5_MIN_1 =  36; constexpr uint8_t CH_5_MAX_1 =  48;
constexpr uint8_t CH_5_MIN_2 =  52; constexpr uint8_t CH_5_MAX_2 = 144;
constexpr uint8_t CH_5_MIN_3 = 149; constexpr uint8_t CH_5_MAX_3 = 165;
constexpr uint8_t CH_6_MIN   =   1; constexpr uint8_t CH_6_MAX   = 233;
// Frequency bounds per band (MHz) - IEEE 802.11-2024, Annex E
constexpr uint16_t FREQ_2_4_MIN = 2412; constexpr uint16_t FREQ_2_4_MAX = 2484;
constexpr uint16_t FREQ_5_MIN   = 5180; constexpr uint16_t FREQ_5_MAX   = 5885;
constexpr uint16_t FREQ_6_MIN   = 5955; constexpr uint16_t FREQ_6_MAX   = 7115;
// Map frequency (MHz) to WifiBand - IEEE 802.11-2024, Annex E.
inline std::optional<WifiBand> freq_to_band(const int freq) {
	if(freq >= FREQ_2_4_MIN && freq <= FREQ_2_4_MAX) return WifiBand::BAND_2_4;
	if(freq >= FREQ_5_MIN   && freq <= FREQ_5_MAX)   return WifiBand::BAND_5;
	if(freq >= FREQ_6_MIN   && freq <= FREQ_6_MAX)   return WifiBand::BAND_6;
	return std::nullopt;
}
// Map frequency (MHz) to channel number - IEEE 802.11-2024, Annex E.
inline int freq_to_channel(const int freq) {
	if(freq == FREQ_2_4_MAX) return 14;
	if(freq >= FREQ_2_4_MIN && freq <= 2472) {
		const int ch = (freq - 2407) / 5;
		if((freq - 2407) % 5 == 0) return ch;
	}
	if(freq >= FREQ_5_MIN && freq <= FREQ_5_MAX) {
		const int ch = (freq - 5000) / 5;
		if((freq - 5000) % 5 == 0) return ch;
	}
	if(freq >= FREQ_6_MIN && freq <= FREQ_6_MAX) {
		const int ch = (freq - 5950) / 5;
		if((freq - 5950) % 5 == 0) return ch;
	}
	throw std::invalid_argument("Invalid frequency: " + std::to_string(freq));
}
// Map channel number to frequency (MHz) - IEEE 802.11-2024, Annex E.
inline int channel_to_freq(const Channel &ch) {
	if(ch.band == WifiBand::BAND_2_4 || ch.band == WifiBand::BAND_2_4_or_5) {
		if(ch.ch_num == CH_2_4_MAX) return FREQ_2_4_MAX;
		if(ch.ch_num >= CH_2_4_MIN && ch.ch_num < CH_2_4_MAX) return 2407 + ch.ch_num * 5;
	}
	if(ch.band == WifiBand::BAND_5 || ch.band == WifiBand::BAND_2_4_or_5) {
		if(ch.ch_num >= CH_5_MIN_1 && ch.ch_num <= 177) {
			if((ch.ch_num - CH_5_MIN_1) % 4 == 0 || ch.ch_num == 177) return 5000 + ch.ch_num * 5;
		}
	}
	if(ch.band == WifiBand::BAND_6) {
		if(ch.ch_num >= CH_6_MIN && ch.ch_num <= CH_6_MAX) {
			const int freq = 5950 + ch.ch_num * 5;
			if(freq >= FREQ_6_MIN && freq <= FREQ_6_MAX) return freq;
		}
	}
	throw std::invalid_argument("Invalid channel: " + std::to_string(ch.ch_num));
}
// Map 5 GHz primary channel -> VHT 80 MHz center channel.
// IEEE 802.11-2024, Table E-4 (20/80 MHz channel groups, 5 GHz band only).
inline uint8_t vht_center_ch(const uint8_t ch) {
	static constexpr std::array<std::pair<uint8_t, uint8_t>, 6> groups{{
		{ 36, 42 }, { 52, 58 }, { 100, 106 }, { 116, 122 }, { 132, 138 }, { 149, 155 }
	}};
	for(auto [base, center] : groups)
		if(ch >= base && ch < base + 16) return center;
	return ch;
}
// Global Operating Class for a 20 MHz channel - IEEE 802.11-2024, Table E-4 (incomplete).
inline uint8_t get_operating_class(const Channel &ch) {
	if(ch.band == WifiBand::BAND_2_4) return 81;
	const uint8_t n = ch.ch_num;
	if(n >= CH_5_MIN_1 && n <= CH_5_MAX_1) return 115;
	if(n >= CH_5_MIN_2 && n <= 64)         return 118;
	if(n >= 100        && n <= 140)        return 121;
	if(n >= CH_5_MIN_3 && n <= 169)        return 124;
	return n > CH_2_4_MAX ? 115 : 81;
}
// Supported Rates element values - IEEE 802.11-2024, Section 9.4.2.3
// Format: (rate_in_500kbps_units) | (0x80 if BSS basic rate)
constexpr uint8_t RATE_1_5_MBPS      = 0x03; // 1.5 Mbps
constexpr uint8_t RATE_9_MBPS        = 0x12; // 9 Mbps
constexpr uint8_t RATE_11_MBPS_BASIC = 0x96; // 11 Mbps, BSS basic rate
constexpr uint8_t RATE_12_MBPS       = 0x18; // 12 Mbps
// Minimal Supported Rates set accepted by hostapd in Probe Request frames
constexpr std::array PROBE_REQ_RATES = {
	RATE_1_5_MBPS, RATE_9_MBPS, RATE_11_MBPS_BASIC, RATE_12_MBPS
};
// Legacy DSSS/CCK Supported Rates set used by the ath_masker probe request.
constexpr uint8_t RATE_1_MBPS   = 0x02; // 1 Mbps
constexpr uint8_t RATE_2_MBPS   = 0x04; // 2 Mbps
constexpr uint8_t RATE_5_5_MBPS = 0x0B; // 5.5 Mbps
constexpr uint8_t RATE_11_MBPS  = 0x16; // 11 Mbps
constexpr std::array PROBE_REQ_RATES_1_2_5_5_11 = {
	RATE_1_MBPS, RATE_2_MBPS, RATE_5_5_MBPS, RATE_11_MBPS
};
// Secondary Channel Offset field values - IEEE 802.11-2024, Section 9.4.2.57, Table 9-158
// bits 0-1 of HT Operation IE byte[1]
constexpr uint8_t HT_SEC_CHAN_MASK = 0x03;
enum HtSecChanOffset : uint8_t {
	HT_SEC_CHAN_NONE  = 0, // no secondary channel (HT20)
	HT_SEC_CHAN_ABOVE = 1, // secondary above primary (HT40+)
	HT_SEC_CHAN_BELOW = 3, // secondary below primary (HT40-)
};
inline std::string_view to_string(const HtSecChanOffset offset) {
	switch(offset) {
	case HT_SEC_CHAN_ABOVE: return "HT40+";
	case HT_SEC_CHAN_BELOW: return "HT40-";
	default:               return "HT20";
	}
}
}
