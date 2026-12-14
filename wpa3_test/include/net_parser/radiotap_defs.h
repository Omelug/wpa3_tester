#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <endian.h>
#include <map>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

// String maps and to_string helpers for radiotap fields.
// Source: https://www.radiotap.org/fields/defined
namespace wpa3_tester::radiotap {

enum FieldIndex {
	TSFT = 0,
	FLAGS = 1,
	RATE = 2,
	CHANNEL = 3,
	FHSS = 4,
	DBM_ANTSIGNAL = 5,
	DBM_ANTNOISE = 6,
	LOCK_QUALITY = 7,
	TX_ATTENUATION = 8,
	DB_TX_ATTENUATION = 9,
	DBM_TX_POWER = 10,
	ANTENNA = 11,
	DB_ANTSIGNAL = 12,
	DB_ANTNOISE = 13,
	RX_FLAGS = 14,
	TX_FLAGS = 15,
	RTS_RETRIES = 16,
	DATA_RETRIES = 17,
	MCS = 19,
	AMPDU_STATUS = 20,
	VHT = 21,
	TIMESTAMP = 22,
	RADIOTAP_NAMESPACE = 29,
	VENDOR_NAMESPACE = 30,
	EXT = 31,
};

enum Flags : uint8_t {
	F_FCS = 0x10,
	F_BADFCS = 0x40,
	F_FRAG = 0x08,
	F_DATAPAD = 0x20,
};

constexpr uint8_t VERSION = 0;
constexpr size_t RT_HDR_SIZE = 8; // version + pad + it_len + first it_present word
constexpr size_t RT_PRESENT_OFFSET = 4; // first it_present word starts right after it_len
constexpr size_t RT_TSFT_SIZE = sizeof(uint64_t);
// Vendor namespace block layout: OUI(3) + sub_namespace(1) + skip_length(2)
// https://www.radiotap.org/fields/Vendor%20Namespace.html
constexpr size_t VENDOR_NS_ALIGN    = 2; // 2-byte alignment
constexpr size_t VENDOR_NS_SKIP_OFF = 4; // offset of skip_length (u16 LE) within the block
constexpr size_t VENDOR_NS_HDR_SIZE = 6; // OUI(3) + sub_namespace(1) + skip_length(2)
inline const std::map<int, std::string_view> field_names = {
	{ TSFT, "TSFT" },
	{ FLAGS, "Flags" },
	{ RATE, "Rate" },
	{ CHANNEL, "Channel" },
	{ FHSS, "FHSS" },
	{ DBM_ANTSIGNAL, "dBm AntennaSignal" },
	{ DBM_ANTNOISE, "dBm AntennaNoise" },
	{ LOCK_QUALITY, "LockQuality" },
	{ TX_ATTENUATION, "TxAttenuation" },
	{ DB_TX_ATTENUATION, "dB TxAttenuation" },
	{ DBM_TX_POWER, "dBm TxPower" },
	{ ANTENNA, "Antenna" },
	{ DB_ANTSIGNAL, "dB AntennaSignal" },
	{ DB_ANTNOISE, "dB AntennaNoise" },
	{ RX_FLAGS, "RxFlags" },
	{ TX_FLAGS, "TxFlags" },
	{ RTS_RETRIES, "RtsRetries" },
	{ DATA_RETRIES, "DataRetries" },
	{ MCS, "MCS" },
	{ AMPDU_STATUS, "A-MPDU Status" },
	{ VHT, "VHT" },
	{ TIMESTAMP, "Timestamp" },
};

inline std::string_view to_string(int field_id) {
	const auto it = field_names.find(field_id);
	return it != field_names.end() ? it->second : "<invalid radiotap field>";
}

// TX flags for injection (https://www.radiotap.org/fields/TX%20flags.html)
constexpr uint16_t TX_NOACK = 0x0008; // don't wait for ACK
constexpr uint16_t TX_NOSEQ = 0x0010; // preserve sequence number (kernel >= 5.9)
constexpr uint16_t TX_ORDER = 0x0020; // don't reorder relative to other injected frames
constexpr uint16_t TX_DEFAULT = TX_NOACK | TX_ORDER;

// Minimal radiotap header for injection - Flags field only.
// it_len=9: 8-byte radiotap header + 1-byte Flags field value.
// it_present bit 1 (Flags) is set; Flags=FRAG|DATAPAD.
inline constexpr std::array<uint8_t, 9> MINIMAL_INJECT_HDR = {
	VERSION,
	0x00, // it_version, it_pad
	0x09,
	0x00, // it_len = 9 (LE)
	static_cast<uint8_t>(1u << FLAGS),
	0x00,
	0x00,
	0x00,									  // it_present: FLAGS bit
	static_cast<uint8_t>(F_FRAG | F_DATAPAD), // Flags field value
};

enum PresentFlags : uint32_t {
	RT_TSFT = 1u << TSFT,
	RT_FLAGS = 1u << FLAGS,
	RT_RADIOTAP_NS = 1u << RADIOTAP_NAMESPACE,
	RT_VENDOR_NS = 1u << VENDOR_NAMESPACE,
	RT_EXT = 1u << EXT,
};

inline uint32_t read_le32(const uint8_t *p) {
	uint32_t w;
	std::memcpy(&w, p, 4);
	return le32toh(w);
}

inline std::optional<std::pair<size_t, size_t>> field_layout(const unsigned field_index) {
	switch(field_index) {
	case TSFT: return std::pair{ 8u, 8u };
	case FLAGS: return std::pair{ 1u, 1u };
	case RATE: return std::pair{ 1u, 1u };
	case CHANNEL: return std::pair{ 2u, 4u };
	case FHSS: return std::pair{ 2u, 2u };
	case DBM_ANTSIGNAL: return std::pair{ 1u, 1u };
	default: return std::nullopt;
	}
}

// Returns the offset of a standard field, if it is present and fits in rt_len.
inline std::optional<size_t> field_offset(
	const std::vector<uint8_t> &raw, const size_t rt_len, const unsigned target_field) {
	constexpr size_t present_word_size = sizeof(PresentFlags);
	if(rt_len < RT_HDR_SIZE || raw.size() < rt_len || raw[0] != VERSION) return std::nullopt;

	std::vector<uint32_t> present_words;
	size_t present_off = RT_PRESENT_OFFSET;
	while(true) {
		if(present_off > rt_len || rt_len - present_off < present_word_size) return std::nullopt;
		const uint32_t word = read_le32(raw.data() + present_off);
		present_words.push_back(word);
		present_off += present_word_size;
		if(!(word & RT_EXT)) break;
	}

	size_t field_off = present_off;
	bool radiotap_namespace = true;
	for(size_t word_idx = 0; word_idx < present_words.size(); ++word_idx) {
		const uint32_t word = present_words[word_idx];
		for(unsigned bit = 0; bit < 32; ++bit) {
			const uint32_t mask = 1u << bit;
			if(!(word & mask)) continue;

			if(bit == RADIOTAP_NAMESPACE) {
				radiotap_namespace = true;
				continue;
			}
			if(bit == VENDOR_NAMESPACE) {
				radiotap_namespace = false;
				field_off = (field_off + VENDOR_NS_ALIGN - 1) & ~(VENDOR_NS_ALIGN - 1);
				if(field_off > rt_len || rt_len - field_off < VENDOR_NS_HDR_SIZE) return std::nullopt;
				const size_t vendor_data_len = raw[field_off + VENDOR_NS_SKIP_OFF]
				                             | (static_cast<size_t>(raw[field_off + VENDOR_NS_SKIP_OFF + 1]) << 8);
				if(vendor_data_len > rt_len - field_off - VENDOR_NS_HDR_SIZE) return std::nullopt;
				field_off += VENDOR_NS_HDR_SIZE + vendor_data_len;
				continue;
			}
			if(mask == RT_EXT || !radiotap_namespace) continue;

			if(word_idx == 0 && bit == target_field)
				return field_off < rt_len ? std::optional{ field_off } : std::nullopt;
			const auto layout = field_layout(bit);
			if(!layout) return std::nullopt;
			field_off = (field_off + layout->first - 1) & ~(layout->first - 1);
			if(field_off > rt_len || layout->second > rt_len - field_off) return std::nullopt;
			field_off += layout->second;
		}
	}
	return std::nullopt;
}

// Returns the radiotap header length from raw frame bytes (little-endian it_len at offset 2).
// Returns 0 if raw is too short to hold a radiotap header.
// it_len: https://www.radiotap.org/ - "length of the whole radiotap header in bytes"
inline uint16_t get_rt_len(const std::vector<uint8_t> &raw) {
	if(raw.size() < RT_HDR_SIZE) return 0;
	return static_cast<uint16_t>(raw[2] | (static_cast<uint16_t>(raw[3]) << 8));
}
// return dBm signal strength from the DBM_ANTSIGNAL field
// 0 = field absent
inline int8_t get_signal(const std::vector<uint8_t> &raw, const uint16_t rt_len) {
	const auto off = field_offset(raw, rt_len, DBM_ANTSIGNAL);
	return off ? static_cast<int8_t>(raw[*off]) : 0;
}

// returns channel frequency (MHz) from the CHANNEL field (first 2 bytes, LE)
// 0 = field absent.
inline uint16_t get_channel_freq(const std::vector<uint8_t> &raw, const uint16_t rt_len) {
	const auto off = field_offset(raw, rt_len, CHANNEL);
	if(!off || *off + 2 > rt_len) return 0;
	return static_cast<uint16_t>(raw[*off] | (static_cast<uint16_t>(raw[*off + 1]) << 8));
}
}
