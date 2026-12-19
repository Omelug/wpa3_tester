#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>
#include "net_parser/byte_order.h"

// Radiotap header definitions and helpers.
// Source: https://www.radiotap.org/fields/defined
namespace wpa3_tester::radiotap {
enum FieldIndex : unsigned {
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

// https://www.radiotap.org/fields/Flags.html
enum Flags : uint8_t {
	F_FCS = 0x10,
	F_BADFCS = 0x40,
	F_FRAG = 0x08,
	F_DATAPAD = 0x20,
};

constexpr uint8_t VERSION = 0;			// only one radiotap version has ever been defined
constexpr size_t RT_HDR_SIZE = 8;		// version + pad + it_len + first it_present word
constexpr size_t RT_PRESENT_OFFSET = 4; // first it_present word starts right after it_len
constexpr size_t RT_TSFT_SIZE = sizeof(uint64_t);
// Vendor namespace block layout: OUI(3) + sub_namespace(1) + skip_length(2)
// https://www.radiotap.org/fields/Vendor%20Namespace.html
constexpr size_t VENDOR_NS_ALIGN = 2;
constexpr size_t VENDOR_NS_SKIP_OFF = 4; // offset of skip_length (u16 LE) within the block
constexpr size_t VENDOR_NS_HDR_SIZE = 6; // OUI(3) + sub_namespace(1) + skip_length(2)
// TX flags for injection (https://www.radiotap.org/fields/TX%20flags.html)
constexpr uint16_t TX_NOACK = 0x0008; // don't wait for ACK
constexpr uint16_t TX_NOSEQ = 0x0010; // preserve sequence number (kernel >= 5.9)
constexpr uint16_t TX_ORDER = 0x0020; // don't reorder relative to other injected frames
constexpr uint16_t TX_DEFAULT = TX_NOACK | TX_ORDER;

enum PresentFlags : uint32_t {
	RT_TSFT = 1u << TSFT,
	RT_FLAGS = 1u << FLAGS,
	RT_CHANNEL = 1u << CHANNEL,
	RT_DBM_ANTSIGNAL = 1u << DBM_ANTSIGNAL,
	RT_RADIOTAP_NS = 1u << RADIOTAP_NAMESPACE,
	RT_VENDOR_NS = 1u << VENDOR_NAMESPACE,
	RT_EXT = 1u << EXT,
};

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

// ----- helpers -----
template<size_t N, size_t M>
constexpr std::array<uint8_t, N + M> concat(const std::array<uint8_t, N> &a, const std::array<uint8_t, M> &b) {
	std::array<uint8_t, N + M> r{};
	for(size_t i = 0; i < N; ++i) { r[i] = a[i]; }
	for(size_t i = 0; i < M; ++i) { r[N + i] = b[i]; }
	return r;
}

template<size_t N, size_t M, size_t... Ns>
constexpr auto concat(
	const std::array<uint8_t, N> &a, const std::array<uint8_t, M> &b, const std::array<uint8_t, Ns> &...rest) {
	return concat(concat(a, b), rest...);
}

// 4-byte LE it_present word with a single field bit set
constexpr std::array<uint8_t, 4> it_present(const unsigned field) {
	return byte_order::to_le<uint32_t>(uint32_t{ 1 } << field);
}

// 2-byte LE TX_FLAGS field value
constexpr std::array<uint8_t, 2> tx_flags(const uint16_t v) { return byte_order::to_le(v); }

// 1-byte Flags field value
constexpr std::array<uint8_t, 1> rt_flags(const uint8_t v) { return { v }; }

// ----- injection headers -----
// Injection header with TX_FLAGS=v (it_len = RT_HDR_SIZE + 2)
constexpr size_t TX_HDR_LEN = RT_HDR_SIZE + sizeof(uint16_t);
constexpr auto TX_INJECT_HDR = concat(std::array<uint8_t, 2>{ VERSION, 0x00 }, byte_order::to_le<uint16_t>(TX_HDR_LEN),
	it_present(TX_FLAGS), tx_flags(TX_DEFAULT));

// Runtime version of TX_INJECT_HDR: build a TX inject header with arbitrary flags
inline std::array<uint8_t, TX_HDR_LEN> make_tx_inject_hdr(const uint16_t flags) {
	return concat(std::array<uint8_t, 2>{ VERSION, 0x00 },
		byte_order::to_le<uint16_t>(TX_HDR_LEN),
		it_present(TX_FLAGS),
		tx_flags(flags));
}

// Injection header with Flags=FRAG|DATAPAD (it_len = RT_HDR_SIZE + 1)
constexpr auto MINIMAL_INJECT_HDR = concat(std::array<uint8_t, 2>{ VERSION, 0x00 },
	byte_order::to_le<uint16_t>(RT_HDR_SIZE + sizeof(uint8_t)), it_present(FLAGS), rt_flags(F_FRAG | F_DATAPAD));

inline std::string_view to_string(const int field_id) {
	const auto it = field_names.find(field_id);
	return it != field_names.end() ? it->second : "<invalid radiotap field>";
}

// return the radiotap header length (little-endian it_len at offset 2). 0 if too short
inline uint16_t get_rt_len(const std::span<const uint8_t> raw) {
	if(raw.size() < RT_HDR_SIZE) { return 0; }
	return byte_order::load_le<uint16_t>(raw.data() + 2);
}

inline uint16_t get_rt_len(const std::vector<uint8_t> &raw) { return get_rt_len(std::span(raw.data(), raw.size())); }

// returns the byte offset of a standard radiotap field within raw, if present and in-bounds
std::optional<size_t> field_offset(std::span<const uint8_t> raw, size_t rt_len, unsigned target_field);

inline std::optional<size_t> field_offset(
	const std::vector<uint8_t> &raw, const size_t rt_len, const unsigned target_field) {
	return field_offset(std::span(raw.data(), raw.size()), rt_len, target_field);
}

// return dBm signal strength from DBM_ANTSIGNAL; 0 = field absent
int8_t get_signal(const std::vector<uint8_t> &raw, uint16_t rt_len);
// return channel frequency (MHz) from CHANNEL field; 0 = field absent
uint16_t get_channel_freq(const std::vector<uint8_t> &raw, uint16_t rt_len);
}
