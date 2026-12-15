#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <type_traits>
#include <vector>
#include "net_parser/ipv4_defs.h"

// TCP protocol definitions and segment builder.
// IETF RFC 9293, Section 3.1 (TCP header format)
namespace wpa3_tester::tcp {

constexpr uint8_t DATA_OFFSET_WORDS = 5; // 5 x 32-bit words = 20 octets
constexpr uint8_t DATA_OFFSET_SHIFT = 4;
constexpr uint8_t DATA_OFFSET_BYTE = static_cast<uint8_t>(
	DATA_OFFSET_WORDS << DATA_OFFSET_SHIFT); // 0x50

// Control flags in byte 13 - RFC 9293, Section 3.1, Figure 1
// NOTE: incomplete, only values used in this project
enum Flags : uint8_t {
	FLAG_SYN = 0x02,
};

constexpr uint16_t WINDOW_MAX = std::numeric_limits<uint16_t>::max();

// Wire layout: TCP fixed header without options (20 octets).
// Multi-octet fields are stored as network-order byte arrays.
struct Header {
	std::array<uint8_t, sizeof(uint16_t)> src_port;
	std::array<uint8_t, sizeof(uint16_t)> dst_port;
	std::array<uint8_t, sizeof(uint32_t)> seq_num;
	std::array<uint8_t, sizeof(uint32_t)> ack_num;
	uint8_t data_offset;
	uint8_t flags;
	std::array<uint8_t, sizeof(uint16_t)> window;
	std::array<uint8_t, sizeof(uint16_t)> checksum;
	std::array<uint8_t, sizeof(uint16_t)> urgent_ptr;
};

static_assert(DATA_OFFSET_BYTE == 0x50, "TCP data offset 5 words");
static_assert(std::is_standard_layout_v<Header>);
static_assert(std::is_trivially_copyable_v<Header>);
static_assert(alignof(Header) == 1);
static_assert(sizeof(Header) == 20, "TCP header without options is 20 octets");
static_assert(offsetof(Header, dst_port) == 2);
static_assert(offsetof(Header, seq_num) == 4);
static_assert(offsetof(Header, ack_num) == 8);
static_assert(offsetof(Header, data_offset) == 12);
static_assert(offsetof(Header, flags) == 13);
static_assert(offsetof(Header, window) == 14);
static_assert(offsetof(Header, checksum) == 16);
static_assert(offsetof(Header, urgent_ptr) == 18);

struct SegmentFields {
	uint16_t src_port = 0;
	uint16_t dst_port = 0;
	uint32_t seq_num = 0;
	uint32_t ack_num = 0;
	uint8_t  flags = FLAG_SYN;
	uint16_t window = WINDOW_MAX;
	uint16_t urgent_ptr = 0;
};

// Build a TCP segment (header + payload) and fill in the checksum using the
// IPv4 pseudo-header (src, dst, protocol=TCP, TCP length).
// IETF RFC 9293, Section 3.1
std::vector<uint8_t> make_segment(
	const ipv4::Address &src, const ipv4::Address &dst,
	const SegmentFields &fields,
	std::span<const uint8_t> payload = {});

}
