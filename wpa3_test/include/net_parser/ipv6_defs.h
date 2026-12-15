#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

// IPv6 protocol definitions and packet builders.
// IETF RFC 8200, Section 3 (IPv6 header format, Figure 1)
namespace wpa3_tester::ipv6 {

// IPv6 addresses are 128 bits = 16 octets - RFC 8200, Section 3
constexpr size_t ADDR_LEN = 16;
using Address = std::array<uint8_t, ADDR_LEN>;

// IPv6 fixed header fields - RFC 8200, Section 3, Figure 1
constexpr uint8_t VERSION         = 6;
constexpr uint8_t VERSION_SHIFT   = 4;
constexpr uint8_t VERSION_TC_FLOW = static_cast<uint8_t>(VERSION << VERSION_SHIFT);

// Next Header values - IANA Assigned Internet Protocol Numbers; RFC 8200, Section 3
// NOTE: incomplete, only values used in this project
enum NextHeader : uint8_t {
	NEXT_HEADER_ICMPV6 = 58,
};

// IPv6 pseudo-header used by upper-layer checksums.
// RFC 8200, Section 8.1; RFC 4443, Section 2.3 (ICMPv6 pseudo-header)
// Src(16) + Dst(16) + Upper-Layer Packet Length(4) + Zero(3) + Next Header(1)
constexpr size_t PSEUDO_ZERO_SIZE = 3;

// Wire layout: fixed IPv6 header without extension headers (40 octets).
// Multi-octet fields are stored as network-order byte arrays.
struct Header {
	std::array<uint8_t, sizeof(uint32_t)> version_tc_flow;
	std::array<uint8_t, sizeof(uint16_t)> payload_length;
	NextHeader next_header;
	uint8_t hop_limit;
	Address src;
	Address dst;
};

struct PseudoHeader {
	Address src;
	Address dst;
	std::array<uint8_t, sizeof(uint32_t)> length;
	std::array<uint8_t, PSEUDO_ZERO_SIZE> zero;
	NextHeader next_header;
};

static_assert(VERSION_TC_FLOW == 0x60, "IPv6 version 6 in the high nibble");
static_assert(std::is_standard_layout_v<Header>);
static_assert(std::is_trivially_copyable_v<Header>);
static_assert(alignof(Header) == 1);
static_assert(sizeof(Header) == 40, "IPv6 fixed header is 40 octets");
static_assert(offsetof(Header, payload_length) == 4);
static_assert(offsetof(Header, next_header) == 6);
static_assert(offsetof(Header, hop_limit) == 7);
static_assert(offsetof(Header, src) == 8);
static_assert(offsetof(Header, dst) == 24);

static_assert(std::is_standard_layout_v<PseudoHeader>);
static_assert(std::is_trivially_copyable_v<PseudoHeader>);
static_assert(alignof(PseudoHeader) == 1);
static_assert(sizeof(PseudoHeader) == 40, "IPv6 pseudo-header is 40 octets");
static_assert(offsetof(PseudoHeader, dst) == ADDR_LEN);
static_assert(offsetof(PseudoHeader, length) == 2 * ADDR_LEN);
static_assert(offsetof(PseudoHeader, zero) == 2 * ADDR_LEN + sizeof(uint32_t));
static_assert(offsetof(PseudoHeader, next_header) == 39);

// Parse a textual IPv6 address (RFC 4291, Section 2.2) using inet_pton.
// Throws std::invalid_argument when text is not a valid IPv6 address.
Address parse_address(std::string_view text);

// Build the fixed IPv6 header (40 octets, no extension headers).
std::vector<uint8_t> make_header(
	const Address &src, const Address &dst,
	uint16_t payload_len, NextHeader next_header, uint8_t hop_limit);

// Build a complete IPv6 packet: fixed header + payload.
std::vector<uint8_t> make_packet(
	const Address &src, const Address &dst,
	NextHeader next_header, std::span<const uint8_t> payload,
	uint8_t hop_limit);

// Build the IPv6 pseudo-header for upper-layer checksum calculation.
std::vector<uint8_t> make_pseudo_header(
	const Address &src, const Address &dst,
	uint32_t upper_layer_len, NextHeader next_header);

}
