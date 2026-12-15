#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

// IPv4 protocol definitions and packet builder.
// IETF RFC 791, Section 3.1 (IPv4 header format)
namespace wpa3_tester::ipv4 {

constexpr size_t ADDR_LEN = 4;
using Address = std::array<uint8_t, ADDR_LEN>;

// IPv4 fixed header fields - RFC 791, Section 3.1
constexpr uint8_t VERSION          = 4;
constexpr uint8_t VERSION_SHIFT    = 4;
constexpr uint8_t IHL_WORDS_NO_OPT = 5; // 5 x 32-bit words = 20 octets
constexpr uint8_t VERSION_IHL      = static_cast<uint8_t>(
	(VERSION << VERSION_SHIFT) | IHL_WORDS_NO_OPT);

// Protocol values - IANA Assigned Internet Protocol Numbers; RFC 791, Section 3.1
// NOTE: incomplete, only values used in this project
enum Protocol : uint8_t {
	PROTO_TCP = 6,
};

// Flags field bits - RFC 791, Section 3.1 (bit 0 = reserved, bit 1 = DF, bit 2 = MF)
constexpr uint16_t FLAG_DF = 0x4000;

// Default TTL - RFC 1122, Section 3.2.1.2 (recommended default 64)
constexpr uint8_t DEFAULT_TTL = 64;

// Wire layout: fixed IPv4 header without options (20 octets).
// Multi-octet fields are stored as network-order byte arrays.
struct Header {
	uint8_t version_ihl;
	uint8_t dscp_ecn;
	std::array<uint8_t, sizeof(uint16_t)> total_length;
	std::array<uint8_t, sizeof(uint16_t)> identification;
	std::array<uint8_t, sizeof(uint16_t)> flags_frag;
	uint8_t ttl;
	Protocol protocol;
	std::array<uint8_t, sizeof(uint16_t)> checksum;
	Address src;
	Address dst;
};

// IPv4 pseudo-header for TCP checksum.
// IETF RFC 9293, Section 3.1; RFC 793, Section 3.1
// Src(4) + Dst(4) + Zero(1) + Protocol(1) + TCP Length(2) = 12 octets
struct PseudoHeader {
	Address src;
	Address dst;
	uint8_t zero;
	Protocol protocol;
	std::array<uint8_t, sizeof(uint16_t)> length;
};

static_assert(VERSION_IHL == 0x45, "IPv4 version 4, IHL 5");
static_assert(std::is_standard_layout_v<Header>);
static_assert(std::is_trivially_copyable_v<Header>);
static_assert(alignof(Header) == 1);
static_assert(sizeof(Header) == IHL_WORDS_NO_OPT * sizeof(uint32_t),
	"IPv4 header without options is 20 octets");
static_assert(offsetof(Header, dscp_ecn) == 1);
static_assert(offsetof(Header, total_length) == 2);
static_assert(offsetof(Header, identification) == 4);
static_assert(offsetof(Header, flags_frag) == 6);
static_assert(offsetof(Header, ttl) == 8);
static_assert(offsetof(Header, protocol) == 9);
static_assert(offsetof(Header, checksum) == 10);
static_assert(offsetof(Header, src) == 12);
static_assert(offsetof(Header, dst) == 16);

static_assert(std::is_standard_layout_v<PseudoHeader>);
static_assert(std::is_trivially_copyable_v<PseudoHeader>);
static_assert(alignof(PseudoHeader) == 1);
static_assert(sizeof(PseudoHeader) == 12, "IPv4 pseudo-header is 12 octets");
static_assert(offsetof(PseudoHeader, dst) == ADDR_LEN);
static_assert(offsetof(PseudoHeader, zero) == 2 * ADDR_LEN);
static_assert(offsetof(PseudoHeader, protocol) == 2 * ADDR_LEN + 1);
static_assert(offsetof(PseudoHeader, length) == 2 * ADDR_LEN + 2);

// Parse a textual dotted-quad IPv4 address using inet_pton.
// Throws std::invalid_argument on invalid input.
Address parse_address(std::string_view text);

// Build the IPv4 pseudo-header for TCP checksum calculation.
std::vector<uint8_t> make_pseudo_header(
	const Address &src, const Address &dst,
	Protocol protocol, uint16_t payload_len);

// Build a complete IPv4 packet: fixed header + payload.
// Header checksum is computed automatically. flags_frag combines the 3-bit
// flags and 13-bit fragment offset in network byte order.
std::vector<uint8_t> make_packet(
	const Address &src, const Address &dst,
	Protocol protocol, uint16_t identification,
	std::span<const uint8_t> payload,
	uint8_t ttl = DEFAULT_TTL, uint16_t flags_frag = FLAG_DF);

}
