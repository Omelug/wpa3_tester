#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <vector>
#include "net_parser/ipv6_defs.h"

// ICMPv6 definitions and Router Advertisement builder with RDNSS option.
// IETF RFC 4443, Section 2.1 (ICMPv6 message format)
// IETF RFC 4861, Section 4.2 (Router Advertisement message format)
// IETF RFC 8106, Section 5.1 (RDNSS option format)
namespace wpa3_tester::icmpv6 {

// ICMPv6 type numbers - RFC 4443, Section 2.1; RFC 4861, Section 4.1/4.2
// NOTE: incomplete, only values used in this project
enum Type : uint8_t {
	TYPE_ROUTER_ADVERTISEMENT = 134,
};

constexpr uint8_t CODE_ZERO = 0;

// Router Advertisement flags - RFC 4861, Section 4.2
// NOTE: incomplete, only values used in this project
constexpr uint8_t RA_FLAG_OTHER = 0x40; // O bit - other configuration

// Default values used by this project.
// Cur Hop Limit 64 and Router Lifetime 1800 s (3 * default MaxRtrAdvInterval).
constexpr uint8_t  RA_DEFAULT_CUR_HOP_LIMIT   = 64;
constexpr uint16_t RA_DEFAULT_ROUTER_LIFETIME = 1800;

// ICMPv6 Router Advertisements must be sent with IPv6 Hop Limit 255.
// RFC 4861, Section 6.1.2
constexpr uint8_t RA_IPV6_HOP_LIMIT = 255;

// RDNSS option - RFC 8106, Section 5.1, Figure 2
// Type(1)=25 + Length(1) in 8-octet units + Reserved(2) + Lifetime(4) + Addresses(16*n)
constexpr uint8_t  RDNSS_TYPE = 25;
constexpr size_t   RDNSS_OPTION_UNIT = 8; // Length field is in 8-octet units
constexpr uint32_t RDNSS_DEFAULT_LIFETIME = 1800;

// Common ICMPv6 header: Type(1) + Code(1) + Checksum(2)
struct CommonHeader {
	Type type;
	uint8_t code;
	std::array<uint8_t, sizeof(uint16_t)> checksum;
};

// Router Advertisement fixed fields - RFC 4861, Section 4.2
// Type(1)+Code(1)+Checksum(2)+CurHopLimit(1)+Flags(1)+RouterLifetime(2)
// +ReachableTime(4)+RetransTimer(4)
struct RouterAdvertisement {
	CommonHeader common;
	uint8_t cur_hop_limit;
	uint8_t flags;
	std::array<uint8_t, sizeof(uint16_t)> router_lifetime;
	std::array<uint8_t, sizeof(uint32_t)> reachable_time;
	std::array<uint8_t, sizeof(uint32_t)> retrans_timer;
};

// RDNSS option with one IPv6 address - RFC 8106, Section 5.1, Figure 2
struct RdnssOption {
	uint8_t type;
	uint8_t length;
	std::array<uint8_t, sizeof(uint16_t)> reserved;
	std::array<uint8_t, sizeof(uint32_t)> lifetime;
	ipv6::Address address;
};

constexpr uint8_t RDNSS_OPTION_LENGTH = static_cast<uint8_t>(
	sizeof(RdnssOption) / RDNSS_OPTION_UNIT);

static_assert(std::is_standard_layout_v<CommonHeader>);
static_assert(std::is_trivially_copyable_v<CommonHeader>);
static_assert(sizeof(CommonHeader) == 4, "ICMPv6 common header is 4 octets");
static_assert(offsetof(CommonHeader, checksum) == 2);

static_assert(std::is_standard_layout_v<RouterAdvertisement>);
static_assert(std::is_trivially_copyable_v<RouterAdvertisement>);
static_assert(alignof(RouterAdvertisement) == 1);
static_assert(sizeof(RouterAdvertisement) == 16,
	"Router Advertisement fixed fields are 16 octets");
static_assert(offsetof(RouterAdvertisement, common) == 0);
static_assert(offsetof(RouterAdvertisement, cur_hop_limit) == 4);
static_assert(offsetof(RouterAdvertisement, flags) == 5);
static_assert(offsetof(RouterAdvertisement, router_lifetime) == 6);
static_assert(offsetof(RouterAdvertisement, reachable_time) == 8);
static_assert(offsetof(RouterAdvertisement, retrans_timer) == 12);

static_assert(std::is_standard_layout_v<RdnssOption>);
static_assert(std::is_trivially_copyable_v<RdnssOption>);
static_assert(alignof(RdnssOption) == 1);
static_assert(sizeof(RdnssOption) == 24, "RDNSS with one IPv6 address is 24 octets");
static_assert(offsetof(RdnssOption, length) == 1);
static_assert(offsetof(RdnssOption, reserved) == 2);
static_assert(offsetof(RdnssOption, lifetime) == 4);
static_assert(offsetof(RdnssOption, address) == 8);
static_assert(RDNSS_OPTION_LENGTH == 3, "RDNSS length is 3 x 8-octet units");

// Build an ICMPv6 Router Advertisement message with one RDNSS option.
// The ICMPv6 checksum is computed over the IPv6 pseudo-header + message.
// Returns the ICMPv6 message bytes (without the IPv6 header).
std::vector<uint8_t> make_router_advertisement(
	const ipv6::Address &src, const ipv6::Address &dst,
	const ipv6::Address &dns,
	uint16_t router_lifetime = RA_DEFAULT_ROUTER_LIFETIME,
	uint8_t cur_hop_limit = RA_DEFAULT_CUR_HOP_LIMIT,
	uint8_t flags = RA_FLAG_OTHER,
	uint32_t rdnss_lifetime = RDNSS_DEFAULT_LIFETIME);

}
