#include "net_parser/ipv4_defs.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <arpa/inet.h>
#include "net_parser/byte_order.h"
#include "net_parser/checksum.h"

namespace wpa3_tester::ipv4 {

Address parse_address(const std::string_view text) {
	Address addr{};
	const std::string value(text);
	if(inet_pton(AF_INET, value.c_str(), addr.data()) != 1)
		throw std::invalid_argument("ipv4::parse_address: invalid IPv4 address");
	return addr;
}

std::vector<uint8_t> make_pseudo_header(
	const Address &src, const Address &dst,
	const Protocol protocol, const uint16_t payload_len) {
	const PseudoHeader pseudo{
		.src = src,
		.dst = dst,
		.zero = 0,
		.protocol = protocol,
		.length = byte_order::to_be(payload_len),
	};
	std::array<uint8_t, sizeof(PseudoHeader)> bytes{};
	std::memcpy(bytes.data(), &pseudo, sizeof(pseudo));
	return { bytes.begin(), bytes.end() };
}

std::vector<uint8_t> make_packet(
	const Address &src, const Address &dst,
	const Protocol protocol, const uint16_t identification,
	const std::span<const uint8_t> payload,
	const uint8_t ttl, const uint16_t flags_frag) {
	assert(payload.size() <= std::numeric_limits<uint16_t>::max() - sizeof(Header));
	const auto total_len = static_cast<uint16_t>(sizeof(Header) + payload.size());
	std::vector<uint8_t> packet(sizeof(Header) + payload.size(), 0);
	const Header header{
		.version_ihl = VERSION_IHL,
		.dscp_ecn = 0,
		.total_length = byte_order::to_be(total_len),
		.identification = byte_order::to_be(identification),
		.flags_frag = byte_order::to_be(flags_frag),
		.ttl = ttl,
		.protocol = protocol,
		.checksum = {},
		.src = src,
		.dst = dst,
	};
	std::memcpy(packet.data(), &header, sizeof(header));
	const auto header_checksum = checksum::internet_checksum(
		std::span<const uint8_t>(packet.data(), sizeof(Header)));
	byte_order::store_be(packet, offsetof(Header, checksum), header_checksum);
	std::ranges::copy(payload, packet.begin() + static_cast<ptrdiff_t>(sizeof(Header)));
	return packet;
}

}
