#include "net_parser/ipv6_defs.h"
#include <array>
#include <cassert>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <arpa/inet.h>
#include "net_parser/byte_order.h"

namespace wpa3_tester::ipv6 {

Address parse_address(const std::string_view text) {
	Address addr{};
	const std::string value(text);
	if(inet_pton(AF_INET6, value.c_str(), addr.data()) != 1)
		throw std::invalid_argument("ipv6::parse_address: invalid IPv6 address");
	return addr;
}

std::vector<uint8_t> make_header(
	const Address &src, const Address &dst,
	const uint16_t payload_len, const NextHeader next_header, const uint8_t hop_limit) {
	const Header header{
		.version_tc_flow = { VERSION_TC_FLOW },
		.payload_length = byte_order::to_be(payload_len),
		.next_header = next_header,
		.hop_limit = hop_limit,
		.src = src,
		.dst = dst,
	};
	std::vector<uint8_t> bytes(sizeof(Header));
	std::memcpy(bytes.data(), &header, sizeof(header));
	return bytes;
}

std::vector<uint8_t> make_packet(
	const Address &src, const Address &dst,
	const NextHeader next_header, const std::span<const uint8_t> payload,
	const uint8_t hop_limit) {
	assert(payload.size() <= std::numeric_limits<uint16_t>::max());
	const auto hdr = make_header(
		src, dst, static_cast<uint16_t>(payload.size()), next_header, hop_limit);
	std::vector<uint8_t> packet;
	packet.reserve(hdr.size() + payload.size());
	packet.insert(packet.end(), hdr.begin(), hdr.end());
	packet.insert(packet.end(), payload.begin(), payload.end());
	return packet;
}

std::vector<uint8_t> make_pseudo_header(
	const Address &src, const Address &dst,
	const uint32_t upper_layer_len, const NextHeader next_header) {
	const PseudoHeader pseudo{
		.src = src,
		.dst = dst,
		.length = byte_order::to_be(upper_layer_len),
		.zero = {},
		.next_header = next_header,
	};
	std::array<uint8_t, sizeof(PseudoHeader)> bytes{};
	std::memcpy(bytes.data(), &pseudo, sizeof(pseudo));
	return { bytes.begin(), bytes.end() };
}

}
