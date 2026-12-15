#include "net_parser/icmpv6_defs.h"
#include <cstring>
#include "net_parser/byte_order.h"
#include "net_parser/checksum.h"

namespace wpa3_tester::icmpv6 {

std::vector<uint8_t> make_router_advertisement(
	const ipv6::Address &src, const ipv6::Address &dst,
	const ipv6::Address &dns,
	const uint16_t router_lifetime,
	const uint8_t cur_hop_limit,
	const uint8_t flags,
	const uint32_t rdnss_lifetime) {
	constexpr size_t msg_size = sizeof(RouterAdvertisement) + sizeof(RdnssOption);
	std::vector<uint8_t> msg(msg_size, 0);
	const RouterAdvertisement ra{
		.common = {
			.type = TYPE_ROUTER_ADVERTISEMENT,
			.code = CODE_ZERO,
			.checksum = {},
		},
		.cur_hop_limit = cur_hop_limit,
		.flags = flags,
		.router_lifetime = byte_order::to_be(router_lifetime),
		.reachable_time = {},
		.retrans_timer = {},
	};
	std::memcpy(msg.data(), &ra, sizeof(ra));

	const RdnssOption rdnss{
		.type = RDNSS_TYPE,
		.length = RDNSS_OPTION_LENGTH,
		.reserved = {},
		.lifetime = byte_order::to_be(rdnss_lifetime),
		.address = dns,
	};
	std::memcpy(msg.data() + sizeof(RouterAdvertisement), &rdnss, sizeof(rdnss));

	const auto pseudo = ipv6::make_pseudo_header(
		src, dst, static_cast<uint32_t>(msg.size()), ipv6::NEXT_HEADER_ICMPV6);
	std::vector<uint8_t> checksum_data;
	checksum_data.reserve(pseudo.size() + msg.size());
	checksum_data.insert(checksum_data.end(), pseudo.begin(), pseudo.end());
	checksum_data.insert(checksum_data.end(), msg.begin(), msg.end());
	const auto icmpv6_checksum = checksum::internet_checksum(checksum_data);
	byte_order::store_be(
		msg,
		offsetof(RouterAdvertisement, common) + offsetof(CommonHeader, checksum),
		icmpv6_checksum);
	return msg;
}

}
