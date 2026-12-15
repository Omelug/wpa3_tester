#include "net_parser/tcp_defs.h"
#include <algorithm>
#include <cassert>
#include <cstring>
#include "net_parser/byte_order.h"
#include "net_parser/checksum.h"

namespace wpa3_tester::tcp {

std::vector<uint8_t> make_segment(
	const ipv4::Address &src, const ipv4::Address &dst,
	const SegmentFields &fields,
	const std::span<const uint8_t> payload) {
	const size_t segment_size = sizeof(Header) + payload.size();
	assert(segment_size <= std::numeric_limits<uint16_t>::max());
	std::vector<uint8_t> segment(segment_size, 0);
	const Header header{
		.src_port = byte_order::to_be(fields.src_port),
		.dst_port = byte_order::to_be(fields.dst_port),
		.seq_num = byte_order::to_be(fields.seq_num),
		.ack_num = byte_order::to_be(fields.ack_num),
		.data_offset = DATA_OFFSET_BYTE,
		.flags = fields.flags,
		.window = byte_order::to_be(fields.window),
		.checksum = {},
		.urgent_ptr = byte_order::to_be(fields.urgent_ptr),
	};
	std::memcpy(segment.data(), &header, sizeof(header));
	std::ranges::copy(payload, segment.begin() + static_cast<ptrdiff_t>(sizeof(Header)));

	const auto pseudo = ipv4::make_pseudo_header(
		src, dst, ipv4::PROTO_TCP, static_cast<uint16_t>(segment_size));
	std::vector<uint8_t> checksum_data;
	checksum_data.reserve(pseudo.size() + segment.size());
	checksum_data.insert(checksum_data.end(), pseudo.begin(), pseudo.end());
	checksum_data.insert(checksum_data.end(), segment.begin(), segment.end());
	const auto tcp_checksum = checksum::internet_checksum(checksum_data);
	byte_order::store_be(segment, offsetof(Header, checksum), tcp_checksum);
	return segment;
}

}
