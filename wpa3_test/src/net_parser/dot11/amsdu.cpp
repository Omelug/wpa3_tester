#include "net_parser/dot11/amsdu.h"
#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>
#include "net_parser/byte_order.h"

namespace wpa3_tester::dot11 {

std::vector<uint8_t> make_amsdu_subframe(
	const MacAddr &da, const MacAddr &sa,
	const std::span<const uint8_t> msdu, const bool last) {
	assert(msdu.size() <= std::numeric_limits<uint16_t>::max());
	const size_t total = amsdu_subframe_size(msdu.size(), last);
	std::vector<uint8_t> subframe(total, 0);
	const AmsduSubframeHeader header{
		.da = da,
		.sa = sa,
		.length = byte_order::to_be(static_cast<uint16_t>(msdu.size())),
	};
	std::memcpy(subframe.data(), &header, sizeof(header));
	std::ranges::copy(msdu, subframe.begin() + static_cast<ptrdiff_t>(sizeof(AmsduSubframeHeader)));
	return subframe;
}

}
