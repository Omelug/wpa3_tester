#include "net_parser/checksum.h"
#include <limits>

namespace wpa3_tester::checksum {

namespace {
constexpr unsigned OCTET_BITS = 8;
constexpr unsigned WORD_BITS = OCTET_BITS * sizeof(uint16_t);
constexpr uint32_t WORD_MASK = std::numeric_limits<uint16_t>::max();
}

uint16_t internet_checksum(const std::span<const uint8_t> data) {
	uint32_t sum = 0;
	size_t i = 0;
	for(; i + 1 < data.size(); i += sizeof(uint16_t)) {
		sum += (static_cast<uint32_t>(data[i]) << OCTET_BITS) | data[i + 1];
	}
	if(i < data.size()) {
		sum += static_cast<uint32_t>(data[i]) << OCTET_BITS;
	}
	while((sum >> WORD_BITS) != 0) {
		sum = (sum & WORD_MASK) + (sum >> WORD_BITS);
	}
	return static_cast<uint16_t>(~sum);
}

}
