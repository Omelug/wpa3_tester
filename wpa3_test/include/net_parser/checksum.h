#pragma once
#include <cstdint>
#include <span>

namespace wpa3_tester::checksum {

// Internet checksum over a byte buffer.
// IETF RFC 1071, Section 4.1 (sum of 16-bit one's complement words)
uint16_t internet_checksum(std::span<const uint8_t> data);

}
