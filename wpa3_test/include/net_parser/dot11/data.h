#pragma once
#include <cstdint>
#include <vector>
#include "net_parser/mac_addr.h"

// Data frame builders for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {

// Build a Null Data frame (AP -> STA, FromDS=1).
// Used to wake a power-saving STA by signalling MoreData.
// IEEE 802.11-2024, Section 9.3.2.4 (Null Data frame format)
std::vector<uint8_t> make_null_data(const MacAddr &dst, const MacAddr &ap_mac, bool more_data = true);

}
