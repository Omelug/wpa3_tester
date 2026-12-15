#pragma once
#include <cstddef>
#include <cstdint>
#include "net_parser/mac_addr.h"
#include "net_parser/dot11/common.h"
// Control frame structures for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {
// 2-address control frame header: FC + Duration + RA + TA.
// Shared layout for RTS, CTS, ACK and other short control frames.
// IEEE 802.11-2024, Section 9.3.1.2, Figure 9-41
struct CtrlHdr {
	FrameControl fc;
	uint16_t duration{};
	MacAddr addr1; // RA
	MacAddr addr2; // TA
};
static_assert(sizeof(CtrlHdr) == 16);
}
