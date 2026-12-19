#pragma once
#include <cstdint>
#include "net_parser/dot11/common.h"
#include "net_parser/mac_addr.h"

// Control frame structures for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {
// BAR/BA Control field bits (IEEE 802.11-2020, Figure 9-37)
static constexpr uint16_t BAR_CTRL_COMPRESSED = 0x0004; // compressed bitmap (bit 2)
static constexpr uint16_t BAR_CTRL_TID_SHIFT = 12;		// TID occupies bits 15:12
// Compressed Block Ack Bitmap length: 8 or 32 octets (64 or 256 bits),
// selected by Fragment Number subfield B2-B1 (IEEE 802.11-2024, Table 9-38)
static constexpr size_t BLOCK_ACK_BITMAP_SIZE_64 = 8;
static constexpr size_t BLOCK_ACK_BITMAP_SIZE_256 = 32;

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

// BAR / BA fixed header: CtrlHdr + BAR/BA Control + Starting Sequence Control
// IEEE 802.11-2020, Figure 9-37 / Figure 9-38
struct BARHdr {
	CtrlHdr ctrl;
	uint16_t bar_ctrl{};
	uint16_t ssc{};
};

static_assert(sizeof(BARHdr) == 20);
}
