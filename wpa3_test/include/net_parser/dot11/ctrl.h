#pragma once
#include <cstddef>
#include <cstdint>
#include "net_parser/mac_addr.h"
#include "net_parser/dot11/common.h"

// Control frame structures for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {

// PS-Poll frame layout - IEEE 802.11-2024, Section 9.3.1.5, Figure 9-61
// FC(2) + AID(2) + BSSID(6) + TA(6) = 16 bytes.
// bssid/ta share the same byte offsets as MgmtHdr::addr1/addr2.
struct [[gnu::packed]] PsPollHdr {
	uint16_t fc;
	uint16_t aid;                  // Association ID (B13:B0 used; B15:B14 = 1)
	MacAddr  bssid;                // A1 - BSSID of the AP
	MacAddr  ta;                   // A2 - transmitter address (STA)
};
static_assert(sizeof(PsPollHdr) == 16);
static_assert(offsetof(PsPollHdr, bssid) == offsetof(MgmtHdr, addr1));
static_assert(offsetof(PsPollHdr, ta)    == offsetof(MgmtHdr, addr2));

}
