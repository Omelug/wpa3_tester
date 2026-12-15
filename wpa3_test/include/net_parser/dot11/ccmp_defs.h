#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>

// CCMP MPDU format structures.
// IEEE 802.11-2024, Section 12.5.2.2, Figure 12-15 (Expanded CCMP MPDU)
// NOTE: incomplete, only values used in this project
namespace wpa3_tester::dot11 {

// CCMP Header (8 octets): PN0, PN1, Reserved, Key ID octet (with ExtIV/FTM),
// PN2, PN3, PN4, PN5. Bit 5 (ExtIV) of the Key ID octet is always 1 for CCMP.
struct CcmpHeader {
	uint8_t pn0;
	uint8_t pn1;
	uint8_t reserved;
	uint8_t key_id;
	uint8_t pn2;
	uint8_t pn3;
	uint8_t pn4;
	uint8_t pn5;
};

constexpr size_t CCMP_MIC_SIZE = 8; // CCMP-128 MIC field (CCMP-256 is 16 octets)

struct CcmpMic {
	std::array<uint8_t, CCMP_MIC_SIZE> value;
};

static_assert(std::is_standard_layout_v<CcmpHeader>);
static_assert(std::is_trivially_copyable_v<CcmpHeader>);
static_assert(alignof(CcmpHeader) == 1);
static_assert(sizeof(CcmpHeader) == 8, "CCMP Header field is 8 octets");
static_assert(offsetof(CcmpHeader, reserved) == 2);
static_assert(offsetof(CcmpHeader, key_id) == 3);
static_assert(offsetof(CcmpHeader, pn2) == 4);

static_assert(std::is_standard_layout_v<CcmpMic>);
static_assert(std::is_trivially_copyable_v<CcmpMic>);
static_assert(sizeof(CcmpMic) == CCMP_MIC_SIZE, "CCMP-128 MIC is 8 octets");

}
