#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <vector>
#include "net_parser/mac_addr.h"

// Basic A-MSDU subframe builder.
// IEEE 802.11-2024, Section 9.3.2.2.2, Figure 9-123:
// DA(6) + SA(6) + Length(2) + MSDU(variable) + Padding(0..3 octets)
namespace wpa3_tester::dot11 {

struct AmsduSubframeHeader {
	MacAddr da;
	MacAddr sa;
	std::array<uint8_t, sizeof(uint16_t)> length;
};

constexpr size_t AMSDU_PAD_ALIGN = 4; // subframe length multiple of 4 octets
constexpr size_t AMSDU_PAD_MAX = AMSDU_PAD_ALIGN - 1;

static_assert(std::is_standard_layout_v<AmsduSubframeHeader>);
static_assert(std::is_trivially_copyable_v<AmsduSubframeHeader>);
static_assert(alignof(AmsduSubframeHeader) == 1);
static_assert(sizeof(AmsduSubframeHeader) == 14,
	"A-MSDU subframe header is DA(6)+SA(6)+Length(2)");
static_assert(offsetof(AmsduSubframeHeader, da) == 0);
static_assert(offsetof(AmsduSubframeHeader, sa) == MacAddr::len);
static_assert(offsetof(AmsduSubframeHeader, length) == 2 * MacAddr::len);
static_assert(AMSDU_PAD_MAX == 3, "A-MSDU padding is 0..3 octets");

// Return total subframe size including padding (padding omitted for last subframe).
constexpr size_t amsdu_subframe_size(const size_t msdu_len, const bool last) {
	const size_t unpadded = sizeof(AmsduSubframeHeader) + msdu_len;
	if(last) return unpadded;
	return ((unpadded + AMSDU_PAD_MAX) / AMSDU_PAD_ALIGN) * AMSDU_PAD_ALIGN;
}

// Build one Basic A-MSDU subframe.
// IEEE 802.11-2024, Section 9.3.2.2.2, Figure 9-123
std::vector<uint8_t> make_amsdu_subframe(
	const MacAddr &da, const MacAddr &sa,
	std::span<const uint8_t> msdu, bool last = false);

}
