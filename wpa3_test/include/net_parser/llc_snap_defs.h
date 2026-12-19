#pragma once
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <type_traits>
#include "net_parser/byte_order.h"

// LLC/SNAP encapsulation for IEEE 802.11 MSDUs.
// IEEE 802.11-2024, Annex M, Table M-1 (LPD MSDU header AA-AA-03-00-00-00)
// IETF RFC 1042, Section 3 (SNAP header: DSAP/SSAP=0xAA, Control=0x03,
// OUI=00-00-00, EtherType)
namespace wpa3_tester::llc_snap {

// NOTE: incomplete, only values used in this project
constexpr uint8_t LLC_DSAP_SNAP = 0xAA;
constexpr uint8_t LLC_SSAP_SNAP = 0xAA;
constexpr uint8_t LLC_CTRL_UI = 0x03; // Unnumbered Information
constexpr std::array<uint8_t, 3> SNAP_OUI = { 0x00, 0x00, 0x00 };

constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;
constexpr uint16_t ETHERTYPE_EAPOL = 0x888E;

constexpr std::array<uint8_t, sizeof(uint16_t)> ETHERTYPE_EAPOL_BYTES = byte_order::to_be(ETHERTYPE_EAPOL);
constexpr uint8_t ETHERTYPE_EAPOL_HI = ETHERTYPE_EAPOL_BYTES[0];
constexpr uint8_t ETHERTYPE_EAPOL_LO = ETHERTYPE_EAPOL_BYTES[1];

// Wire layout: LLC header (DSAP + SSAP + Control) followed by SNAP header
// (OUI + EtherType). Fields wider than one octet are kept as byte arrays in
// network byte order so the layout is wire-exact by construction.
struct LlcHeader {
	uint8_t dsap;
	uint8_t ssap;
	uint8_t control;
	bool operator==(const LlcHeader &) const = default;
};

struct SnapHeader {
	std::array<uint8_t, 3> oui;
	std::array<uint8_t, sizeof(uint16_t)> ethertype;
	bool operator==(const SnapHeader &) const = default;
};

struct Header {
	LlcHeader llc;
	SnapHeader snap;
	bool operator==(const Header &) const = default;
};

struct ParsedHeader {
	Header header;
	std::span<const uint8_t> payload;
};

// Parse the LLC/SNAP header at the start of an MSDU payload.
// Returns nullopt if the buffer is shorter than the header.
inline std::optional<ParsedHeader> parse_header(const std::span<const uint8_t> msdu) {
	if(msdu.size() < sizeof(Header)) { return std::nullopt; }
	Header header{};
	std::memcpy(&header, msdu.data(), sizeof(header));
	return ParsedHeader{ .header = header, .payload = msdu.subspan(sizeof(Header)) };
}

constexpr Header make_header(const uint16_t ethertype) {
	return Header{
		.llc = { LLC_DSAP_SNAP, LLC_SSAP_SNAP, LLC_CTRL_UI },
		.snap = { SNAP_OUI, byte_order::to_be(ethertype) },
	};
}

inline constexpr Header HDR_IPV6 = make_header(ETHERTYPE_IPV6);
inline constexpr Header HDR_EAPOL = make_header(ETHERTYPE_EAPOL);

template<typename T>
	requires std::is_trivially_copyable_v<T>
constexpr std::array<uint8_t, sizeof(T)> to_bytes(const T &value) {
	return std::bit_cast<std::array<uint8_t, sizeof(T)>>(value);
}

static_assert(std::is_standard_layout_v<LlcHeader>);
static_assert(std::is_trivially_copyable_v<LlcHeader>);
static_assert(sizeof(LlcHeader) == 3, "LLC header is DSAP+SSAP+Control");
static_assert(offsetof(LlcHeader, ssap) == 1);
static_assert(offsetof(LlcHeader, control) == 2);

static_assert(std::is_standard_layout_v<SnapHeader>);
static_assert(std::is_trivially_copyable_v<SnapHeader>);
static_assert(sizeof(SnapHeader) == 5, "SNAP header is OUI(3)+EtherType(2)");
static_assert(offsetof(SnapHeader, oui) == 0);
static_assert(offsetof(SnapHeader, ethertype) == 3);

static_assert(std::is_standard_layout_v<Header>);
static_assert(std::is_trivially_copyable_v<Header>);
static_assert(alignof(Header) == 1);
static_assert(sizeof(Header) == 8, "LLC(3) + SNAP OUI(3) + EtherType(2)");
static_assert(offsetof(Header, llc) == 0);
static_assert(offsetof(Header, snap) == sizeof(LlcHeader));

constexpr auto EAPOL_HEADER_BYTES = to_bytes(HDR_EAPOL);
static_assert(EAPOL_HEADER_BYTES[offsetof(Header, snap) + offsetof(SnapHeader, ethertype)] == ETHERTYPE_EAPOL_HI);
static_assert(EAPOL_HEADER_BYTES[offsetof(Header, snap) + offsetof(SnapHeader, ethertype) + 1] == ETHERTYPE_EAPOL_LO);

}
