#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>
#include "net_parser/dot11/common.h"

// Management frame fixed-field types and sizes for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {
// Capability Information field bits (non-DMG STA) - IEEE 802.11-2024, Section 9.4.1.4, Figure 9-140
// NOTE: incomplete, only values used in this project
enum CapInfo : uint16_t {
	CAP_ESS = uint16_t{ 1 } << 0,			   // B0  - Extended Service Set (AP mode)
	CAP_SHORT_PREAMBLE = uint16_t{ 1 } << 5,   // B5  - Short Preamble
	CAP_SHORT_SLOT_TIME = uint16_t{ 1 } << 10, // B10 - Short Slot Time (802.11g)
	CAP_APSD = uint16_t{ 1 } << 11,			   // B11 - Automatic Power Save Delivery
};

// QoS Info field, non-AP STA format - IEEE 802.11-2024, Section 9.4.1.17, Figure 9-156
// NOTE: incomplete, only values used in this project
enum QosInfo : uint8_t {
	QOS_INFO_UAPSD_AC_MASK = 0x0F, // bits 0-3: per-AC U-APSD flags (AC_VO, AC_VI, AC_BK, AC_BE)
};

// Fixed-field scalar types - IEEE 802.11-2024, Section 9.4.1
using Timestamp = uint64_t;		 // 9.4.1.10 - microseconds since BSS start
using BeaconInterval = uint16_t; // 9.4.1.3  - TUs between target beacon tx times
using ListenInterval = uint16_t; // 9.4.1.6  - beacon intervals between STA wake-ups
using AID = uint16_t;			 // 9.4.1.8  - association identifier

// Management frame fixed-field sizes (bytes before first IE) - IEEE 802.11-2024, Section 9.3.3
// Association Request fixed fields: Capability Information(2)+Listen Interval(2)
// IEEE 802.11-2024, Section 9.3.3.6, Figure 9-130
struct AssocReqFixed {
	CapInfo capabilities;
	ListenInterval listen_interval;
};

static_assert(sizeof(AssocReqFixed) == sizeof(CapInfo) + sizeof(ListenInterval));
static_assert(offsetof(AssocReqFixed, capabilities) == 0);
static_assert(offsetof(AssocReqFixed, listen_interval) == sizeof(CapInfo));
constexpr size_t ASSOC_REQ_FIXED = sizeof(AssocReqFixed);

// Association Response fixed fields: Capability Information(2)+Status(2)+AID(2)
// IEEE 802.11-2024, Section 9.3.3.7, Figure 9-132
struct AssocRespFixed {
	CapInfo capabilities;
	Status status;
	AID aid;
};

static_assert(sizeof(AssocRespFixed) == sizeof(CapInfo) + sizeof(Status) + sizeof(AID));
static_assert(offsetof(AssocRespFixed, capabilities) == 0);
static_assert(offsetof(AssocRespFixed, status) == sizeof(CapInfo));
static_assert(offsetof(AssocRespFixed, aid) == sizeof(CapInfo) + sizeof(Status));
constexpr size_t ASSOC_RESP_FIXED = sizeof(AssocRespFixed);

// Deauthentication/Disassociation fixed field: Reason Code(2)
// IEEE 802.11-2024, Section 9.3.3.13, Figure 9-136
struct DeauthFixed {
	ReasonCode reason;
};

static_assert(sizeof(DeauthFixed) == sizeof(ReasonCode));
constexpr size_t REASSOC_REQ_FIXED = sizeof(CapInfo) + sizeof(ListenInterval) + MacAddr::len;
constexpr size_t BEACON_FIXED = sizeof(Timestamp) + sizeof(BeaconInterval) + sizeof(CapInfo);

// Beacon/Probe Response fixed fields - IEEE 802.11-2024, Section 9.3.3.3
// NOTE: incomplete, only values used in this project
struct BeaconFixed {
	std::array<uint8_t, sizeof(Timestamp)> timestamp;	  // little-endian microseconds
	std::array<uint8_t, sizeof(BeaconInterval)> interval; // little-endian TUs
	std::array<uint8_t, sizeof(CapInfo)> capabilities;	  // little-endian
};

static_assert(sizeof(BeaconFixed) == BEACON_FIXED);
static_assert(offsetof(BeaconFixed, timestamp) == 0);
static_assert(offsetof(BeaconFixed, interval) == sizeof(Timestamp));
static_assert(offsetof(BeaconFixed, capabilities) == sizeof(Timestamp) + sizeof(BeaconInterval));
static_assert(std::is_trivially_copyable_v<BeaconFixed>);
static_assert(std::is_standard_layout_v<BeaconFixed>);

// HT Operation IE fixed fields - IEEE 802.11-2024, Section 9.4.2.56, Figure 9-280
struct [[gnu::packed]] HtOperationData {
	uint8_t primary_channel;
	uint8_t info1; // bits 0-1 = HtSecChanOffset (see channel_defs.h)
};

static_assert(offsetof(HtOperationData, primary_channel) == 0);
static_assert(offsetof(HtOperationData, info1) == 1);
// --------- helpers ----------------
// Build a raw 802.11 Deauthentication frame (no radiotap).
// IEEE 802.11-2024, Section 9.3.3.13
std::vector<uint8_t> make_deauth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid);
// Build a raw 802.11 Authentication frame (no radiotap).
// IEEE 802.11-2024, Section 9.3.3.12
std::vector<uint8_t> make_auth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid, AuthAlg alg, AuthSeq seq,
	Status status = STATUS_SUCCESS);
// Build a raw 802.11 Association Response frame (no radiotap, no IEs).
// IEEE 802.11-2024, Section 9.3.3.7
std::vector<uint8_t> make_assoc_resp(
	const MacAddr &dst, const MacAddr &src, const MacAddr &bssid, CapInfo caps, Status status, AID aid = 0);
// Build a raw 802.11 Association Request frame (no radiotap).
// Includes standard 802.11b/g Supported Rates IE; pass empty rsn_ie to omit RSN.
// IEEE 802.11-2024, Section 9.3.3.6
std::vector<uint8_t> make_assoc_req(
	const MacAddr &dst, const MacAddr &src, std::string_view ssid, std::span<const uint8_t> rsn_ie = {});
// Read/write the timestamp fixed field of a raw 802.11 beacon (no radiotap).
// Returns 0 / does nothing when the frame is shorter than MgmtHdr + BeaconFixed.
// IEEE 802.11-2024, Section 9.3.3.3, Figure 9-128
uint64_t get_beacon_timestamp(std::span<const uint8_t> frame);
void set_beacon_timestamp(std::span<uint8_t> frame, uint64_t timestamp);
}
