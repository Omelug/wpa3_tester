#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>
#include "net_parser/dot11/common.h"
// Management frame fixed-field types and sizes for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {
// Capability Information field bits (non-DMG STA) - IEEE 802.11-2024, Section 9.4.1.4, Figure 9-140
// NOTE: incomplete, only values used in this project
enum CapInfo : uint16_t {
	CAP_ESS             = uint16_t{1} << 0,  // B0  - Extended Service Set (AP mode)
	CAP_SHORT_PREAMBLE  = uint16_t{1} << 5,  // B5  - Short Preamble
	CAP_SHORT_SLOT_TIME = uint16_t{1} << 10, // B10 - Short Slot Time (802.11g)
	CAP_APSD            = uint16_t{1} << 11, // B11 - Automatic Power Save Delivery
};
// QoS Info field, non-AP STA format - IEEE 802.11-2024, Section 9.4.1.17, Figure 9-156
// NOTE: incomplete, only values used in this project
enum QosInfo : uint8_t {
	QOS_INFO_UAPSD_AC_MASK = 0x0F, // bits 0-3: per-AC U-APSD flags (AC_VO, AC_VI, AC_BK, AC_BE)
};
// Fixed-field scalar types - IEEE 802.11-2024, Section 9.4.1
using Timestamp      = uint64_t; // 9.4.1.10 - microseconds since BSS start
using BeaconInterval = uint16_t; // 9.4.1.3  - TUs between target beacon tx times
using ListenInterval = uint16_t; // 9.4.1.6  - beacon intervals between STA wake-ups
using AID            = uint16_t; // 9.4.1.8  - association identifier
// Management frame fixed-field sizes (bytes before first IE) - IEEE 802.11-2024, Section 9.3.3
constexpr size_t ASSOC_REQ_FIXED   = sizeof(CapInfo) + sizeof(ListenInterval);
constexpr size_t ASSOC_RESP_FIXED  = sizeof(CapInfo) + sizeof(Status) + sizeof(AID);
constexpr size_t REASSOC_REQ_FIXED = sizeof(CapInfo) + sizeof(ListenInterval) + MacAddr::len;
constexpr size_t BEACON_FIXED      = sizeof(Timestamp) + sizeof(BeaconInterval) + sizeof(CapInfo);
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
std::vector<uint8_t> make_auth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid,
	AuthAlg alg, AuthSeq seq, Status status = STATUS_SUCCESS);
// Build a raw 802.11 Association Response frame (no radiotap, no IEs).
// IEEE 802.11-2024, Section 9.3.3.7
std::vector<uint8_t> make_assoc_resp(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid,
	CapInfo caps, Status status, AID aid = 0);
// Build a raw 802.11 Association Request frame (no radiotap).
// Includes standard 802.11b/g Supported Rates IE; pass empty rsn_ie to omit RSN.
// IEEE 802.11-2024, Section 9.3.3.6
std::vector<uint8_t> make_assoc_req(const MacAddr &dst, const MacAddr &src,
	std::string_view ssid, std::span<const uint8_t> rsn_ie = {});
}
