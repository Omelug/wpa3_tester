#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string_view>
#include "net_parser/mac_addr.h"
// IEEE Std 802.11-2024, Section 9.3.3.2, Table 9-1
// "Valid type and subtype combinations"
namespace wpa3_tester::dot11 {
// Frame Control bit layout - IEEE 802.11-2024, Section 9.2.4.1.3, Figure 9-3
constexpr uint8_t FC_TYPE_SHIFT    = 2;
constexpr uint8_t FC_TYPE_MASK     = 0x03;
constexpr uint8_t FC_SUBTYPE_SHIFT = 4;
constexpr uint8_t FC_SUBTYPE_MASK  = 0x0F;
// Frame Type field (FC B2-B3) - IEEE 802.11-2024, Section 9.2.4.1.3, Figure 9-3
enum FrameType : uint8_t {
	TYPE_MGMT = 0,
	TYPE_CTRL = 1,
	TYPE_DATA = 2,
	TYPE_EXT  = 3,
};
// Frame Control byte 0 flags - IEEE 802.11-2024, Section 9.2.4.1.2, Figure 9-3
// NOTE: incomplete, only values used in this project
enum FC0Flags : uint8_t {
	FC_QOS_BIT = 1u << 7, // B7 - subtype bit 3, set for QoS data subtypes (8-15)
};
// Frame Control byte 1 flags - IEEE 802.11-2024, Section 9.2.4.1.2, Figure 9-3
// NOTE: incomplete, only values used in this project
enum FC1Flags : uint8_t {
	FC1_TO_DS    = 1u << 0, // B8  - To DS
	FC1_FROM_DS  = 1u << 1, // B9  - From DS
	FC1_RETRY    = 1u << 3, // B11 - Retry
	FC1_PWR_MGMT = 1u << 4, // B12 - Power Management
};
// MAC frame header - IEEE 802.11-2024, Section 9.3.3.3, Figure 9-128
struct MgmtHdr {
	uint16_t fc;
	uint16_t duration;
	uint8_t  addr1[MacAddr::len];
	uint8_t  addr2[MacAddr::len];
	uint8_t  addr3[MacAddr::len];
	uint16_t seq_ctl;
	[[nodiscard]] uint8_t type()    const { return (static_cast<uint8_t>(fc) >> FC_TYPE_SHIFT) & FC_TYPE_MASK; }
	[[nodiscard]] uint8_t subtype() const { return (static_cast<uint8_t>(fc) >> FC_SUBTYPE_SHIFT) & FC_SUBTYPE_MASK; }
	[[nodiscard]] bool    is_set(const FC1Flags flag) const { return (static_cast<uint8_t>(fc >> 8) & flag) != 0; }
};
static_assert(sizeof(MgmtHdr) == 24);
constexpr size_t QOS_DATA_HDR_SIZE = sizeof(MgmtHdr) + 2; // +QoS Control (2 B) - Section 9.2.4.5
// Sequence Control field - IEEE 802.11-2024, Section 9.2.4.4, Figure 9-9
// NOTE: incomplete, only values used in this project
enum SeqCtl : uint16_t {
	SEQCTL_FRAG_MASK = 0x000F, // B3-B0 - 4-bit fragment number
	SEQCTL_SEQ_SHIFT = 4,      // B15-B4 - sequence number starts at bit 4
	SEQ_NUM_MOD      = 4096,   // 2^12 - 12-bit sequence number wraps here
};
// IEEE 802.11-2024, Table 9-50 - NOTE: incomplete, only values used in this project
enum Status : uint16_t {
	STATUS_SUCCESS      = 0,
	STATUS_INVALID_AKMP = 43, // Invalid AKM suite - IEEE 802.11-2024, Table 9-50
};
// IEEE 802.11-2024, Table 9-49 - NOTE: incomplete, only values used in this project
enum ReasonCode : uint16_t {
	REASON_CLASS3_FRAME_NONASSOC = 7, // Class 3 frame from nonassociated STA
};
// IEEE 802.11-2024, Table 9-36 - NOTE: incomplete, only values used in this project
enum AuthAlg : uint16_t {
	AUTH_ALG_OPEN       = 0, // Open System
	AUTH_ALG_SHARED_KEY = 1, // Shared Key
	AUTH_ALG_FT         = 2, // Fast BSS Transition
	AUTH_ALG_SAE        = 3, // Simultaneous Authentication of Equals
	AUTH_ALG_FILS       = 4, // Fast Initial Link Setup
};
// Authentication Transaction Sequence Number - IEEE 802.11-2024, Section 9.3.3.12
enum AuthSeq : uint16_t {
	AUTH_SEQ_REQ  = 1, // request  (STA -> AP)
	AUTH_SEQ_RESP = 2, // response (AP  -> STA)
};
// IEEE 802.11-2024, Table 9-55 - Action frame categories (incomplete)
enum ActionCategory : uint8_t {
	ACTION_CAT_SA_QUERY = 8,
};
// IEEE 802.11-2024, Section 9.6.8 - SA Query Action codes
enum SAQueryAction : uint8_t {
	SA_QUERY_REQUEST  = 0,
	SA_QUERY_RESPONSE = 1,
};
// Authentication frame fixed fields: AlgorithmNumber(2)+SeqNumber(2)+StatusCode(2)
// IEEE 802.11-2024, Section 9.3.3.11, Table 9-70
constexpr size_t AUTH_FIXED_SIZE = sizeof(AuthAlg) + sizeof(AuthSeq) + sizeof(Status);
// Management frame subtypes (FC B7-B4, Type=0b00) - IEEE 802.11-2024, Section 9.3.3.2, Table 9-1
enum MgmtSubtype : uint8_t {
	MGMT_ASSOC_REQ     = 0,
	MGMT_ASSOC_RESP    = 1,
	MGMT_REASSOC_REQ   = 2,
	MGMT_REASSOC_RESP  = 3,
	MGMT_PROBE_REQ     = 4,
	MGMT_PROBE_RESP    = 5,
	MGMT_TIMING_ADV    = 6,
	// 7 reserved
	MGMT_BEACON        = 8,
	MGMT_ATIM          = 9,
	MGMT_DISASSOC      = 10,
	MGMT_AUTH          = 11,
	MGMT_DEAUTH        = 12,
	MGMT_ACTION        = 13,
	MGMT_ACTION_NO_ACK = 14,
	// 15 reserved
};
inline constexpr std::array<std::string_view, 16> mgmt_subtype_names = {
	"AssocReq",    "AssocResp",   "ReassocReq",   "ReassocResp",
	"ProbeReq",    "ProbeResp",   "TimingAdv",    "Reserved(7)",
	"Beacon",      "ATIM",        "Disassoc",     "Auth",
	"Deauth",      "Action",      "ActionNoAck",  "Reserved(15)",
};
// Control frame subtypes (FC bits 7-4, Type=0b01)
enum CtrlSubtype : uint8_t {
	// 0-1 reserved
	CTRL_TRIGGER         = 2,
	CTRL_TACK            = 3,
	CTRL_BF_REPORT_POLL  = 4,
	CTRL_NDP_ANNOUNCE    = 5,
	CTRL_EXT             = 6,
	CTRL_WRAPPER         = 7,
	CTRL_BAR             = 8,
	CTRL_BA              = 9,
	CTRL_PS_POLL         = 10,
	CTRL_RTS             = 11,
	CTRL_CTS             = 12,
	CTRL_ACK             = 13,
	CTRL_CF_END          = 14,
	CTRL_CF_END_CF_ACK   = 15,
};
inline constexpr std::array<std::string_view, 16> ctrl_subtype_names = {
	"Reserved(0)", "Reserved(1)", "Trigger",      "TACK",
	"BFReportPoll","NDPAnnounce", "CtrlExt",      "CtrlWrapper",
	"BAR",         "BA",          "PS-Poll",      "RTS",
	"CTS",         "ACK",         "CF-End",       "CF-End+CF-Ack",
};
// Data frame subtypes (FC bits 7-4, Type=0b10)
enum DataSubtype : uint8_t {
	DATA                     = 0,
	DATA_CF_ACK              = 1,
	DATA_CF_POLL             = 2,
	DATA_CF_ACK_POLL         = 3,
	DATA_NULL                = 4,
	CF_ACK                   = 5,
	CF_POLL                  = 6,
	CF_ACK_POLL              = 7,
	QOS_DATA                 = 8,
	QOS_DATA_CF_ACK          = 9,
	QOS_DATA_CF_POLL         = 10,
	QOS_DATA_CF_ACK_POLL     = 11,
	QOS_NULL                 = 12,
	// 13 reserved
	QOS_CF_POLL              = 14,
	QOS_CF_ACK_POLL          = 15,
};
inline constexpr std::array<std::string_view, 16> data_subtype_names = {
	"Data",
	"Data+CF-Ack",          "Data+CF-Poll",         "Data+CF-Ack+CF-Poll",
	"Null",      "CF-Ack",               "CF-Poll",              "CF-Ack+CF-Poll",
	"QoS-Data",  "QoS-Data+CF-Ack",      "QoS-Data+CF-Poll",     "QoS-Data+CF-Ack+CF-Poll",
	"QoS-Null",  "Reserved(13)",         "QoS-CF-Poll",          "QoS-CF-Ack+CF-Poll",
};
// Information Element tag IDs - IEEE 802.11-2024, Section 9.4.2, Table 9-92
// NOTE: incomplete, only IEs referenced in this project
enum IE : uint8_t {
	IE_SSID                  = 0x00,
	IE_RATES                 = 0x01,
	IE_DS_PARAM_SET          = 0x03,
	IE_TIM                   = 0x05,
	IE_COUNTRY               = 0x07,
	IE_TSPEC                 = 0x0D, // Traffic Specification (S-APSD scheduled service)
	IE_CSA                   = 0x25, // Channel Switch Announcement
	IE_ERP_INFO              = 0x2A,
	IE_HT_CAPS               = 0x2D,
	IE_QOS_CAPABILITY        = 0x2E, // QoS Capability element - Section 9.4.2.33
	IE_RSN                   = 0x30,
	IE_EXT_RATES             = 0x32,
	IE_SUPPORTED_OP_CLASSES  = 0x3B,
	IE_ECSA                  = 0x3C, // Extended CSA
	IE_HT_OPERATION          = 0x3D,
	IE_EXTENDED_CAPS         = 0x7F,
	IE_VHT_CAPS              = 0xBF,
	IE_VHT_OPERATION         = 0xC0,
	IE_VENDOR_SPECIFIC       = 0xDD,
	IE_EXT_TAG               = 0xFF, // Element ID Extension (extended IEs, IEEE 802.11-2024 9.4.2.1)
};
// Extended IE Extension IDs - IEEE 802.11-2024, Table 9-93 (incomplete)
enum ExtIE : uint8_t {
	IE_EXT_HE_CAPS = 35, // HE Capabilities
};
// Extended Capabilities IE - IEEE 802.11-2024, Section 9.4.2.27
// bit 17 = WNM Sleep Mode: byte[2] bit 1
constexpr size_t  EXTENDED_CAPS_WNM_SLEEP_BYTE = 2;
constexpr uint8_t EXTENDED_CAPS_WNM_SLEEP_MASK = 1u << 1;
// bit 84 = Beacon Protection Enabled: byte[10] bit 4
constexpr size_t  EXTENDED_CAPS_BEACON_PROT_BYTE = 84 / 8;      // 10
constexpr uint8_t EXTENDED_CAPS_BEACON_PROT_MASK = 1u << (84 % 8); // 0x10
// HE MAC Capabilities Information field - IEEE 802.11-2024, Section 9.4.2.247, Figure 9-899
// byte 0 of HE MAC Caps (offset 1 within Extended IE data, after extension ID):
constexpr uint8_t HE_MAC_TWT_REQUESTER = 1u << 1; // B1 - TWT Requester Support
constexpr uint8_t HE_MAC_TWT_RESPONDER = 1u << 2; // B2 - TWT Responder Support
inline const std::map<IE, std::string_view> ie_names = {
	{IE_SSID,                 "SSID"},
	{IE_RATES,                "SupportedRates"},
	{IE_DS_PARAM_SET,         "DSParamSet"},
	{IE_TIM,                  "TIM"},
	{IE_COUNTRY,              "Country"},
	{IE_CSA,                  "CSA"},
	{IE_ERP_INFO,             "ERPInfo"},
	{IE_HT_CAPS,              "HT-Caps"},
	{IE_QOS_CAPABILITY,       "QoSCapability"},
	{IE_RSN,                  "RSN"},
	{IE_EXT_RATES,            "ExtRates"},
	{IE_SUPPORTED_OP_CLASSES, "SupportedOpClasses"},
	{IE_ECSA,                 "ECSA"},
	{IE_HT_OPERATION,         "HT-Operation"},
	{IE_EXTENDED_CAPS,        "ExtendedCaps"},
	{IE_VHT_CAPS,             "VHT-Caps"},
	{IE_VHT_OPERATION,        "VHT-Operation"},
	{IE_VENDOR_SPECIFIC,      "VendorSpecific"},
};
// Capability Information field bits (non-DMG STA) - IEEE 802.11-2024, Section 9.4.1.4, Figure 9-140
// NOTE: incomplete, only values used in this project
enum CapInfo : uint16_t {
	CAP_APSD = uint16_t{1} << 11, // Automatic Power Save Delivery (B11)
};
// QoS Info field, non-AP STA format - IEEE 802.11-2024, Section 9.4.1.17, Figure 9-156
enum QosInfo : uint8_t {
	QOS_INFO_UAPSD_AC_MASK = 0x0F, // bits 0-3: per-AC U-APSD flags (AC_VO, AC_VI, AC_BK, AC_BE)
};
// Vendor Specific IE layout: OUI[3] + type[1] + ... - IEEE 802.11-2024, Section 9.4.2.24
constexpr size_t VENDOR_SPECIFIC_OUI_SIZE     = 3; // OUI field (3 octets)
constexpr size_t VENDOR_SPECIFIC_TYPE_OFF     = 3; // type byte offset within IE data
constexpr size_t VENDOR_SPECIFIC_OUI_TYPE_MIN = 4; // minimum IE data: OUI(3) + type(1)
// Microsoft OUI (00:50:F2) - hosts WPA IE (type 1) and WMM/WME (type 2)
constexpr std::array<uint8_t, 3> MS_OUI = {0x00, 0x50, 0xF2};
enum MsOuiType : uint8_t {
	MS_OUI_TYPE_WPA = 1, // WPA Information Element
	MS_OUI_TYPE_WMM = 2, // WMM/WME
};
// WME/WMM vendor-specific IE - Wi-Fi Alliance WMM Specification v1.2, Section 2.2.1
// layout: OUI[3] + type[1] + subtype[1] + version[1] + QoS Info[1] (+ AC params for PARAM)
constexpr std::array<uint8_t, 4> WME_OUI_TYPE = {0x00, 0x50, 0xf2, 0x02};
enum WmeSubtype : uint8_t {
	WME_SUBTYPE_INFO  = 0x00, // WME Information Element (STA->AP, in AssocReq)
	WME_SUBTYPE_PARAM = 0x01, // WME Parameter Element (AP->STA, in Beacon/AssocResp)
};
constexpr size_t WME_QOS_INFO_OFF = 6; // QoS Info offset: OUI(3)+type(1)+subtype(1)+version(1)
constexpr size_t WME_MIN_LEN      = 7; // minimum IE data length including QoS Info byte
// VHT Operation IE - IEEE 802.11-2024, Section 9.4.2.158, Table 9-316
constexpr size_t VHT_OP_MIN_SIZE       = 3; // Channel Width(1) + Center Seg 0(1) + Center Seg 1(1)
constexpr size_t VHT_OP_CENTER_CH0_OFF = 1; // Center Frequency Segment 0 byte within data
enum VhtOpWidth : uint8_t {
	VHT_OP_WIDTH_80MHZ = 1, // 80/160/80+80 MHz BSS bandwidth
};
// IE header: Element ID(1) + Length(1) - IEEE 802.11-2024, Section 9.4.2.1, Figure 9-208
constexpr size_t IE_HDR_SIZE  = 2;
constexpr size_t SSID_MAX_LEN = 32; // IEEE 802.11-2024, Section 9.4.2.2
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
// RSN AKM suite selectors - IEEE 802.11-2024, Section 9.4.2.23.3, Table 9-190 (OUI 00-0F-AC)
enum class Akm : uint32_t {
	EAP              = 0x000FAC01, // 802.1X
	PSK              = 0x000FAC02,
	EAP_FT           = 0x000FAC03, // FT over 802.1X
	PSK_FT           = 0x000FAC04, // FT using PSK
	EAP_SHA256       = 0x000FAC05, // 802.1X with SHA-256
	PSK_SHA256       = 0x000FAC06, // PSK with SHA-256
	TDLS             = 0x000FAC07,
	SAE              = 0x000FAC08,
	SAE_FT           = 0x000FAC09, // FT over SAE
	EAP_SUITE_B_128  = 0x000FAC0B, // 802.1X Suite-B 128-bit
	EAP_SUITE_B_192  = 0x000FAC0C, // 802.1X Suite-B 192-bit
	EAP_FT_SHA384    = 0x000FAC0D, // FT over 802.1X with SHA-384
	OWE              = 0x000FAC12,
};
inline std::string_view to_string(const Akm akm) {
	switch(akm) {
	case Akm::EAP:             return "EAP";
	case Akm::PSK:             return "PSK";
	case Akm::EAP_FT:          return "EAP-FT";
	case Akm::PSK_FT:          return "PSK-FT";
	case Akm::EAP_SHA256:      return "EAP-SHA256";
	case Akm::PSK_SHA256:      return "PSK-SHA256";
	case Akm::TDLS:            return "TDLS";
	case Akm::SAE:             return "SAE";
	case Akm::SAE_FT:          return "SAE-FT";
	case Akm::EAP_SUITE_B_128: return "EAP-SuiteB-128";
	case Akm::EAP_SUITE_B_192: return "EAP-SuiteB-192";
	case Akm::EAP_FT_SHA384:   return "EAP-FT-SHA384";
	case Akm::OWE:             return "OWE";
	default:                   return "";
	}
}
// RSN cipher suite selectors - IEEE 802.11-2024, Section 9.4.2.23.2, Table 9-188 (OUI 00-0F-AC)
// NOTE: incomplete, only values used in this project
enum class Cipher : uint32_t {
	CCMP         = 0x000FAC04,
	BIP_CMAC_128 = 0x000FAC06,
	GCMP_256     = 0x000FAC09,
};
// RSN element (RSNE) field sizes - IEEE 802.11-2024, Section 9.4.2.23, Figure 9-367
constexpr size_t RSN_VERSION_SIZE = 2;                // Section 9.4.2.23.1 - Version field
constexpr size_t RSN_GROUP_SIZE   = sizeof(Cipher);   // Section 9.4.2.23.2, Figure 9-368 - suite selector: OUI(3)+type(1)
constexpr size_t RSN_SUITE_SIZE   = sizeof(Cipher);   // Section 9.4.2.23.2, Figure 9-368 - same format for pairwise/AKM
constexpr size_t RSN_COUNT_SIZE   = 2;                // Section 9.4.2.23.2 - Pairwise/AKM/PMKID Count field
constexpr size_t RSN_CAPS_SIZE    = 2;                // Section 9.4.2.23.4, Figure 9-369 - RSN Capabilities field
// RSN Capabilities field bit masks - IEEE 802.11-2024, Section 9.4.2.23.4, Figure 9-369
enum RsnCaps : uint16_t {
	RSN_CAPS_MFP_REQUIRED = 1u << 6,  // B6  - MFPR: Management Frame Protection Required
	RSN_CAPS_MFP_CAPABLE  = 1u << 7,  // B7  - MFPC: Management Frame Protection Capable
	RSN_CAPS_OCVC         = 1u << 14, // B14 - OCVC: Operating Channel Validation Capable
};
constexpr size_t RSN_PMKID_SIZE   = 16;               // Section 9.4.2.23.5 - PMKID = Truncate-128 output
// HT Operation IE fixed fields - IEEE 802.11-2024, Section 9.4.2.56, Figure 9-280
struct [[gnu::packed]] HtOperationData {
	uint8_t primary_channel;
	uint8_t info1; // bits 0-1 = HtSecChanOffset (see channel_defs.h)
};
static_assert(offsetof(HtOperationData, primary_channel) == 0);
static_assert(offsetof(HtOperationData, info1) == 1);
inline std::string_view to_string(const uint8_t type, const uint8_t subtype) {
	if(subtype >= 16) return "<invalid subtype>";
	if(type == TYPE_MGMT) return mgmt_subtype_names[subtype];
	if(type == TYPE_CTRL) return ctrl_subtype_names[subtype];
	if(type == TYPE_DATA) return data_subtype_names[subtype];
	return "<invalid type>";
}
inline std::string_view to_string(const MgmtSubtype s) { return mgmt_subtype_names[s]; }
inline std::string_view to_string(const CtrlSubtype s) { return ctrl_subtype_names[s]; }
inline std::string_view to_string(const DataSubtype s) { return data_subtype_names[s]; }
inline std::string_view ie_to_string(const IE tag) {
	const auto it = ie_names.find(tag);
	return it != ie_names.end() ? it->second : "<unknown IE>";
}
inline std::string_view ie_to_string(uint8_t tag) { return ie_to_string(static_cast<IE>(tag)); }
// Append a complete IE (tag + length + data) to a raw frame buffer.
template<typename Dst, typename Src>
void push_ie(Dst &raw, const IE tag, const Src &data) {
	raw.push_back(static_cast<uint8_t>(tag));
	raw.push_back(static_cast<uint8_t>(data.size()));
	raw.insert(raw.end(), data.begin(), data.end());
}
// Returns a view of the IE data (after tag+len)
// Empty span = not found or truncated
// IEEE 802.11-2024, Section 9.4.2.1
inline std::span<const uint8_t> find_ie(const uint8_t *ies, const size_t len, const IE tag) {
	for(size_t pos = 0; pos + IE_HDR_SIZE <= len; ) {
		const uint8_t t = ies[pos], l = ies[pos + 1];
		if(pos + IE_HDR_SIZE + l > len) break;
		if(t == static_cast<uint8_t>(tag)) return {ies + pos + IE_HDR_SIZE, l};
		pos += IE_HDR_SIZE + l;
	}
	return {};
}

// Find Extended IE (tag=255) by extension ID
// returns data after the extension ID byte
// IEEE 802.11-2024, Section 9.4.2.1 (Element ID Extension)
inline std::span<const uint8_t> find_ext_ie(const uint8_t *ies, const size_t len, const ExtIE ext_id) {
	for(size_t pos = 0; pos + IE_HDR_SIZE <= len; ) {
		const uint8_t t = ies[pos], l = ies[pos + 1];
		if(pos + IE_HDR_SIZE + l > len) break;
		if(t == static_cast<uint8_t>(IE_EXT_TAG) && l > 0 &&
		   ies[pos + IE_HDR_SIZE] == static_cast<uint8_t>(ext_id))
			return {ies + pos + IE_HDR_SIZE + 1, static_cast<size_t>(l - 1)};
		pos += IE_HDR_SIZE + l;
	}
	return {};
}
}
