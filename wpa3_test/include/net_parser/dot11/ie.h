#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>
#include "net_parser/byte_order.h"
// Information Element definitions for IEEE 802.11-2024 frames
namespace wpa3_tester::dot11 {
// IE header: Element ID(1) + Length(1) - IEEE 802.11-2024, Section 9.4.2.1, Figure 9-208
constexpr size_t IE_HDR_SIZE  = 2;
constexpr size_t SSID_MAX_LEN = 32; // IEEE 802.11-2024, Section 9.4.2.2
// Information Element tag IDs - IEEE 802.11-2024, Section 9.4.2, Table 9-92
// NOTE: incomplete, only values used in this project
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
	IE_EXT_TAG               = 0xFF, // Element ID Extension - IEEE 802.11-2024, Section 9.4.2.1
};
// Extended IE Extension IDs - IEEE 802.11-2024, Table 9-93
// NOTE: incomplete, only values used in this project
enum ExtIE : uint8_t { //TODO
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
// RSN AKM suite selectors - IEEE 802.11-2024, Section 9.4.2.23.3, Table 9-190 (OUI 00-0F-AC)
// NOTE: incomplete, only values used in this project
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
constexpr size_t RSN_GROUP_SIZE   = sizeof(Cipher);   // Section 9.4.2.23.2 - suite selector: OUI(3)+type(1)
constexpr size_t RSN_SUITE_SIZE   = sizeof(Cipher);   // Section 9.4.2.23.2 - same format for pairwise/AKM
constexpr size_t RSN_COUNT_SIZE   = 2;                // Section 9.4.2.23.2 - Pairwise/AKM/PMKID Count
constexpr size_t RSN_CAPS_SIZE    = 2;                // Section 9.4.2.23.4, Figure 9-369 - RSN Capabilities
constexpr size_t RSN_PMKID_SIZE   = 16;               // Section 9.4.2.23.5 - PMKID = Truncate-128 output
// RSN Capabilities field bit masks - IEEE 802.11-2024, Section 9.4.2.23.4, Figure 9-369
enum RsnCaps : uint16_t {
	RSN_CAPS_MFP_REQUIRED = 1u << 6,  // B6  - MFPR: Management Frame Protection Required
	RSN_CAPS_MFP_CAPABLE  = 1u << 7,  // B7  - MFPC: Management Frame Protection Capable
	RSN_CAPS_PBAC         = 1u << 12, // B12 - PBAC: Protected Block Ack Agreement Capable
	RSN_CAPS_OCVC         = 1u << 14, // B14 - OCVC: Operating Channel Validation Capable
};
// IE helper functions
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
// Returns a view of the IE data (after tag+len); empty span = not found or truncated.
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
// Find Extended IE (tag=255) by extension ID; returns data after the extension ID byte.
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

// iterate over all IEs in [ies, ies+len).
// Calls fn(tag, span<const uint8_t> data) for each valid IE.
template<typename F>
void foreach_ie(const uint8_t *ies, const size_t len, F &&fn) {
	for(size_t pos = 0; pos + IE_HDR_SIZE <= len;) {
		const uint8_t t = ies[pos], l = ies[pos + 1];
		if(pos + IE_HDR_SIZE + l > len) break;
		fn(t, std::span{ies + pos + IE_HDR_SIZE, l});
		pos += IE_HDR_SIZE + l;
	}
}

// mutable iteration over IEs in buf[start..].
template<typename F>
void foreach_ie(std::vector<uint8_t> &buf, const size_t start, F &&fn) {
	for(size_t i = start; i + IE_HDR_SIZE <= buf.size();) {
		const uint8_t l = buf[i + 1];
		if(i + IE_HDR_SIZE + l > buf.size()) break;
		if constexpr(std::is_invocable_r_v<bool, F, uint8_t, std::span<uint8_t>>) {
			if(fn(buf[i], std::span{buf.data() + i + IE_HDR_SIZE, l})) {
				buf.erase(buf.begin() + static_cast<ptrdiff_t>(i),
					buf.begin() + static_cast<ptrdiff_t>(i + IE_HDR_SIZE + l));
				continue;
			}
		} else {
			fn(buf[i], std::span{buf.data() + i + IE_HDR_SIZE, l});
		}
		i += IE_HDR_SIZE + l;
	}
}

// returns a mutable view of the data bytes of the first IE matching tag in buf[start..].
inline std::span<uint8_t> find_ie(std::vector<uint8_t> &buf, const size_t start, const IE tag) {
	for(size_t i = start; i + IE_HDR_SIZE <= buf.size();) {
		const uint8_t l = buf[i + 1];
		if(i + IE_HDR_SIZE + l > buf.size()) break;
		if(buf[i] == static_cast<uint8_t>(tag)) return {buf.data() + i + IE_HDR_SIZE, l};
		i += IE_HDR_SIZE + l;
	}
	return {};
}
// Convert a suite selector enum value to its 4-byte big-endian (OUI+type) representation.
// IEEE 802.11-2024, Section 9.4.2.23.2 (Cipher Suite Selector format)
constexpr std::array<uint8_t, 4> suite_bytes(const uint32_t v) {
	return byte_order::to_be(v);
}
// RSN IE body for WPA2/802.1X (AKM=EAP, pairwise=CCMP-128, group=CCMP-128).
// IEEE 802.11-2024, Section 9.4.2.23
constexpr std::array<uint8_t, 20> rsn_wpa2_8021x() {
	constexpr auto ccmp = suite_bytes(static_cast<uint32_t>(Cipher::CCMP));
	constexpr auto eap  = suite_bytes(static_cast<uint32_t>(Akm::EAP));
	return {{
		0x01, 0x00,                           // Version = 1
		ccmp[0], ccmp[1], ccmp[2], ccmp[3],   // Group Cipher: CCMP-128
		0x01, 0x00,                           // Pairwise Count = 1
		ccmp[0], ccmp[1], ccmp[2], ccmp[3],   // Pairwise: CCMP-128
		0x01, 0x00,                           // AKM Count = 1
		eap[0],  eap[1],  eap[2],  eap[3],    // AKM: 802.1X/EAP
		0x00, 0x00,                           // RSN Capabilities = 0
	}};
}
}
