#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string_view>
#include <type_traits>
#include "net_parser/llc_snap_defs.h"

namespace wpa3_tester::eap {

// EAPOL EtherType from the shared LLC/SNAP definitions
using llc_snap::ETHERTYPE_EAPOL;
using llc_snap::ETHERTYPE_EAPOL_HI;
using llc_snap::ETHERTYPE_EAPOL_LO;

constexpr uint8_t EAPOL_VERSION = 1; // IEEE 802.1X-2020, Section 11.3
// Protocol Version 2 (IEEE Std 802.1X-2004), used by EAPOL-Key PDUs in this project
constexpr uint8_t EAPOL_VERSION_2004 = 2;

// EAPOL packet types (IEEE 802.1X-2020, Section 11.3)
enum EapolType : uint8_t {
	EAPOL_EAP = 0,
	EAPOL_START = 1,
	EAPOL_LOGOFF = 2,
	EAPOL_KEY = 3,
};

// EAP codes (RFC 3748, section 4)
enum EapCode : uint8_t {
	CODE_REQUEST = 1,
	CODE_RESPONSE = 2,
	CODE_SUCCESS = 3,
	CODE_FAILURE = 4,
};

// EAP type numbers (IANA) - NOTE: incomplete, only types used in this project
enum EapType : uint8_t {
	TYPE_IDENTITY = 1,
	TYPE_MD5 = 4,
	TYPE_GTC = 6,
	TYPE_TLS = 13,
	TYPE_LEAP = 17,
	TYPE_SIM = 18,
	TYPE_TTLS = 21,
	TYPE_AKA = 23,
	TYPE_PEAP = 25,
	TYPE_MSCHAPV2 = 26,
	TYPE_POTP = 29,
	TYPE_FAST = 33,
	TYPE_EKE = 40,
	TYPE_TEAP = 43,
	TYPE_AKA_PRIME = 50,
	TYPE_PWD = 52,
	TYPE_EXPANDED = 254,
};

// EAP-PWD opcodes (RFC 5931, section 3.1, PWD-Exch)
enum PwdOpcode : uint8_t {
	PWD_OPCODE_ID = 1,
	PWD_OPCODE_COMMIT = 2,
	PWD_OPCODE_CONFIRM = 3,
};

inline const std::map<EapolType, std::string_view> eapol_type_names = {
	{ EAPOL_EAP, "EAP" },
	{ EAPOL_START, "EAPOL-Start" },
	{ EAPOL_LOGOFF, "EAPOL-Logoff" },
	{ EAPOL_KEY, "EAPOL-Key" },
};

inline const std::map<EapCode, std::string_view> eap_code_names = {
	{ CODE_REQUEST, "Request" },
	{ CODE_RESPONSE, "Response" },
	{ CODE_SUCCESS, "Success" },
	{ CODE_FAILURE, "Failure" },
};

inline const std::map<EapType, std::string_view> eap_type_names = {
	{ TYPE_IDENTITY, "Identity" },
	{ TYPE_MD5, "MD5" },
	{ TYPE_GTC, "GTC" },
	{ TYPE_TLS, "TLS" },
	{ TYPE_LEAP, "LEAP" },
	{ TYPE_SIM, "SIM" },
	{ TYPE_TTLS, "TTLS" },
	{ TYPE_AKA, "AKA" },
	{ TYPE_PEAP, "PEAP" },
	{ TYPE_MSCHAPV2, "MSCHAPv2" },
	{ TYPE_POTP, "POTP" },
	{ TYPE_FAST, "FAST" },
	{ TYPE_EKE, "EKE" },
	{ TYPE_TEAP, "TEAP" },
	{ TYPE_AKA_PRIME, "AKA'" },
	{ TYPE_PWD, "PWD" },
	{ TYPE_EXPANDED, "Expanded" },
};

// to_string - returns "<invalid ...>" for unknown values; callers format fallback if needed
inline std::string_view to_string(const EapolType v) {
	const auto it = eapol_type_names.find(v);
	return it != eapol_type_names.end() ? it->second : "<invalid EapolType>";
}

inline std::string_view to_string(const EapCode v) {
	const auto it = eap_code_names.find(v);
	return it != eap_code_names.end() ? it->second : "<invalid EapCode>";
}

inline std::string_view to_string(const EapType v) {
	const auto it = eap_type_names.find(v);
	return it != eap_type_names.end() ? it->second : "<invalid EapType>";
}

// EAPOL-Key fixed field sizes (IEEE 802.11-2024, Section 12.7.2, Figure 12-35)
// Non-AEAD AKMs use a 16-octet MIC (IEEE 802.11-2024, Table 12-11)
constexpr size_t EAPOL_KEY_REPLAY_SIZE = 8;
constexpr size_t EAPOL_KEY_NONCE_SIZE = 32;
constexpr size_t EAPOL_KEY_IV_SIZE = 16;
constexpr size_t EAPOL_KEY_RSC_SIZE = 8;
constexpr size_t EAPOL_KEY_RESERVED_SIZE = 8;
constexpr size_t EAPOL_KEY_MIC_SIZE = 16;

// EAPOL header - IEEE 802.1X-2020, Section 11.3
// IEEE 802.11-2024, Section 12.7.2, Figure 12-35
// NOTE: incomplete, only values used in this project
struct EapolHeader {
	uint8_t protocol_version;
	EapolType type;
	std::array<uint8_t, sizeof(uint16_t)> body_length; // big-endian
};

// EAP header - RFC 3748, Section 4
struct EapHeader {
	EapCode code;
	uint8_t identifier;
	std::array<uint8_t, sizeof(uint16_t)> length; // big-endian
};

// EAPOL + EAP header with method type (Request/Response only)
// NOTE: incomplete, only values used in this project
struct EapRequestHeader {
	EapolHeader eapol;
	EapHeader eap;
	EapType type;
};

// EAPOL + EAP header with EAP-PWD exchange byte (RFC 5931, Section 3.1)
struct EapPwdPduHeader {
	EapolHeader eapol;
	EapHeader eap;
	EapType type;
	uint8_t exch;
};

// Key Information field - IEEE 802.11-2024, Section 12.7.2, Figure 12-36
struct KeyInformation {
	uint8_t high;
	uint8_t low;
};

// Fixed part of an EAPOL-Key PDU (Key Data follows the struct)
// IEEE 802.11-2024, Section 12.7.2, Figure 12-35
// NOTE: incomplete, only non-AEAD 16-byte MIC layout used in this project
struct EapolKeyFixed {
	EapolHeader eapol;
	uint8_t descriptor_type;
	KeyInformation key_information;
	std::array<uint8_t, sizeof(uint16_t)> key_length;		   // big-endian
	std::array<uint8_t, EAPOL_KEY_REPLAY_SIZE> replay_counter; // big-endian
	std::array<uint8_t, EAPOL_KEY_NONCE_SIZE> nonce;
	std::array<uint8_t, EAPOL_KEY_IV_SIZE> iv;
	std::array<uint8_t, EAPOL_KEY_RSC_SIZE> rsc;
	std::array<uint8_t, EAPOL_KEY_RESERVED_SIZE> reserved;
	std::array<uint8_t, EAPOL_KEY_MIC_SIZE> key_mic;
	std::array<uint8_t, sizeof(uint16_t)> key_data_length; // big-endian
};

static_assert(sizeof(EapolHeader) == 4, "EAPOL header is version+type+length");
static_assert(offsetof(EapolHeader, protocol_version) == 0);
static_assert(offsetof(EapolHeader, type) == 1);
static_assert(offsetof(EapolHeader, body_length) == 2);
static_assert(sizeof(EapHeader) == 4, "EAP header is code+id+length");
static_assert(offsetof(EapHeader, code) == 0);
static_assert(offsetof(EapHeader, identifier) == 1);
static_assert(offsetof(EapHeader, length) == 2);
static_assert(sizeof(EapRequestHeader) == 9, "EAPOL+EAP+Type header size");
static_assert(offsetof(EapRequestHeader, eap) == 4);
static_assert(offsetof(EapRequestHeader, type) == 8);
static_assert(sizeof(KeyInformation) == 2, "Key Information is 16 bits");
static_assert(sizeof(EapPwdPduHeader) == 10, "EAPOL+EAP+Type+PWD-Exch header size");
static_assert(offsetof(EapPwdPduHeader, eap) == 4);
static_assert(offsetof(EapPwdPduHeader, type) == 8);
static_assert(offsetof(EapPwdPduHeader, exch) == 9);
static_assert(sizeof(EapolKeyFixed) == 99, "EAPOL-Key fixed fields end at offset 99");
static_assert(offsetof(EapolKeyFixed, descriptor_type) == 4);
static_assert(offsetof(EapolKeyFixed, key_information) == 5);
static_assert(offsetof(EapolKeyFixed, key_length) == 7);
static_assert(offsetof(EapolKeyFixed, replay_counter) == 9);
static_assert(offsetof(EapolKeyFixed, nonce) == 17);
static_assert(offsetof(EapolKeyFixed, iv) == 49);
static_assert(offsetof(EapolKeyFixed, rsc) == 65);
static_assert(offsetof(EapolKeyFixed, reserved) == 73);
static_assert(offsetof(EapolKeyFixed, key_mic) == 81);
static_assert(offsetof(EapolKeyFixed, key_data_length) == 97);
static_assert(std::is_trivially_copyable_v<EapolKeyFixed>);
static_assert(std::is_standard_layout_v<EapolKeyFixed>);

// EAP body offsets within a serialized EAPOL frame
// IEEE 802.1X-2020, Section 11.3; RFC 3748, Section 4; RFC 5931, Section 3.1
constexpr size_t EAPOL_HDR_SIZE = sizeof(EapolHeader);
constexpr size_t EAPOL_TYPE_OFF = offsetof(EapolHeader, type);
constexpr size_t EAPOL_LEN_OFF = offsetof(EapolHeader, body_length);
constexpr size_t EAP_HDR_SIZE = sizeof(EapHeader);
constexpr size_t EAP_CODE_OFF = offsetof(EapPwdPduHeader, eap) + offsetof(EapHeader, code);
constexpr size_t EAP_TYPE_OFF = offsetof(EapPwdPduHeader, type);
constexpr size_t PWD_EXCH_OFF = offsetof(EapPwdPduHeader, exch);
constexpr size_t PWD_DATA_OFF = sizeof(EapPwdPduHeader);
constexpr uint8_t PWD_OPCODE_MASK = 0x3F; // lower 6 bits of PWD-Exch byte (RFC 5931, Section 3.1)
constexpr uint8_t PWD_L_BIT = 7;		  // L-bit position in PWD-Exch byte (length-included flag)
constexpr size_t PWD_ID_PREFIX = 9;		  // PWD-ID fixed prefix: Group(2)+RF(1)+PRF(1)+Token(4)+Prep(1)

// EAPOL-Key field offsets from start of EAPOL PDU
// IEEE 802.11-2024, Section 12.7.2, Figure 12-35
constexpr uint8_t EAPOL_KEY_DESC_RSN = 2; // Descriptor Type: IEEE 802.11 RSN Key Descriptor
// Key Length for CCMP-128 (16 octets) - IEEE 802.11-2024, Section 12.7.2, Table 12-8
constexpr uint16_t EAPOL_KEY_LEN_CCMP_128 = 16;
constexpr size_t EAPOL_KEY_OFF_DESC = offsetof(EapolKeyFixed, descriptor_type);
constexpr size_t EAPOL_KEY_OFF_KI_HI = offsetof(EapolKeyFixed, key_information) + offsetof(KeyInformation, high);
constexpr size_t EAPOL_KEY_OFF_KI_LO = offsetof(EapolKeyFixed, key_information) + offsetof(KeyInformation, low);
constexpr size_t EAPOL_KEY_MIN_SIZE = offsetof(EapolKeyFixed, key_information) + sizeof(KeyInformation);
constexpr size_t EAPOL_KEY_OFF_KEY_LEN = offsetof(EapolKeyFixed, key_length);
constexpr size_t EAPOL_KEY_OFF_REPLAY = offsetof(EapolKeyFixed, replay_counter);
constexpr size_t EAPOL_KEY_OFF_NONCE = offsetof(EapolKeyFixed, nonce);
constexpr size_t EAPOL_KEY_OFF_IV = offsetof(EapolKeyFixed, iv);
constexpr size_t EAPOL_KEY_OFF_RSC = offsetof(EapolKeyFixed, rsc);
constexpr size_t EAPOL_KEY_OFF_RESERVED = offsetof(EapolKeyFixed, reserved);
constexpr size_t EAPOL_KEY_OFF_MIC = offsetof(EapolKeyFixed, key_mic);
constexpr size_t EAPOL_KEY_OFF_KD_LEN = offsetof(EapolKeyFixed, key_data_length);
constexpr size_t EAPOL_KEY_OFF_KD = sizeof(EapolKeyFixed);
// EAPOL-Key fixed fields excluding the 4-byte EAPOL header (EAPOL Length value for no key data)
constexpr size_t EAPOL_KEY_FIXED_BODY_SIZE = EAPOL_KEY_OFF_KD - EAPOL_HDR_SIZE;
static_assert(EAPOL_KEY_FIXED_BODY_SIZE == 95);

// Key Information field bit masks - IEEE 802.11-2024, Section 12.7.2, Table 12-7
// Stored big-endian; KI_HI = byte[5], KI_LO = byte[6] relative to EAPOL body
constexpr uint8_t KI_HI_MIC = 0x01;		// bit  8: Key MIC
constexpr uint8_t KI_HI_SECURE = 0x02;	// bit  9: Secure
constexpr uint8_t KI_LO_TYPE = 0x08;	// bit  3: Key Type (1=pairwise PTK, 0=group GTK)
constexpr uint8_t KI_LO_INSTALL = 0x40; // bit  6: Install
constexpr uint8_t KI_LO_ACK = 0x80;		// bit  7: Key ACK

// 4-way / group key handshake message number (derived from key_info bits)
enum class EapolMsg { Unknown = -1, Group = 0, Msg1 = 1, Msg2 = 2, Msg3 = 3, Msg4 = 4 };

inline const std::map<EapolMsg, std::string_view> eapol_msg_labels = {
	{ EapolMsg::Group, "EAPOL Group Key" },
	{ EapolMsg::Msg1, "EAPOL 1/4" },
	{ EapolMsg::Msg2, "EAPOL 2/4" },
	{ EapolMsg::Msg3, "EAPOL 3/4" },
	{ EapolMsg::Msg4, "EAPOL 4/4" },
};

inline std::string_view to_string(const EapolMsg v) {
	const auto it = eapol_msg_labels.find(v);
	return it != eapol_msg_labels.end() ? it->second : "<unknown EapolMsg>";
}

}
