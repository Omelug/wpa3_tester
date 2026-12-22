#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include "net_parser/mac_addr.h"

// IEEE Std 802.11-2024 frame control, header structures, and common enumerations.
namespace wpa3_tester::dot11 {
// Frame Control field layout
// IEEE 802.11-2024, Section 9.2.4.1.3, Figure 9-3
// FC byte 0: B1:B0 = Protocol Version, B3:B2 = Type, B7:B4 = Subtype
// FC byte 1: B8=ToDS, B9=FromDS, B10=MoreFrag, B11=Retry,
//            B12=PwrMgmt, B13=MoreData, B14=Protected, B15=HTC+Order
constexpr uint8_t FC_TYPE_SHIFT = 2;
constexpr uint8_t FC_TYPE_MASK = 0x03;
constexpr uint8_t FC_SUBTYPE_SHIFT = 4;
constexpr uint8_t FC_SUBTYPE_MASK = 0x0F;

// Build FC byte 0 from type and subtype.
constexpr uint8_t make_fc0(const uint8_t type, const uint8_t subtype) {
	return static_cast<uint8_t>((type << FC_TYPE_SHIFT) | (subtype << FC_SUBTYPE_SHIFT));
}

// Extract type / subtype from FC byte 0.
constexpr uint8_t fc_type(const uint8_t fc0) { return (fc0 >> FC_TYPE_SHIFT) & FC_TYPE_MASK; }

constexpr uint8_t fc_subtype(const uint8_t fc0) { return (fc0 >> FC_SUBTYPE_SHIFT) & FC_SUBTYPE_MASK; }

// Frame types - FC B3:B2
// IEEE 802.11-2024, Section 9.2.4.1.3, Table 9-1
enum FrameType : uint8_t {
	TYPE_MGMT = 0,
	TYPE_CTRL = 1,
	TYPE_DATA = 2,
	TYPE_EXT = 3,
};

// FC byte 0 flags (subtype bits are above; only miscellaneous B7 listed here)
// IEEE 802.11-2024, Section 9.2.4.1.2, Figure 9-3
enum FC0Flags : uint8_t {
	FC_QOS_BIT = 1u << 7, // B7 of FC byte 0 - subtype bit 3, set for QoS data subtypes 8-15
};

// FC byte 1 flags
// IEEE 802.11-2024, Section 9.2.4.1.2, Figure 9-3
enum FC1Flags : uint8_t {
	FC1_TO_DS = 1u << 0,	 // B8  - To Distribution System
	FC1_FROM_DS = 1u << 1,	 // B9  - From Distribution System
	FC1_MORE_FRAG = 1u << 2, // B10 - More Fragments
	FC1_RETRY = 1u << 3,	 // B11 - Retry
	FC1_PWR_MGMT = 1u << 4,	 // B12 - Power Management
	FC1_MORE_DATA = 1u << 5, // B13 - More Data (AP has buffered frames for STA in sleep)
	FC1_PROTECTED = 1u << 6, // B14 - Protected Frame (payload encrypted)
	FC1_ORDER = 1u << 7,	 // B15 - HTC/Order
};

// Frame Control field - two bytes at the start of every 802.11 frame.
// fc0: protocol version + type + subtype; fc1: ToDS/FromDS/MoreFrag/... flags.
// IEEE 802.11-2024, Section 9.2.4.1
struct FrameControl {
	uint8_t fc0{}; // byte 0: protocol version, type, subtype
	uint8_t fc1{}; // byte 1: ToDS, FromDS, MoreFrag, Retry, PwrMgmt, MoreData, Protected

	[[nodiscard]] uint8_t type() const { return fc_type(fc0); }

	[[nodiscard]] uint8_t subtype() const { return fc_subtype(fc0); }

	[[nodiscard]] bool is_set(const FC1Flags f) const { return (fc1 & static_cast<uint8_t>(f)) != 0; }

	[[nodiscard]] bool is_qos() const { return (fc0 & FC_QOS_BIT) != 0; }

	void type(const FrameType t) {
		fc0 = static_cast<uint8_t>((fc0 & 0xF3u) | (static_cast<uint8_t>(t) << FC_TYPE_SHIFT));
	}

	template<typename S>
	void subtype(const S s) {
		fc0 = static_cast<uint8_t>((fc0 & 0x0Fu) | (static_cast<uint8_t>(s) << FC_SUBTYPE_SHIFT));
	}

	static std::optional<FrameControl> from_raw(const uint8_t *p, const size_t available) {
		if(available < 2) { return std::nullopt; }
		return FrameControl{ p[0], p[1] };
	}
};

static_assert(sizeof(FrameControl) == 2);

// Generic 3-address frame header
// used for management frames and 3-address data/control frames that share
// the same 24-byte layout: FC(2)+Dur(2)+A1(6)+A2(6)+A3(6)+SeqCtl(2).
// IEEE 802.11-2024, Section 9.3.3.3, Figure 9-128 (management frame)
//                   Section 9.3.2,   Figure 9-25  (data frame, 3-addr form)
struct MgmtHdr {
	FrameControl fc{};
	uint16_t duration{};
	MacAddr addr1; // RA / A1
	MacAddr addr2; // TA / A2
	MacAddr addr3; // A3 (BSSID for mgmt; SA/BSSID for data)
	uint16_t seq_ctl{};

	// ----- HELPERS ---------
	[[nodiscard]] uint8_t type() const { return fc.type(); }

	[[nodiscard]] uint8_t subtype() const { return fc.subtype(); }

	[[nodiscard]] bool is_set(const FC1Flags flag) const { return fc.is_set(flag); }

	void type(const FrameType t) { fc.type(t); }

	template<typename S>
	void subtype(const S s) {
		fc.subtype(s);
	}
};

static_assert(sizeof(MgmtHdr) == 24);
// QoS Control (2 B) appended after MgmtHdr for QoS data subtypes
// IEEE 802.11-2024, Section 9.2.4.5
constexpr size_t QOS_CONTROL_SIZE = sizeof(uint16_t);
constexpr size_t QOS_DATA_HDR_SIZE = sizeof(MgmtHdr) + QOS_CONTROL_SIZE;
// HT Control (4 B) follows the QoS Control field when the Order bit is set
// IEEE 802.11-2024, Section 9.2.4.6
constexpr size_t HT_CONTROL_SIZE = 4;
// FCS field is a 32-bit CRC - IEEE 802.11-2024, Section 9.2.4.9
constexpr size_t FCS_SIZE = 4;
// QoS Control low-byte bit masks - IEEE 802.11-2024, Section 9.2.4.5.1, Figure 9-10
constexpr uint8_t QOS_TID_MASK = 0x0F;		// bits 3:0 - Traffic Identifier
constexpr uint8_t QOS_AMSDU_PRESENT = 0x80; // bit  7   - A-MSDU Present (non-mesh QoS Data)

// Sequence Control
// IEEE 802.11-2024, Section 9.2.4.4, Figure 9-9
enum SeqCtl : uint16_t {
	SEQCTL_FRAG_MASK = 0x000F,
	SEQCTL_SEQ_SHIFT = 4,
	SEQ_NUM_MOD = 4096,
};

constexpr uint16_t make_seq_ctl(const uint16_t seq_num, const uint16_t frag_num = 0) {
	return static_cast<uint16_t>(((seq_num % SEQ_NUM_MOD) << SEQCTL_SEQ_SHIFT) | (frag_num & SEQCTL_FRAG_MASK));
}

// Status / Reason codes
// IEEE 802.11-2024, Table 9-50 (Status), Table 9-49 (Reason)
// NOTE: incomplete, only values used in this project
enum Status : uint16_t {
	STATUS_SUCCESS = 0,
	STATUS_INVALID_AKMP = 43,
};

enum ReasonCode : uint16_t {
	REASON_CLASS3_FRAME_NONASSOC = 7,
};

// Authentication
// IEEE 802.11-2024, Table 9-36 (Authentication Algorithm)
// NOTE: incomplete, only values used in this project
enum AuthAlg : uint16_t {
	AUTH_ALG_OPEN = 0,
	AUTH_ALG_SHARED_KEY = 1,
	AUTH_ALG_FT = 2,
	AUTH_ALG_SAE = 3,
	AUTH_ALG_FILS = 4,
};

// IEEE 802.11-2024, Section 9.3.3.12
enum AuthSeq : uint16_t {
	AUTH_SEQ_REQ = 1,
	AUTH_SEQ_RESP = 2,
};

// Authentication frame fixed fields: AlgorithmNumber(2)+SeqNumber(2)+StatusCode(2)
// IEEE 802.11-2024, Section 9.3.3.11, Table 9-70
struct AuthFixed {
	AuthAlg algorithm;
	AuthSeq sequence;
	Status status;
};

static_assert(sizeof(AuthFixed) == sizeof(AuthAlg) + sizeof(AuthSeq) + sizeof(Status));
static_assert(offsetof(AuthFixed, algorithm) == 0);
static_assert(offsetof(AuthFixed, sequence) == sizeof(AuthAlg));
static_assert(offsetof(AuthFixed, status) == sizeof(AuthAlg) + sizeof(AuthSeq));
constexpr size_t AUTH_FIXED_SIZE = sizeof(AuthFixed);

// Action frame fixed fields: Category(1)+Action(1)
// IEEE 802.11-2024, Section 9.3.3.3, Figure 9-102
struct ActionFixed {
	uint8_t category;
	uint8_t code;
};

static_assert(sizeof(ActionFixed) == 2);
constexpr size_t ACTION_CATEGORY_OFF = offsetof(ActionFixed, category);
constexpr size_t ACTION_CODE_OFF = offsetof(ActionFixed, code);
constexpr size_t ACTION_HDR_SIZE = sizeof(ActionFixed);

// Action frame categories
// IEEE 802.11-2024, Table 9-55
// NOTE: incomplete, only values used in this project
enum ActionCategory : uint8_t {
	ACTION_CAT_SA_QUERY = 8,
};

enum SAQueryAction : uint8_t {
	SA_QUERY_REQUEST = 0,
	SA_QUERY_RESPONSE = 1,
};

// Frame subtypes
// Management frame subtypes - IEEE 802.11-2024, Section 9.3.3.2, Table 9-1
enum MgmtSubtype : uint8_t {
	MGMT_ASSOC_REQ = 0,
	MGMT_ASSOC_RESP = 1,
	MGMT_REASSOC_REQ = 2,
	MGMT_REASSOC_RESP = 3,
	MGMT_PROBE_REQ = 4,
	MGMT_PROBE_RESP = 5,
	MGMT_TIMING_ADV = 6,
	MGMT_BEACON = 8,
	MGMT_ATIM = 9,
	MGMT_DISASSOC = 10,
	MGMT_AUTH = 11,
	MGMT_DEAUTH = 12,
	MGMT_ACTION = 13,
	MGMT_ACTION_NO_ACK = 14,
};

inline constexpr std::array<std::string_view, 16> mgmt_subtype_names = {
	"AssocReq",
	"AssocResp",
	"ReassocReq",
	"ReassocResp",
	"ProbeReq",
	"ProbeResp",
	"TimingAdv",
	"Reserved(7)",
	"Beacon",
	"ATIM",
	"Disassoc",
	"Auth",
	"Deauth",
	"Action",
	"ActionNoAck",
	"Reserved(15)",
};

// Control frame subtypes - IEEE 802.11-2024, Section 9.3.1, Table 9-1
enum CtrlSubtype : uint8_t {
	CTRL_TRIGGER = 2,
	CTRL_TACK = 3,
	CTRL_BF_REPORT_POLL = 4,
	CTRL_NDP_ANNOUNCE = 5,
	CTRL_EXT = 6,
	CTRL_WRAPPER = 7,
	CTRL_BAR = 8,
	CTRL_BA = 9,
	CTRL_PS_POLL = 10,
	CTRL_RTS = 11,
	CTRL_CTS = 12,
	CTRL_ACK = 13,
	CTRL_CF_END = 14,
	CTRL_CF_END_CF_ACK = 15,
};

inline constexpr std::array<std::string_view, 16> ctrl_subtype_names = {
	"Reserved(0)",
	"Reserved(1)",
	"Trigger",
	"TACK",
	"BFReportPoll",
	"NDPAnnounce",
	"CtrlExt",
	"CtrlWrapper",
	"BAR",
	"BA",
	"PS-Poll",
	"RTS",
	"CTS",
	"ACK",
	"CF-End",
	"CF-End+CF-Ack",
};

// Data frame subtypes - IEEE 802.11-2024, Section 9.3.2, Table 9-1
enum DataSubtype : uint8_t {
	DATA = 0,
	DATA_CF_ACK = 1,
	DATA_CF_POLL = 2,
	DATA_CF_ACK_POLL = 3,
	DATA_NULL = 4, // Null Data - no payload, used for power management signalling
	CF_ACK = 5,
	CF_POLL = 6,
	CF_ACK_POLL = 7,
	QOS_DATA = 8,
	QOS_DATA_CF_ACK = 9,
	QOS_DATA_CF_POLL = 10,
	QOS_DATA_CF_ACK_POLL = 11,
	QOS_NULL = 12, // QoS Null Data - no payload, QoS variant of Null Data
	QOS_CF_POLL = 14,
	QOS_CF_ACK_POLL = 15,
};

inline constexpr std::array<std::string_view, 16> data_subtype_names = {
	"Data",
	"Data+CF-Ack",
	"Data+CF-Poll",
	"Data+CF-Ack+CF-Poll",
	"Null",
	"CF-Ack",
	"CF-Poll",
	"CF-Ack+CF-Poll",
	"QoS-Data",
	"QoS-Data+CF-Ack",
	"QoS-Data+CF-Poll",
	"QoS-Data+CF-Ack+CF-Poll",
	"QoS-Null",
	"Reserved(13)",
	"QoS-CF-Poll",
	"QoS-CF-Ack+CF-Poll",
};

//--------- to_string helpers
inline std::string_view to_string(const uint8_t type, const uint8_t subtype) {
	if(subtype >= 16) { return "<invalid subtype>"; }
	if(type == TYPE_MGMT) { return mgmt_subtype_names[subtype]; }
	if(type == TYPE_CTRL) { return ctrl_subtype_names[subtype]; }
	if(type == TYPE_DATA) { return data_subtype_names[subtype]; }
	return "<invalid type>";
}

inline std::string_view to_string(const MgmtSubtype s) { return mgmt_subtype_names[s]; }

inline std::string_view to_string(const CtrlSubtype s) { return ctrl_subtype_names[s]; }

inline std::string_view to_string(const DataSubtype s) { return data_subtype_names[s]; }
}
