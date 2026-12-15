#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <vector>
#include "net_parser/mac_addr.h"
#include "net_parser/dot11/common.h"
// Data frame builders for IEEE 802.11-2024.
namespace wpa3_tester::dot11 {
// QoS Data frame header (MgmtHdr + QoS Control field)
// IEEE 802.11-2024, Section 9.3.2.2
struct Dot11QoSDataHdr {
	MgmtHdr  hdr;
	uint16_t qos_ctl{};
	[[nodiscard]] uint16_t seq_num()  const { return hdr.seq_ctl >> SEQCTL_SEQ_SHIFT; }
	[[nodiscard]] uint8_t  frag_num() const { return static_cast<uint8_t>(hdr.seq_ctl & SEQCTL_FRAG_MASK); }
};
static_assert(sizeof(Dot11QoSDataHdr) == 26);
// ----------helpers -------------
// Build a Null Data frame (AP -> STA, FromDS=1).
// Used to wake a power-saving STA by signalling MoreData.
// IEEE 802.11-2024, Section 9.3.2.4 (Null Data frame format)
std::vector<uint8_t> make_null_data(const MacAddr &dst, const MacAddr &ap_mac, bool more_data = true);
// Build a Null Data frame (STA -> AP, ToDS=1, no radiotap).
// Used to spoof the client's power-save state at the AP.
// power_save=true sets FC1_PWR_MGMT, telling the AP the client is sleeping.
// IEEE 802.11-2024, Section 9.3.2.4
std::vector<uint8_t> make_null_data_to_ap(const MacAddr &ap, const MacAddr &sta, bool power_save);
// Returns pointer into raw at rt_len offset if the frame is long enough, otherwise nullptr.
const Dot11QoSDataHdr *parse_qos_data(const std::vector<uint8_t> &raw, uint16_t rt_len);
// Build a 3-address Data frame (raw 802.11, no radiotap).
// IEEE 802.11-2024, Section 9.3.2
std::vector<uint8_t> make_data_frame(
	const MacAddr &a1, const MacAddr &a2, const MacAddr &a3,
	uint16_t seq_num, uint8_t frag_num = 0,
	bool to_ds = false, bool from_ds = false, bool more_frag = false,
	std::span<const uint8_t> payload = {});
// Build a 3-address QoS Data frame (raw 802.11, no radiotap).
// IEEE 802.11-2024, Section 9.3.2
std::vector<uint8_t> make_qos_data_frame(
	const MacAddr &a1, const MacAddr &a2, const MacAddr &a3,
	uint16_t seq_num, uint16_t qos_ctl,
	bool to_ds = false, bool from_ds = false, bool more_frag = false,
	std::span<const uint8_t> payload = {});
// Build a Probe Request management frame with SSID and optional Supported Rates IEs.
// IEEE 802.11-2024, Section 9.3.3.10
// addr1=RA (dst), addr2=TA (src), addr3=BSSID (defaults to dst).
std::vector<uint8_t> make_probe_request(
	const MacAddr &dst, const MacAddr &src, uint16_t seq_num,
	std::span<const uint8_t> ssid = {},
	std::span<const uint8_t> rates = {},
	std::optional<MacAddr> bssid = std::nullopt);
// Build a Data frame (ToDS=1, no radiotap) with LLC/SNAP-encapsulated EAPOL payload (STA -> AP).
// IEEE 802.11-2024, Section 9.3.2 + Annex M, Table M-1 (LLC/SNAP)
std::vector<uint8_t> make_data_eapol(const MacAddr &ap, const MacAddr &sta,
	std::span<const uint8_t> eapol_payload);
// Build a Data frame (FromDS=1, no radiotap) with LLC/SNAP-encapsulated EAPOL payload (AP -> STA).
// IEEE 802.11-2024, Section 9.3.2 + Annex M, Table M-1 (LLC/SNAP)
std::vector<uint8_t> make_data_eapol_from_ap(const MacAddr &ap, const MacAddr &sta,
	std::span<const uint8_t> eapol_payload);
}
