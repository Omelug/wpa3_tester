#include "net_parser/dot11/data.h"
#include <array>
#include <cstring>
#include <span>
#include "net_parser/dot11/common.h"
#include "net_parser/dot11/ie.h"
#include "net_parser/llc_snap_defs.h"
#include "net_parser/radiotap_defs.h"
namespace wpa3_tester::dot11 {
std::vector<uint8_t> make_null_data(const MacAddr &dst, const MacAddr &ap_mac, const bool more_data) {
	// FC byte 0: Type=DATA(2<<2=0x08), Subtype=NULL(4<<4=0x40) -> 0x48
	// FC byte 1: FromDS=1(0x02), MoreData=more_data(0x20)
	const auto fc1 = static_cast<uint8_t>(FC1_FROM_DS | (more_data ? FC1_MORE_DATA : 0));
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_DATA, DATA_NULL), fc1};
	hdr.addr1 = dst;     // RA = STA
	hdr.addr2 = ap_mac;  // TA = AP
	hdr.addr3 = ap_mac;  // BSSID
	std::vector<uint8_t> frame(radiotap::TX_HDR_LEN + sizeof(hdr));
	memcpy(frame.data(), radiotap::TX_INJECT_HDR.data(), radiotap::TX_HDR_LEN);
	memcpy(frame.data() + radiotap::TX_HDR_LEN, &hdr, sizeof(hdr));
	return frame;
}
const Dot11QoSDataHdr *parse_qos_data(const std::vector<uint8_t> &raw, const uint16_t rt_len) {
	if(raw.size() < rt_len + sizeof(Dot11QoSDataHdr)) return nullptr;
	return reinterpret_cast<const Dot11QoSDataHdr *>(raw.data() + rt_len);
}
static std::vector<uint8_t> build_data_hdr(
	const uint8_t fc0, const uint8_t fc1,
	const MacAddr &a1, const MacAddr &a2, const MacAddr &a3, const uint16_t seq_ctl) {
	MgmtHdr hdr{};
	hdr.fc = {fc0, fc1};
	hdr.addr1 = a1; hdr.addr2 = a2; hdr.addr3 = a3;
	hdr.seq_ctl = seq_ctl;
	std::vector<uint8_t> f(sizeof(hdr));
	memcpy(f.data(), &hdr, sizeof(hdr));
	return f;
}
std::vector<uint8_t> make_data_frame(
	const MacAddr &a1, const MacAddr &a2, const MacAddr &a3,
	const uint16_t seq_num, const uint8_t frag_num,
	const bool to_ds, const bool from_ds, const bool more_frag,
	const std::span<const uint8_t> payload) {
	constexpr uint8_t fc0 = make_fc0(TYPE_DATA, DATA);
	const auto fc1 = static_cast<uint8_t>(
		(to_ds    ? FC1_TO_DS    : 0) |
		(from_ds  ? FC1_FROM_DS  : 0) |
		(more_frag ? FC1_MORE_FRAG : 0));
	const auto seq_ctl = static_cast<uint16_t>((seq_num << SEQCTL_SEQ_SHIFT) | (frag_num & SEQCTL_FRAG_MASK));
	auto f = build_data_hdr(fc0, fc1, a1, a2, a3, seq_ctl);
	f.insert(f.end(), payload.begin(), payload.end());
	return f;
}
std::vector<uint8_t> make_qos_data_frame(
	const MacAddr &a1, const MacAddr &a2, const MacAddr &a3,
	const uint16_t seq_num, const uint16_t qos_ctl,
	const bool to_ds, const bool from_ds, const bool more_frag,
	const std::span<const uint8_t> payload) {
	constexpr uint8_t fc0 = make_fc0(TYPE_DATA, QOS_DATA);
	const auto fc1 = static_cast<uint8_t>(
		(to_ds    ? FC1_TO_DS    : 0) |
		(from_ds  ? FC1_FROM_DS  : 0) |
		(more_frag ? FC1_MORE_FRAG : 0));
	const auto seq_ctl = static_cast<uint16_t>(seq_num << SEQCTL_SEQ_SHIFT);
	auto f = build_data_hdr(fc0, fc1, a1, a2, a3, seq_ctl);
	f.push_back(static_cast<uint8_t>(qos_ctl));
	f.push_back(static_cast<uint8_t>(qos_ctl >> 8));
	f.insert(f.end(), payload.begin(), payload.end());
	return f;
}
std::vector<uint8_t> make_probe_request(
	const MacAddr &dst, const MacAddr &src, const uint16_t seq_num,
	const std::span<const uint8_t> ssid, const std::span<const uint8_t> rates,
	const std::optional<MacAddr> bssid) {
	constexpr uint8_t fc0 = make_fc0(TYPE_MGMT, MGMT_PROBE_REQ);
	const auto seq_ctl = static_cast<uint16_t>(seq_num << SEQCTL_SEQ_SHIFT);
	auto f = build_data_hdr(fc0, 0, dst, src, bssid.value_or(dst), seq_ctl);
	push_ie(f, IE_SSID, ssid);
	if(!rates.empty()) push_ie(f, IE_RATES, rates);
	return f;
}
std::vector<uint8_t> make_null_data_to_ap(const MacAddr &ap, const MacAddr &sta, const bool power_save) {
	const auto fc1 = static_cast<uint8_t>(FC1_TO_DS | (power_save ? FC1_PWR_MGMT : 0));
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_DATA, DATA_NULL), fc1};
	hdr.addr1 = ap;   // RA = AP
	hdr.addr2 = sta;  // TA = STA
	hdr.addr3 = ap;   // BSSID
	std::vector<uint8_t> frame(sizeof(hdr));
	memcpy(frame.data(), &hdr, sizeof(hdr));
	return frame;
}
static std::vector<uint8_t> wrap_llc_snap_eapol(const std::span<const uint8_t> eapol_payload) {
	// LLC/SNAP header for EAPOL: AA-AA-03-00-00-00-88-8E
	// IEEE 802.11-2024, Annex M, Table M-1; IETF RFC 1042
	const auto header_bytes = llc_snap::to_bytes(llc_snap::HDR_EAPOL);
	std::vector<uint8_t> payload;
	payload.reserve(header_bytes.size() + eapol_payload.size());
	payload.insert(payload.end(), header_bytes.begin(), header_bytes.end());
	payload.insert(payload.end(), eapol_payload.begin(), eapol_payload.end());
	return payload;
}
std::vector<uint8_t> make_data_eapol(const MacAddr &ap, const MacAddr &sta,
	const std::span<const uint8_t> eapol_payload) {
	const auto payload = wrap_llc_snap_eapol(eapol_payload);
	return make_data_frame(ap, sta, ap, 0, 0, /*to_ds=*/true, /*from_ds=*/false, false, payload);
}
std::vector<uint8_t> make_data_eapol_from_ap(const MacAddr &ap, const MacAddr &sta,
	const std::span<const uint8_t> eapol_payload) {
	const auto payload = wrap_llc_snap_eapol(eapol_payload);
	return make_data_frame(sta, ap, ap, 0, 0, /*to_ds=*/false, /*from_ds=*/true, false, payload);
}
}
