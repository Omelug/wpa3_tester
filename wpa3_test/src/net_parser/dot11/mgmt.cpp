#include <cstring>
#include <span>
#include <string_view>
#include <vector>
#include "net_parser/dot11/ie.h"
#include "net_parser/dot11/mgmt.h"
#include "net_parser/byte_order.h"

namespace wpa3_tester::dot11 {

std::vector<uint8_t> make_deauth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid) {
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_MGMT, MGMT_DEAUTH), 0};
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	std::vector<uint8_t> f(sizeof(hdr) + 2);
	memcpy(f.data(), &hdr, sizeof(hdr));
	f[sizeof(hdr)]     = static_cast<uint8_t>(REASON_CLASS3_FRAME_NONASSOC);
	f[sizeof(hdr) + 1] = static_cast<uint8_t>(REASON_CLASS3_FRAME_NONASSOC >> 8);
	return f;
}

std::vector<uint8_t> make_auth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid,
	const AuthAlg alg, const AuthSeq seq, const Status status) {
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_MGMT, MGMT_AUTH), 0};
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	std::vector<uint8_t> f(sizeof(hdr) + AUTH_FIXED_SIZE);
	memcpy(f.data(), &hdr, sizeof(hdr));
	uint8_t *p = f.data() + sizeof(hdr);
	p[0] = static_cast<uint8_t>(alg);    p[1] = static_cast<uint8_t>(alg >> 8);
	p[2] = static_cast<uint8_t>(seq);    p[3] = static_cast<uint8_t>(seq >> 8);
	p[4] = static_cast<uint8_t>(status); p[5] = static_cast<uint8_t>(status >> 8);
	return f;
}

std::vector<uint8_t> make_assoc_resp(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid,
	const CapInfo caps, const Status status, const AID aid) {
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_MGMT, MGMT_ASSOC_RESP), 0};
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	std::vector<uint8_t> f(sizeof(hdr) + ASSOC_RESP_FIXED);
	memcpy(f.data(), &hdr, sizeof(hdr));
	uint8_t *p = f.data() + sizeof(hdr);
	p[0] = static_cast<uint8_t>(caps);   p[1] = static_cast<uint8_t>(caps >> 8);
	p[2] = static_cast<uint8_t>(status); p[3] = static_cast<uint8_t>(status >> 8);
	p[4] = static_cast<uint8_t>(aid);    p[5] = static_cast<uint8_t>(aid >> 8);
	return f;
}

std::vector<uint8_t> make_assoc_req(const MacAddr &dst, const MacAddr &src,
	const std::string_view ssid, const std::span<const uint8_t> rsn_ie) {
	MgmtHdr hdr{};
	hdr.fc = {make_fc0(TYPE_MGMT, MGMT_ASSOC_REQ), 0};
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = dst; // BSSID
	std::vector<uint8_t> f(sizeof(hdr) + ASSOC_REQ_FIXED);
	memcpy(f.data(), &hdr, sizeof(hdr));
	uint8_t *fixed = f.data() + sizeof(hdr);
	// CapInfo: ESS | ShortPreamble | ShortSlotTime
	constexpr uint16_t cap = CAP_ESS | CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT_TIME;
	fixed[0] = static_cast<uint8_t>(cap); fixed[1] = static_cast<uint8_t>(cap >> 8);
	// ListenInterval = 10 beacon intervals
	fixed[2] = 10; fixed[3] = 0;
	push_ie(f, IE_SSID, std::span<const uint8_t>{reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size()});
	static constexpr uint8_t rates[] = { 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c };
	push_ie(f, IE_RATES, std::span<const uint8_t>{rates});
	if(!rsn_ie.empty()) push_ie(f, IE_RSN, rsn_ie);
	return f;
}

uint64_t get_beacon_timestamp(const std::span<const uint8_t> frame) {
	if(frame.size() < sizeof(MgmtHdr) + sizeof(BeaconFixed)) return 0;
	constexpr size_t off = sizeof(MgmtHdr) + offsetof(BeaconFixed, timestamp);
	return byte_order::load_le<uint64_t>(frame, off);
}

void set_beacon_timestamp(const std::span<uint8_t> frame, const uint64_t timestamp) {
	if(frame.size() < sizeof(MgmtHdr) + sizeof(BeaconFixed)) return;
	constexpr size_t off = sizeof(MgmtHdr) + offsetof(BeaconFixed, timestamp);
	byte_order::store_le<uint64_t>(frame, off, timestamp);
}

}
