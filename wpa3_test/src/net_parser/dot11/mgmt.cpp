#include "net_parser/dot11/mgmt.h"
#include <cstring>
#include <span>
#include <string_view>
#include <vector>
#include "net_parser/byte_order.h"
#include "net_parser/dot11/ie.h"

namespace wpa3_tester::dot11 {

std::vector<uint8_t> make_deauth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid) {
	MgmtHdr hdr{};
	hdr.fc = { make_fc0(TYPE_MGMT, MGMT_DEAUTH), 0 };
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	constexpr DeauthFixed fixed{
		.reason = REASON_CLASS3_FRAME_NONASSOC,
	};
	std::vector<uint8_t> f(sizeof(hdr) + sizeof(fixed));
	memcpy(f.data(), &hdr, sizeof(hdr));
	memcpy(f.data() + sizeof(hdr), &fixed, sizeof(fixed));
	return f;
}

std::vector<uint8_t> make_auth(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid, const AuthAlg alg,
	const AuthSeq seq, const Status status) {
	MgmtHdr hdr{};
	hdr.fc = { make_fc0(TYPE_MGMT, MGMT_AUTH), 0 };
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	const AuthFixed fixed{
		.algorithm = alg,
		.sequence = seq,
		.status = status,
	};
	std::vector<uint8_t> f(sizeof(hdr) + sizeof(fixed));
	memcpy(f.data(), &hdr, sizeof(hdr));
	memcpy(f.data() + sizeof(hdr), &fixed, sizeof(fixed));
	return f;
}

std::vector<uint8_t> make_assoc_resp(const MacAddr &dst, const MacAddr &src, const MacAddr &bssid, const CapInfo caps,
	const Status status, const AID aid) {
	MgmtHdr hdr{};
	hdr.fc = { make_fc0(TYPE_MGMT, MGMT_ASSOC_RESP), 0 };
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = bssid;
	const AssocRespFixed fixed{
		.capabilities = caps,
		.status = status,
		.aid = aid,
	};
	std::vector<uint8_t> f(sizeof(hdr) + sizeof(fixed));
	memcpy(f.data(), &hdr, sizeof(hdr));
	memcpy(f.data() + sizeof(hdr), &fixed, sizeof(fixed));
	return f;
}

std::vector<uint8_t> make_assoc_req(
	const MacAddr &dst, const MacAddr &src, const std::string_view ssid, const std::span<const uint8_t> rsn_ie) {
	MgmtHdr hdr{};
	hdr.fc = { make_fc0(TYPE_MGMT, MGMT_ASSOC_REQ), 0 };
	hdr.addr1 = dst;
	hdr.addr2 = src;
	hdr.addr3 = dst; // BSSID
	constexpr AssocReqFixed fixed{
		.capabilities = static_cast<CapInfo>(CAP_ESS | CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT_TIME),
		.listen_interval = static_cast<ListenInterval>(10),
	};
	std::vector<uint8_t> f(sizeof(hdr) + sizeof(fixed));
	memcpy(f.data(), &hdr, sizeof(hdr));
	memcpy(f.data() + sizeof(hdr), &fixed, sizeof(fixed));
	push_ie(f, IE_SSID, std::span{ reinterpret_cast<const uint8_t *>(ssid.data()), ssid.size() });
	static constexpr uint8_t rates[] = { 0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c };
	push_ie(f, IE_RATES, std::span<const uint8_t>{ rates });
	if(!rsn_ie.empty()) { push_ie(f, IE_RSN, rsn_ie); }
	return f;
}

uint64_t get_beacon_timestamp(const std::span<const uint8_t> frame) {
	if(frame.size() < sizeof(MgmtHdr) + sizeof(BeaconFixed)) { return 0; }
	constexpr size_t off = sizeof(MgmtHdr) + offsetof(BeaconFixed, timestamp);
	return byte_order::load_le<uint64_t>(frame, off);
}

void set_beacon_timestamp(const std::span<uint8_t> frame, const uint64_t timestamp) {
	if(frame.size() < sizeof(MgmtHdr) + sizeof(BeaconFixed)) { return; }
	constexpr size_t off = sizeof(MgmtHdr) + offsetof(BeaconFixed, timestamp);
	byte_order::store_le<uint64_t>(frame, off, timestamp);
}

}
