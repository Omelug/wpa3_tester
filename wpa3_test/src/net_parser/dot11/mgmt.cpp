#include <cstring>
#include <vector>
#include "net_parser/dot11/mgmt.h"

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

}
