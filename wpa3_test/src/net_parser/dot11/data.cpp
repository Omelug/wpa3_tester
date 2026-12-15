#include "net_parser/dot11/data.h"
#include <cstring>
#include "net_parser/dot11/common.h"
#include "net_parser/radiotap_defs.h"

namespace wpa3_tester::dot11 {

std::vector<uint8_t> make_null_data(const MacAddr &dst, const MacAddr &ap_mac, const bool more_data) {
	// FC byte 0: Type=DATA(2<<2=0x08), Subtype=NULL(4<<4=0x40) -> 0x48
	// FC byte 1: FromDS=1(0x02), MoreData=more_data(0x20)
	const uint8_t fc1 = static_cast<uint8_t>(FC1_FROM_DS | (more_data ? FC1_MORE_DATA : 0));
	MgmtHdr hdr{};
	hdr.fc = static_cast<uint16_t>(
		(TYPE_DATA << FC_TYPE_SHIFT) | (DATA_NULL << FC_SUBTYPE_SHIFT) |
		(static_cast<uint16_t>(fc1) << 8));
	hdr.addr1 = dst;     // RA = STA
	hdr.addr2 = ap_mac;  // TA = AP
	hdr.addr3 = ap_mac;  // BSSID
	std::vector<uint8_t> frame(radiotap::TX_HDR_LEN + sizeof(hdr));
	memcpy(frame.data(), radiotap::TX_INJECT_HDR.data(), radiotap::TX_HDR_LEN);
	memcpy(frame.data() + radiotap::TX_HDR_LEN, &hdr, sizeof(hdr));
	return frame;
}

}
