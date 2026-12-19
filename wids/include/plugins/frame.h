#pragma once
#include <filesystem>
#include <pcap.h>
#include <span>
#include <vector>
#include "net_parser/byte_order.h"
#include "net_parser/dot11/common.h"
#include "net_parser/mac_addr.h"
#include "net_parser/radiotap_defs.h"

namespace wpa3_tester {
// Thin view into a pcap packet - no copies, references into the raw buffer.
struct Dot11Frame {
	const dot11::MgmtHdr &hdr;
	std::span<const uint8_t> body;
	// forwarders so plugin code doesn't need to change
	const dot11::FrameControl &fc = hdr.fc;
	const MacAddr &addr1 = hdr.addr1;
	const MacAddr &addr2 = hdr.addr2;
	const MacAddr &addr3 = hdr.addr3;
};

// Returns 4 if the radiotap Flags field says the frame includes an FCS at the end, else 0.
inline size_t radiotap_fcs_len(const uint8_t *raw, const size_t caplen, const size_t rt_len) {
	if(caplen < radiotap::RT_HDR_SIZE || rt_len < radiotap::RT_HDR_SIZE || rt_len > caplen) { return 0; }
	const auto flags_off = radiotap::field_offset(std::span(raw, caplen), rt_len, radiotap::FLAGS);
	if(!flags_off || *flags_off >= rt_len) { return 0; }
	return (raw[*flags_off] & radiotap::F_FCS) ? 4 : 0;
}

// Open pcap (DLT_IEEE802_11_RADIO), call cb for each parseable 802.11 frame.
template<typename FrameCallback>
inline void for_each_dot11(const std::filesystem::path &pcap_path, FrameCallback &&cb) {
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *p = pcap_open_offline(pcap_path.c_str(), errbuf);
	if(!p) { return; }
	if(pcap_datalink(p) != DLT_IEEE802_11_RADIO) {
		pcap_close(p);
		return;
	}
	pcap_pkthdr *hdr;
	const uint8_t *raw;
	while(pcap_next_ex(p, &hdr, &raw) > 0) {
		if(hdr->caplen < radiotap::RT_HDR_SIZE) { continue; }
		const auto rt_len = radiotap::get_rt_len(std::span(raw, hdr->caplen));
		if(rt_len + sizeof(dot11::MgmtHdr) > hdr->caplen) { continue; }
		const auto &d11 = *reinterpret_cast<const dot11::MgmtHdr *>(raw + rt_len);
		const auto body_start = raw + rt_len + sizeof(dot11::MgmtHdr);
		size_t body_len = hdr->caplen - rt_len - sizeof(dot11::MgmtHdr);
		const size_t fcs_len = radiotap_fcs_len(raw, hdr->caplen, rt_len);
		if(fcs_len && body_len >= fcs_len) { body_len -= fcs_len; }
		cb(static_cast<int64_t>(hdr->ts.tv_sec), { d11, { body_start, body_len } });
	}
	pcap_close(p);
}

// Sliding 1-second window: returns max frame count in any 1-sec window,
// sets peak_ts to the start of that window. ts_vec must be non-empty; sorted in-place.
inline int max_per_second(std::vector<int64_t> &ts_vec, int64_t &peak_ts) {
	std::ranges::sort(ts_vec);
	int best = 0;
	int64_t best_ts = ts_vec[0];
	for(size_t i = 0; i < ts_vec.size(); ++i) {
		const auto end_it = std::lower_bound(ts_vec.begin() + static_cast<ptrdiff_t>(i), ts_vec.end(), ts_vec[i] + 1);
		const int n = static_cast<int>(std::distance(ts_vec.begin() + static_cast<ptrdiff_t>(i), end_it));
		if(n > best) {
			best = n;
			best_ts = ts_vec[i];
		}
	}
	peak_ts = best_ts;
	return best;
}
}
