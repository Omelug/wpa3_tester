#include <map>
#include <pcap.h>
#include <span>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/dot11/ctrl.h"
#include "net_parser/radiotap_defs.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace dot11;

// SSC field: IEEE 802.11-2024, 9.3.1.7
// bits[3:0]=FN
// bits[15:4]=SSN (little-endian)
static constexpr uint16_t SSC_FN_MASK = 0x000F;
static constexpr uint16_t SSC_SSN_SHIFT = 4;

// BARS: attacker sniffs a legitimate QoS SC and replays it as BAR (FN=0, valid SSN)
// Normal BAR rate is very low (hole recovery only); 10/sec is well above that.
// rate threshold; upgrade to SSN-vs-data comparison if false positives appear
static constexpr int BARS_THRESHOLD = 10;

struct SpoofKey {
	string ta;
	string ra;
	uint8_t fn = 0;
	uint16_t ssn = 0;
	int64_t ts = 0;
};

vector<Alert> Bl0ckDetector::run(const path &pcap) {
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *p = pcap_open_offline(pcap.c_str(), errbuf);
	// "TA|RA" -> first occurrence (deduplicate per pair)
	map<string, SpoofKey> bar_spoof;	  // FN!=0 BAR
	map<string, SpoofKey> ba_spoof;		  // FN!=0 BA
	map<string, vector<int64_t>> bars_ts; // FN==0 BAR timestamps (BARS)

	if(p && pcap_datalink(p) == DLT_IEEE802_11_RADIO) {
		pcap_pkthdr *hdr;
		const uint8_t *raw;
		while(pcap_next_ex(p, &hdr, &raw) > 0) {
			if(hdr->caplen < radiotap::RT_HDR_SIZE + 2u) { continue; }
			const auto rt = radiotap::get_rt_len(span(raw, hdr->caplen));
			if(!rt || rt + sizeof(BARHdr) > hdr->caplen) { continue; }
			const auto &f = *reinterpret_cast<const BARHdr *>(raw + rt);
			if(f.ctrl.fc.type() != TYPE_CTRL) { continue; }
			if(f.ctrl.fc.subtype() != CTRL_BAR && f.ctrl.fc.subtype() != CTRL_BA) { continue; }
			const auto fn = static_cast<uint8_t>(f.ssc & SSC_FN_MASK);
			const int64_t ts = hdr->ts.tv_sec;
			const string key = f.ctrl.addr2.to_string() + "|" + f.ctrl.addr1.to_string();
			if(fn != 0) {
				const SpoofKey sk{ f.ctrl.addr2.to_string(),
					f.ctrl.addr1.to_string(),
					fn,
					static_cast<uint16_t>(f.ssc >> SSC_SSN_SHIFT),
					ts };
				if(f.ctrl.fc.subtype() == CTRL_BAR) {
					bar_spoof.try_emplace(key, sk);
				} else {
					ba_spoof.try_emplace(key, sk);
				}
			} else if(f.ctrl.fc.subtype() == CTRL_BAR) {
				bars_ts[key].push_back(ts);
			}
		}
	}
	if(p) { pcap_close(p); }

	vector<Alert> out;

	for(const auto &sk: bar_spoof | views::values) {
		Alert a;
		a.ts_sec = sk.ts;
		a.phyname = "IEEE802.11";
		a.devmac = sk.ta;
		a.header = "BARSPOOF";
		a.text = "Bl0ck : BAR from " + sk.ta + " to " + sk.ra + " with FN=" + to_string(sk.fn) +
			" SSN=" + to_string(sk.ssn) +
			" (IEEE 802.11 requires FN=0; non-zero FN advances reorder window, discarding legitimate QoS data)";
		out.push_back(std::move(a));
	}

	for(auto &[key, ts_vec]: bars_ts) {
		int64_t peak_ts = 0;
		const int cnt = max_per_second(ts_vec, peak_ts);
		if(cnt < BARS_THRESHOLD) { continue; }
		const auto sep = key.find('|');
		const string ta = sep != string::npos ? key.substr(0, sep) : key;
		const string ra = sep != string::npos ? key.substr(sep + 1) : "?";
		Alert a;
		a.ts_sec = peak_ts;
		a.phyname = "IEEE802.11";
		a.devmac = ta;
		a.header = "BARSFLOOD";
		a.text = "Bl0ck (BARS): " + to_string(cnt) + " BAR/sec from " + ta + " to " + ra +
			" with FN=0 (sniffed SC replay; total=" + to_string(ts_vec.size()) + ")";
		out.push_back(std::move(a));
	}

	for(const auto &sk: ba_spoof | views::values) {
		Alert a;
		a.ts_sec = sk.ts;
		a.phyname = "IEEE802.11";
		a.devmac = sk.ta;
		a.header = "BASPOOF";
		a.text = "Bl0ck : BA from " + sk.ta + " to " + sk.ra + " with FN=" + to_string(sk.fn) +
			" SSN=" + to_string(sk.ssn) +
			" (IEEE 802.11 requires FN=0; spoofed BA causes AP to treat QoS data as lost)";
		out.push_back(std::move(a));
	}

	return out;
}
