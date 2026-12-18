#include <filesystem>
#include <map>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace dot11;
// Detects SA Query Request flood (sa_query_dos attack).
// SA Query Request = Action frame with Category=8, Action=0 (IEEE 802.11-2020 9.6.8).
// Normal rate: at most ~5/sec per STA (one per SA Query timeout, ~200 ms).
// Flood: >THRESHOLD requests/sec targeting the same STA.
static constexpr int SA_QUERY_THRESHOLD = 10;

vector<Alert> run_sa_query_dos(const path &pcap) {
	// target STA MAC -> sorted request timestamps
	map<string, vector<int64_t>> requests;
	for_each_dot11(pcap, [&](int64_t ts, const Dot11Frame &f) {
		if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_ACTION) { return; }
		if(f.body.size() < 2) { return; }
		if(f.body[0] != ACTION_CAT_SA_QUERY || f.body[1] != SA_QUERY_REQUEST) { return; }
		requests[f.addr1.to_string()].push_back(ts);
	});
	vector<Alert> out;
	for(auto &[target, ts_vec]: requests) {
		int64_t peak_ts = 0;
		const int count = max_per_second(ts_vec, peak_ts);
		if(count < SA_QUERY_THRESHOLD) { continue; }
		Alert a;
		a.ts_sec = peak_ts;
		a.phyname = "IEEE802.11";
		a.devmac = target;
		a.header = "SAQUERYFLOOD";
		a.text = "SA Query DoS: " + to_string(count) + " requests/sec targeting " + target +
			" (total=" + to_string(ts_vec.size()) + ")";
		out.push_back(std::move(a));
	}
	return out;
}
