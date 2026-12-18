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
// Detects SAE commit flood (dragondrain, cookie_guzzler, double_decker, etc.).
// SAE commit = Auth(algo=SAE=3, seq=1).
// Counts commits per 1-second window per BSSID; fires if >THRESHOLD in any window.
static constexpr int SAE_FLOOD_THRESHOLD = 20;

vector<Alert> run_sae_flood(const path &pcap) {
	// bssid -> sorted commit timestamps
	map<string, vector<int64_t>> commits;
	for_each_dot11(pcap, [&](int64_t ts, const Dot11Frame &f) {
		if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_AUTH) { return; }
		if(f.body.size() < AUTH_FIXED_SIZE) { return; }
		if(byte_order::load_le<uint16_t>(f.body.data()) != AUTH_ALG_SAE) { return; }
		if(byte_order::load_le<uint16_t>(f.body.data() + 2) != 1) {
			return; // seq=1 (commit)
		}
		commits[f.addr3.to_string()].push_back(ts);
	});
	vector<Alert> out;
	for(auto &[bssid, ts_vec]: commits) {
		int64_t peak_ts = 0;
		int count = max_per_second(ts_vec, peak_ts);
		if(count < SAE_FLOOD_THRESHOLD) { continue; }
		Alert a;
		a.ts_sec = peak_ts;
		a.phyname = "IEEE802.11";
		a.devmac = bssid;
		a.header = "SAECOMMITFLOOD";
		a.text = "SAE commit flood: " + to_string(count) + " commits/sec to " + bssid +
			" (total=" + to_string(ts_vec.size()) + ")";
		out.push_back(std::move(a));
	}
	return out;
}
