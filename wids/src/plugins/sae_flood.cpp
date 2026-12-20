#include <map>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/sae_defs.h"
#include "plugins/detectors.h"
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

void SaeFloodDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_AUTH) { return; }
	if(f.body.size() < sizeof(AuthFixed)) { return; }
	if(byte_order::load_le<uint16_t>(f.body, offsetof(AuthFixed, algorithm)) != AUTH_ALG_SAE) { return; }
	if(byte_order::load_le<uint16_t>(f.body, offsetof(AuthFixed, sequence)) != sae_defs::SAE_COMMIT_SEQ) {
		return; // commit
	}
	commits_[f.addr3.to_string()].push_back(ts);
}

vector<Alert> SaeFloodDetector::finish() {
	vector<Alert> out;
	for(auto &[bssid, ts_vec]: commits_) {
		int64_t peak_ts = 0;
		const int count = max_per_second(ts_vec, peak_ts);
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
