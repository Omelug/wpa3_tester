#include <map>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/dot11/mgmt.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace wpa3_tester;
using namespace dot11;
// Detects spoofed AssocResp error floods.
// ghost_attack: floods AssocResp(status=43=INVALID_AKMP) from spoofed AP MAC to STA.
//
// Heuristic: >= threshold non-retry AssocResp errors in a 1-second window
// on the same src/dst pair. A single legitimate rejection (unsupported AKMP,
// rates, capabilities, ...) does not trigger an alert.
static constexpr int ASSOC_REJECT_FLOOD_THRESHOLD = 3;

void AssocSpoofDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_ASSOC_RESP) { return; }
	if(f.body.size() < sizeof(AssocRespFixed)) { return; }
	if(f.fc.is_set(FC1_RETRY)) { return; }
	const auto status = byte_order::load_le<uint16_t>(f.body, offsetof(AssocRespFixed, status));
	if(status == STATUS_SUCCESS) { return; }
	const string src = f.addr2.to_string();
	const string dst = f.addr1.to_string();
	auto &stats = frames_[src + "|" + dst];
	if(stats.timestamps.empty()) {
		stats.src = src;
		stats.dst = dst;
		stats.status = status;
	}
	stats.timestamps.push_back(ts);
}

vector<Alert> AssocSpoofDetector::finish() {
	vector<Alert> out;
	for(auto &[key, stats]: frames_) {
		int64_t peak_ts = 0;
		const int count = max_per_second(stats.timestamps, peak_ts);
		if(count < ASSOC_REJECT_FLOOD_THRESHOLD) { continue; }
		Alert a;
		a.ts_sec = peak_ts;
		a.phyname = "IEEE802.11";
		a.devmac = stats.src;
		a.header = "ASSOCSPOOF";
		a.text = "Repeated AssocResp errors: " + to_string(count) + "/s status=" + to_string(stats.status) +
			" from=" + stats.src + " to=" + stats.dst;
		out.push_back(std::move(a));
	}
	return out;
}
