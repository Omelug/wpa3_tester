#include <algorithm>
#include <map>
#include <ranges>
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
// detects spoofed SAE Auth rejection frames.
// peer_deceiver: injects Auth(algo=SAE, seq=1, status=77=UNSUPPORTED_GROUP) from spoofed AP MAC to STA
// bad_token:     injects Auth(algo=SAE, seq=2, status!=0) from spoofed AP MAC to STA
// bad_status_code / vendor case3:
//                injects SAE Auth Confirm(algo=SAE, seq=2, status!=0) from many spoofed STA
//                source MACs towards the AP.
//
// Heuristic: any SAE Auth frame with non-zero status
// One alert per unique source MAC to avoid per-frame noise
// (attacks like back_to_the_future fuzz the destination MAC on every frame)
//
// If >= AUTH_REJECTION_MAC_THRESHOLD distinct source MACs send SAE Auth rejections to the same destination,
// collapse them into one aggregated alert
static constexpr size_t AUTH_REJECTION_MAC_THRESHOLD = 5;

void AuthSpoofDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_AUTH) { return; }
	if(f.body.size() < sizeof(AuthFixed)) { return; }
	const auto algo = byte_order::load_le<uint16_t>(f.body, offsetof(AuthFixed, algorithm));
	const auto seq = byte_order::load_le<uint16_t>(f.body, offsetof(AuthFixed, sequence));
	const auto status = byte_order::load_le<uint16_t>(f.body, offsetof(AuthFixed, status));
	if(algo != AUTH_ALG_SAE || status == STATUS_SUCCESS) { return; }
	const string src = f.addr2.to_string();
	const string dst = f.addr1.to_string();
	Alert a;
	a.ts_sec = ts;
	a.phyname = "IEEE802.11";
	a.devmac = src;
	a.header = "AUTHSPOOF";
	a.text = "Spoofed SAE Auth rejection: seq=" + to_string(seq) + " status=" + to_string(status) + " from=" + src +
		" to=" + dst;
	sources_[dst].try_emplace(src, ts);
	alert_dst_.try_emplace(src, dst);
	seen_.emplace(src, std::move(a));
}

vector<Alert> AuthSpoofDetector::finish() {
	vector<Alert> out;
	std::map<std::string, bool> aggregated_dsts;
	for(auto &[dst, sources]: sources_) {
		if(sources.size() < AUTH_REJECTION_MAC_THRESHOLD) { continue; }
		aggregated_dsts[dst] = true;
		Alert a;
		a.ts_sec = sources.begin()->second;
		for(const auto &ts: sources | views::values) { a.ts_sec = min(a.ts_sec, ts); }
		a.phyname = "IEEE802.11";
		a.devmac = dst;
		a.header = "AUTHSPOOF";
		a.text = "SAE Auth rejection from " + to_string(sources.size()) + " MAC addresses to " + dst;
		out.push_back(std::move(a));
	}
	for(auto &[key, alert]: seen_) {
		const auto it = alert_dst_.find(key);
		if(it != alert_dst_.end() && aggregated_dsts.contains(it->second)) { continue; }
		out.push_back(std::move(alert));
	}
	return out;
}
