#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "plugins/detectors.h"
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
// WPA3/PMF protects SA Query Action frames, so the category/action bytes are encrypted
// in real captures. Without a WPA3 password, count protected Action frames per MAC pair,
// restricted to SA Query-sized ciphertext bodies (4 B plaintext + CCMP/GCMP overhead + optional FCS).
static constexpr int SA_QUERY_THRESHOLD = 10;
static constexpr size_t SA_QUERY_PROTECTED_MIN = 20; // CCMP-128: 8 B header + 4 B data + 8 B MIC
static constexpr size_t SA_QUERY_PROTECTED_MAX = 32; // GCMP-256 / CCMP-256 with MIC-16 + FCS

void SaQueryDosDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_MGMT || (f.fc.subtype() != MGMT_ACTION && f.fc.subtype() != MGMT_ACTION_NO_ACK)) { return; }
	if(f.fc.is_set(FC1_PROTECTED)) {
		if(f.body.size() < SA_QUERY_PROTECTED_MIN || f.body.size() > SA_QUERY_PROTECTED_MAX) { return; }
		const string a1 = f.addr1.to_string();
		const string a2 = f.addr2.to_string();
		const string key = a1 < a2 ? a1 + "|" + a2 : a2 + "|" + a1;
		requests_[key].push_back(ts);
		pair_target_.try_emplace(key, a1);
		protected_.try_emplace(key, true);
		return;
	}
	if(f.body.size() < ACTION_HDR_SIZE) { return; }
	if(f.body[ACTION_CATEGORY_OFF] != ACTION_CAT_SA_QUERY || f.body[ACTION_CODE_OFF] != SA_QUERY_REQUEST) { return; }
	const string target = f.addr1.to_string();
	requests_[target].push_back(ts);
	protected_.try_emplace(target, false);
}

vector<Alert> SaQueryDosDetector::finish() {
	vector<Alert> out;
	for(auto &[target, ts_vec]: requests_) {
		int64_t peak_ts = 0;
		const int count = max_per_second(ts_vec, peak_ts);
		if(count < SA_QUERY_THRESHOLD) { continue; }
		Alert a;
		a.ts_sec = peak_ts;
		a.phyname = "IEEE802.11";
		const auto it = pair_target_.find(target);
		a.devmac = it != pair_target_.end() ? it->second : target;
		a.header = "SAQUERYFLOOD";
		a.text = "SA Query DoS: " + to_string(count) + (protected_.at(target) ? " protected" : " unprotected") +
			" SA Query-sized Action frames/sec targeting " + a.devmac + " (total=" + to_string(ts_vec.size()) + ")";
		out.push_back(std::move(a));
	}
	return out;
}
