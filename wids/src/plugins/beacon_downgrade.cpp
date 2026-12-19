#include <cstdint>
#include <map>
#include <ranges>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/dot11/ie.h"
#include "net_parser/dot11/mgmt.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"

using namespace std;
using namespace wpa3_tester;
using namespace dot11;

// Detects beacon mode downgrade (expected HT/VHT, found legacy).
// Tracks HT/VHT IEs previously advertised by each BSSID; a later beacon from
// the same BSSID missing HT or VHT capability indicates a spoofed/legacy
// beacon (expected_vht_beacon attack).
void BeaconDowngradeDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_MGMT || f.fc.subtype() != MGMT_BEACON) { return; }
	if(f.body.size() < BEACON_FIXED) { return; }
	const uint8_t *ies = f.body.data() + BEACON_FIXED;
	const size_t ies_len = f.body.size() - BEACON_FIXED;
	bool has_ssid = false;
	bool has_rates = false;
	bool has_tim = false;
	bool has_ht = false;
	bool has_vht = false;
	size_t pos = 0;
	while(pos + IE_HDR_SIZE <= ies_len) {
		const uint8_t tag = ies[pos];
		const uint8_t len = ies[pos + 1];
		if(pos + IE_HDR_SIZE + len > ies_len) { return; } // truncated/malformed beacon
		if(tag == IE_SSID) { has_ssid = true; }
		if(tag == IE_RATES) { has_rates = true; }
		if(tag == IE_TIM) { has_tim = true; }
		if(tag == IE_HT_CAPS || tag == IE_HT_OPERATION) { has_ht = true; }
		if(tag == IE_VHT_CAPS || tag == IE_VHT_OPERATION) { has_vht = true; }
		pos += IE_HDR_SIZE + len;
	}
	if(pos != ies_len) { return; } // trailing garbage / truncated IE header
	// Ignore truncated/tagless fake beacons; real AP beacons have the basic IEs.
	if(!has_ssid || !has_rates || !has_tim) { return; }
	const string bssid = f.addr3.to_string();
	auto &st = states_[bssid];
	if(!st.alerted && ((st.vht && !has_vht) || (st.ht && !has_ht))) {
		const char *expected = st.vht ? "HT/VHT" : "HT";
		const char *found = has_vht ? "HT/VHT" : (has_ht ? "HT-only" : "legacy (no HT/VHT IEs)");
		const string reason =
			string("expected ") + expected + ", found " + found + (st.vht && has_ht ? " (VHT IEs missing)" : "");
		Alert a;
		a.ts_sec = ts;
		a.phyname = "IEEE802.11";
		a.devmac = bssid;
		a.header = "BEACONDOWNGRADE";
		a.text = "Beacon downgrade from " + bssid + ": " + reason;
		alerts_.emplace(bssid, std::move(a));
		st.alerted = true;
	}
	st.ht = st.ht || has_ht;
	st.vht = st.vht || has_vht;
}

vector<Alert> BeaconDowngradeDetector::finish() {
	vector<Alert> out;
	out.reserve(alerts_.size());
	for(auto &v: alerts_ | views::values) { out.push_back(std::move(v)); }
	return out;
}
