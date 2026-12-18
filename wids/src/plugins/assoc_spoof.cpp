#include <filesystem>
#include <map>
#include <ranges>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace dot11;

// Detects spoofed Auth rejection and spoofed AssocResp error frames.
//
// peer_deceiver: injects Auth(algo=SAE, seq=1, status=77=UNSUPPORTED_GROUP) from spoofed AP MAC.
// bad_token:     injects Auth(algo=SAE, seq=2, status!=0) from spoofed AP MAC.
// ghost_attack:  injects AssocResp(status=43=INVALID_AKMP) from spoofed AP MAC.
//
// Heuristic: any SAE Auth frame with non-zero status, or any AssocResp with non-zero status.
// These do not appear in legitimate exchanges.
// One alert per unique (src_mac, dst_mac) pair to avoid per-frame noise.
vector<Alert> run_assoc_spoof(const path &pcap) {
	// key: "src|dst|type" -> first Alert seen for that pair
	map<string, Alert> seen;
	for_each_dot11(pcap, [&](const int64_t ts, const Dot11Frame &f) {
		if(f.fc.type() != TYPE_MGMT) { return; }
		string src = f.addr2.to_string();
		string dst = f.addr1.to_string();
		string key;
		Alert a;
		a.ts_sec = ts;
		a.phyname = "IEEE802.11";
		a.devmac = src;
		a.header = "ASSOCSPOOF";
		if(f.fc.subtype() == MGMT_AUTH) {
			if(f.body.size() < AUTH_FIXED_SIZE) { return; }
			auto algo = byte_order::load_le<uint16_t>(f.body.data());
			auto seq = byte_order::load_le<uint16_t>(f.body.data() + 2);
			auto status = byte_order::load_le<uint16_t>(f.body.data() + 4);
			if(algo != AUTH_ALG_SAE || status == STATUS_SUCCESS) { return; }
			key = src + "|" + dst + "|auth";
			a.text = "Spoofed SAE Auth rejection: seq=" + to_string(seq) + " status=" + to_string(status) +
				" from=" + src + " to=" + dst;
		} else if(f.fc.subtype() == MGMT_ASSOC_RESP) {
			if(f.body.size() < 4) { return; }
			auto status = byte_order::load_le<uint16_t>(f.body.data() + 2);
			if(status == STATUS_SUCCESS) { return; }
			key = src + "|" + dst + "|assoc";
			a.text = "Suspicious AssocResp error: status=" + to_string(status) + " from=" + src + " to=" + dst;
		} else {
			return;
		}
		seen.emplace(key, a);
	});
	vector<Alert> out;
	out.reserve(seen.size());
	for(auto &v: seen | views::values) { out.push_back(std::move(v)); }
	return out;
}
