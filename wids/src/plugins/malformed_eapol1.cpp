#include <filesystem>
#include <map>
#include <ranges>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/llc_snap_defs.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace dot11;
// Detects malformed EAPOL-Key frames (malformed_eapol1 attack).
// Looks for EAPOL-Key (Type=3) frames where the Key Data Length field
// claims more bytes than actually remain in the frame.
// Also flags: Key Length < 16 (too small for any cipher suite).
//
// EAPOL-Key fixed offsets (from start of EAPOL body, i.e. after EAPOL 4-byte header):
//   [0]      Key Descriptor Type
//   [1:3]    Key Information
//   [3:5]    Key Length
//   [5:13]   Replay Counter (8 bytes)
//   [13:45]  WPA Key Nonce (32 bytes)
//   [45:61]  EAPOL-Key IV (16 bytes)
//   [61:69]  EAPOL-Key RSC (8 bytes)
//   [69:77]  EAPOL-Key Reserved (8 bytes)
//   [77:93]  EAPOL-Key MIC (16 bytes)
//   [93:95]  EAPOL-Key Data Length (2 bytes)  <- claimed
//   [95+]    EAPOL-Key Data
static constexpr uint32_t EAPOL_KEY_MIN = 95;
static constexpr size_t LLC_SNAP_SIZE = sizeof(llc_snap::Header); // 8

vector<Alert> run_malformed_eapol1(const path &pcap) {
	// key: "src|dst" -> first Alert seen (avoid per-frame noise)
	map<string, Alert> seen;
	for_each_dot11(pcap, [&](int64_t ts, const Dot11Frame &f) {
		if(f.fc.type() != TYPE_DATA) { return; }
		if(f.fc.is_set(FC1_PROTECTED)) {
			return; // can't inspect encrypted payload
		}
		// QoS data frames have a 2-byte QoS Control field between base header and body
		size_t qos_extra = f.fc.is_qos() ? 2u : 0u;
		if(f.body.size() < qos_extra + LLC_SNAP_SIZE) { return; }
		const uint8_t *llc = f.body.data() + qos_extra;
		size_t llc_avail = f.body.size() - qos_extra;
		// compare first 8 bytes against the canonical EAPOL LLC/SNAP header
		if(memcmp(llc, llc_snap::EAPOL_HEADER_BYTES.data(), LLC_SNAP_SIZE) != 0) { return; }
		const uint8_t *eapol = llc + LLC_SNAP_SIZE;
		size_t eapol_avail = llc_avail - LLC_SNAP_SIZE;
		// EAPOL header: Version(1) Type(1) Length(2)
		if(eapol_avail < 4) { return; }
		if(eapol[1] != 3) {
			return; // not EAPOL-Key
		}
		uint16_t claimed_eapol_len = byte_order::load_be<uint16_t>(eapol + 2);
		const uint8_t *key = eapol + 4;
		size_t key_avail = eapol_avail - 4;
		if(key_avail < EAPOL_KEY_MIN) { return; }
		uint16_t key_len = byte_order::load_be<uint16_t>(key + 3);
		uint16_t kd_len = byte_order::load_be<uint16_t>(key + 93);
		size_t remaining_after_kdl = key_avail - EAPOL_KEY_MIN;
		bool malformed = false;
		string reason;
		if(kd_len > remaining_after_kdl) {
			malformed = true;
			reason = "key_data_len=" + to_string(kd_len) + " > available=" + to_string(remaining_after_kdl);
		} else if(key_len > 0 && key_len < 16) {
			malformed = true;
			reason = "key_len=" + to_string(key_len) + " below minimum cipher length";
		} else if(claimed_eapol_len < 4 + EAPOL_KEY_MIN) {
			malformed = true;
			reason = "eapol_len=" + to_string(claimed_eapol_len) + " too short for EAPOL-Key fixed fields";
		}
		if(!malformed) { return; }
		string src = f.addr2.to_string();
		string dst = f.addr1.to_string();
		string key_map = src + "|" + dst;
		Alert a;
		a.ts_sec = ts;
		a.phyname = "IEEE802.11";
		a.devmac = src;
		a.header = "MALEAPOL";
		a.text = "Malformed EAPOL-Key: " + reason + " from=" + src + " to=" + dst;
		seen.emplace(key_map, a);
	});
	vector<Alert> out;
	out.reserve(seen.size());
	for(auto &v: seen | views::values) { out.push_back(std::move(v)); }
	return out;
}
