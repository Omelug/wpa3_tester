#include <map>
#include <ranges>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/eap_parser.h"
#include "net_parser/llc_snap_defs.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace dot11;

// Detect a truncated or overlong IE/KDE inside plaintext Key Data.
static bool parse_key_data_error(const span<const uint8_t> key_data, string &reason) {
	size_t offset = 0;
	while(offset < key_data.size()) {
		if(key_data.size() - offset < 2) {
			reason = "truncated key data IE header at offset=" + to_string(offset);
			return true;
		}
		const uint8_t tag = key_data[offset];
		const size_t length = key_data[offset + 1];
		const size_t remaining = key_data.size() - offset - 2;
		if(length > remaining) {
			reason = "key data IE tag=" + to_string(tag) + " len=" + to_string(length) +
				" > remaining=" + to_string(remaining);
			return true;
		}
		offset += 2 + length;
	}
	return false;
}

// Detects malformed EAPOL-Key frames (malformed_eapol1 attack).
// Looks for EAPOL-Key (Type=3) frames where the Key Data Length field
// claims more bytes than actually remain in the frame, or where plaintext
// Key Data contains an IE/KDE whose inner length exceeds the remaining bytes.
// Also flags: Key Length < 16 (too small for any cipher suite).
void MalformedEapol1Detector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_DATA || f.fc.is_set(FC1_PROTECTED)) { return; }
	// QoS data frames have a 2-byte QoS Control field between base header and body
	const size_t qos_extra = f.fc.is_qos() ? QOS_CONTROL_SIZE : 0u;
	if(f.body.size() < qos_extra) { return; }
	const auto llc = llc_snap::parse_header(f.body.subspan(qos_extra));
	if(!llc || llc->header != llc_snap::HDR_EAPOL) { return; }
	const auto key = eap::parse_eapol_key(llc->payload);
	if(!key) { return; }
	bool malformed = false;
	string reason;
	if(key->key_data_length > key->key_data_available) {
		malformed = true;
		reason =
			"key_data_len=" + to_string(key->key_data_length) + " > available=" + to_string(key->key_data_available);
	} else if(key->key_length > 0 && key->key_length < 16) {
		malformed = true;
		reason = "key_len=" + to_string(key->key_length) + " below minimum cipher length";
	} else if(key->body_length < sizeof(eap::EapolKeyFixed) - sizeof(eap::EapolHeader)) {
		// EAPOL Length excludes the 4-byte EAPOL header, so 95 is valid (fixed fields only, no key data).
		malformed = true;
		reason = "eapol_len=" + to_string(key->body_length) + " too short for EAPOL-Key fixed fields";
	} else if(!key->encrypted_key_data && parse_key_data_error(key->key_data.first(key->key_data_length), reason)) {
		malformed = true;
	}
	if(!malformed) { return; }
	const string src = f.addr2.to_string();
	const string dst = f.addr1.to_string();
	const string key_map = src + "|" + dst;
	Alert a;
	a.ts_sec = ts;
	a.phyname = "IEEE802.11";
	a.devmac = src;
	a.header = "MALEAPOL";
	a.text = "Malformed EAPOL-Key: " + reason + " from=" + src + " to=" + dst;
	seen_.emplace(key_map, std::move(a));
}

vector<Alert> MalformedEapol1Detector::finish() {
	vector<Alert> out;
	out.reserve(seen_.size());
	for(auto &v: seen_ | views::values) { out.push_back(std::move(v)); }
	return out;
}
