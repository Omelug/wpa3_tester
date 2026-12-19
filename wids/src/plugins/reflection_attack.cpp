#include <map>
#include <ranges>
#include <span>
#include <string>
#include <vector>
#include "net_parser/dot11/common.h"
#include "net_parser/eap_defs.h"
#include "net_parser/eap_parser.h"
#include "net_parser/llc_snap_defs.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace wpa3_tester;
using namespace dot11;

string make_key(
	const uint8_t id, const uint8_t opcode, const string &src, const string &dst, const span<const uint8_t> payload) {
	string key;
	key.reserve(2 + src.size() + 1 + dst.size() + 1 + payload.size());
	key.push_back(static_cast<char>(id));
	key.push_back(static_cast<char>(opcode));
	key += src;
	key.push_back('|');
	key += dst;
	key.push_back('|');
	if(!payload.empty()) { key.append(reinterpret_cast<const char *>(payload.data()), payload.size()); }
	return key;
}

const char *pwd_opcode_name(const uint8_t opcode) {
	switch(opcode) {
	case eap::PWD_OPCODE_COMMIT: return "Commit";
	case eap::PWD_OPCODE_CONFIRM: return "Confirm";
	default: return "Unknown";
	}
}

// Detects EAP-PWD reflection attack without needing the network password:
// the attacker reflects the AP's EAP-PWD Commit/Confirm Request payload
// verbatim as an EAP-PWD Response. EAP-PWD runs before encryption keys are
// established, so Request and Response payloads are visible in plaintext.
void ReflectionAttackDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_DATA || f.fc.is_set(FC1_PROTECTED)) { return; }
	const size_t qos_extra = f.fc.is_qos() ? QOS_CONTROL_SIZE : 0u;
	if(f.body.size() < qos_extra) { return; }
	const auto llc = llc_snap::parse_header(f.body.subspan(qos_extra));
	if(!llc || llc->header != llc_snap::HDR_EAPOL) { return; }
	const auto pwd = eap::parse_eap_pwd(llc->payload);
	if(!pwd || pwd->pwd_payload.empty()) { return; }
	if(pwd->opcode != eap::PWD_OPCODE_COMMIT && pwd->opcode != eap::PWD_OPCODE_CONFIRM) { return; }

	const string src = f.addr2.to_string();
	const string dst = f.addr1.to_string();
	if(pwd->code == eap::CODE_REQUEST) {
		requests_.emplace(make_key(pwd->identifier, pwd->opcode, src, dst, pwd->pwd_payload), Request{ src, dst });
		return;
	}
	if(pwd->code != eap::CODE_RESPONSE) { return; }

	// Response must be sent in the reverse direction of the stored Request.
	const string request_key = make_key(pwd->identifier, pwd->opcode, dst, src, pwd->pwd_payload);
	if(!requests_.contains(request_key)) { return; }

	const string pair_key = src + "|" + dst;
	if(alerts_.contains(pair_key)) { return; }
	Alert a;
	a.ts_sec = ts;
	a.phyname = "IEEE802.11";
	a.devmac = src;
	a.header = "EAPPWDREFLECT";
	a.text = "EAP-PWD reflection: " + string(pwd_opcode_name(pwd->opcode)) +
		" Response payload identical to Request (eap_id=" + to_string(pwd->identifier) +
		", len=" + to_string(pwd->pwd_payload.size()) + "B) from=" + src + " to=" + dst;
	alerts_.emplace(pair_key, std::move(a));
}

vector<Alert> ReflectionAttackDetector::finish() {
	vector<Alert> out;
	out.reserve(alerts_.size());
	for(auto &v: alerts_ | views::values) { out.push_back(std::move(v)); }
	return out;
}
