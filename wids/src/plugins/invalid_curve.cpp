#include <memory>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <vector>
#include "net_parser/byte_order.h"
#include "net_parser/dot11/common.h"
#include "net_parser/eap_defs.h"
#include "net_parser/eap_parser.h"
#include "net_parser/llc_snap_defs.h"
#include "net_parser/sae_defs.h"
#include "plugins/detectors.h"
#include "plugins/frame.h"
#include "types.h"
using namespace std;
using namespace wpa3_tester;
using namespace dot11;

struct CurveInfo {
	sae_defs::SaeGroup group;
	int nid;
	const char *name;
};

constexpr CurveInfo kCurves[] = {
	{ sae_defs::P256, NID_X9_62_prime256v1, "P-256" },
	{ sae_defs::P384, NID_secp384r1, "P-384" },
	{ sae_defs::P521, NID_secp521r1, "P-521" },
};

const sae_defs::GroupParams *curve_params(const sae_defs::SaeGroup group) {
	const auto it = sae_defs::group_params.find(group);
	return it == sae_defs::group_params.end() ? nullptr : &it->second;
}

const CurveInfo *find_curve(const uint16_t id) {
	const auto group = static_cast<sae_defs::SaeGroup>(id);
	if(!sae_defs::group_params.contains(group)) { return nullptr; }
	for(const auto &c: kCurves) {
		if(c.group == group) { return &c; }
	}
	return nullptr;
}

const CurveInfo *infer_curve_from_commit_len(const size_t payload_len) {
	for(const auto &c: kCurves) {
		const auto *params = curve_params(c.group);
		if(params && payload_len == params->element_len + params->scalar_len) { return &c; }
	}
	return nullptr;
}

struct BnDeleter {
	void operator()(BIGNUM *p) const { BN_free(p); }
};

struct CtxDeleter {
	void operator()(BN_CTX *p) const { BN_CTX_free(p); }
};

struct GroupDeleter {
	void operator()(EC_GROUP *p) const { EC_GROUP_free(p); }
};

using BnPtr = unique_ptr<BIGNUM, BnDeleter>;
using CtxPtr = unique_ptr<BN_CTX, CtxDeleter>;
using GroupPtr = unique_ptr<EC_GROUP, GroupDeleter>;

string peer_key(const string &a, const string &b) { return a <= b ? a + "|" + b : b + "|" + a; }

// return reason string if the EAP-PWD Commit payload is invalid
// return nullopt if valid
optional<string> validate_commit(const CurveInfo &curve, const span<const uint8_t> payload) {
	const auto *params = curve_params(curve.group);
	if(!params) { return nullopt; }
	const size_t expected_len = params->element_len + params->scalar_len;
	if(payload.size() != expected_len) {
		return "unexpected Commit payload length " + to_string(payload.size()) + " (expected " +
			to_string(expected_len) + ") for " + curve.name;
	}
	const size_t coord_len = params->element_len / 2;
	const GroupPtr group(EC_GROUP_new_by_curve_name(curve.nid));
	const CtxPtr ctx(BN_CTX_new());
	const BnPtr p(BN_new());
	const BnPtr a(BN_new());
	const BnPtr b(BN_new());
	const BnPtr order(BN_new());
	if(!group || !ctx || !p || !a || !b || !order) { return nullopt; }
	if(EC_GROUP_get_curve(group.get(), p.get(), a.get(), b.get(), ctx.get()) != 1) { return nullopt; }
	if(EC_GROUP_get_order(group.get(), order.get(), ctx.get()) != 1) { return nullopt; }
	const auto *data = payload.data();
	const BnPtr x(BN_bin2bn(data, static_cast<int>(coord_len), nullptr));
	const BnPtr y(BN_bin2bn(data + coord_len, static_cast<int>(coord_len), nullptr));
	const BnPtr scalar(BN_bin2bn(data + params->element_len, static_cast<int>(params->scalar_len), nullptr));
	if(!x || !y || !scalar) { return nullopt; }
	if(BN_is_zero(x.get()) && BN_is_zero(y.get())) {
		return string("point at infinity is not a valid ") + curve.name + " point";
	}
	if(BN_cmp(x.get(), p.get()) >= 0 || BN_cmp(y.get(), p.get()) >= 0) {
		return string("coordinate out of range for ") + curve.name;
	}
	const BnPtr lhs(BN_new());
	const BnPtr tmp(BN_new());
	const BnPtr rhs(BN_new());
	if(!lhs || !rhs || !tmp) { return nullopt; }
	// y^2 == x^3 + a*x + b (mod p)
	if(!BN_mod_sqr(lhs.get(), y.get(), p.get(), ctx.get()) || !BN_mod_sqr(tmp.get(), x.get(), p.get(), ctx.get()) ||
		!BN_mod_mul(rhs.get(), tmp.get(), x.get(), p.get(), ctx.get()) ||
		!BN_mod_mul(tmp.get(), a.get(), x.get(), p.get(), ctx.get()) ||
		!BN_mod_add(rhs.get(), rhs.get(), tmp.get(), p.get(), ctx.get()) ||
		!BN_mod_add(rhs.get(), rhs.get(), b.get(), p.get(), ctx.get())) {
		return nullopt;
	}
	if(BN_cmp(lhs.get(), rhs.get()) != 0) { return string("point is not on ") + curve.name + " curve"; }
	if(BN_is_zero(scalar.get()) || BN_cmp(scalar.get(), order.get()) >= 0) {
		return string("scalar out of range for ") + curve.name;
	}
	return nullopt;
}

// detects EAP-PWD invalid-curve attacks in plaintext EAP-PWD Commit frames
// uses the negotiated group from EAP-PWD-ID (or infers it from Commit payload length)
// validates the sent point algebraically: coordinates must be < p
// the point must lie on the negotiated curve (not on its twist / small subgroup), and the scalar must be in [1, order-1]
void InvalidCurveDetector::on_frame(const int64_t ts, const Dot11Frame &f) {
	if(f.fc.type() != TYPE_DATA || f.fc.is_set(FC1_PROTECTED)) { return; }
	const size_t qos_extra = f.fc.is_qos() ? QOS_CONTROL_SIZE : 0u;
	if(f.body.size() < qos_extra) { return; }
	const auto llc = llc_snap::parse_header(f.body.subspan(qos_extra));
	if(!llc || llc->header != llc_snap::HDR_EAPOL) { return; }
	const auto pwd = eap::parse_eap_pwd(llc->payload);
	if(!pwd) { return; }
	const string src = f.addr2.to_string();
	const string dst = f.addr1.to_string();
	const string pair = peer_key(src, dst);
	if(pwd->opcode == eap::PWD_OPCODE_ID && pwd->pwd_payload.size() >= eap::PWD_ID_PREFIX) {
		// EAP-PWD-ID payload starts with group (2 bytes, big-endian).
		const auto group = byte_order::load_be<uint16_t>(pwd->pwd_payload, 0);
		groups_[pair] = group;
		if(sae_defs::group_params.contains(static_cast<sae_defs::SaeGroup>(group))) { return; }
		if(alerts_.contains(pair)) { return; }
		Alert a;
		a.ts_sec = ts;
		a.phyname = "IEEE802.11";
		a.devmac = src;
		a.header = "EAPPWDINVALIDCURVE";
		a.text = "EAP-PWD invalid curve: unknown group " + to_string(group) + " in " +
			(pwd->code == eap::CODE_REQUEST ? "ID Request" : "ID Response") + " (eap_id=" + to_string(pwd->identifier) +
			") from=" + src + " to=" + dst;
		alerts_.emplace(pair, std::move(a));
		return;
	}
	if(pwd->opcode != eap::PWD_OPCODE_COMMIT) { return; }
	if(alerts_.contains(pair)) { return; }
	const CurveInfo *curve = nullptr;
	auto it = groups_.find(pair);
	if(it != groups_.end()) { curve = find_curve(it->second); }
	if(!curve) { curve = infer_curve_from_commit_len(pwd->pwd_payload.size()); }
	if(!curve) { return; }
	const auto reason = validate_commit(*curve, pwd->pwd_payload);
	if(!reason) { return; }
	Alert a;
	a.ts_sec = ts;
	a.phyname = "IEEE802.11";
	a.devmac = src;
	a.header = "EAPPWDINVALIDCURVE";
	a.text = "EAP-PWD invalid curve: " + *reason + " in " +
		(pwd->code == eap::CODE_REQUEST ? "Commit Request" : "Commit Response") +
		" (group=" + string(to_string(curve->group)) + "/" + curve->name + ", eap_id=" + to_string(pwd->identifier) +
		") from=" + src + " to=" + dst;
	alerts_.emplace(pair, std::move(a));
}

vector<Alert> InvalidCurveDetector::finish() {
	vector<Alert> out;
	out.reserve(alerts_.size());
	for(auto &v: alerts_ | views::values) { out.push_back(std::move(v)); }
	return out;
}
