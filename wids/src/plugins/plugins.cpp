#include "plugins/plugins.h"
#include <filesystem>
#include <string_view>
#include <vector>
#include "plugins/detectors.h"
#include "plugins/frame.h"
using namespace wpa3_tester;

std::vector<Alert> run_plugins(const std::filesystem::path &pcap, const std::string_view attack_hint) {
	auto has = [&](const std::string_view s) {
		return attack_hint.empty() || attack_hint.find(s) != std::string_view::npos;
	};
	const bool run_auth_spoof = has("auth_spoof") || has("peer_deceiver") || has("bad_token") ||
		has("bad_status_code") || has("vendor") || has("no_connect");
	const bool run_assoc_spoof = has("assoc_spoof") || has("ghost") || has("no_connect");
	const bool run_sae_flood = has("sae_flood") || has("dragondrain") || has("cookie_guzzler") ||
		has("double_decker") || has("memory_omnivore") || has("pmk_gobbler") || has("sae_dos");
	const bool run_sa_query_dos = has("sa_query");
	const bool run_malformed_eapol1 = has("malformed_eapol") || has("eapol");
	const bool run_reflection_attack = has("reflection_attack") || has("reflection") || has("pwd_reflect");
	const bool run_invalid_curve = has("invalid_curve") || has("invalid_curve_attack") || has("pwd_invalid_curve");
	const bool run_beacon_downgrade = has("expected_vht_beacon") || has("vht_beacon") || has("beacon_downgrade");
	AuthSpoofDetector auth_spoof;
	AssocSpoofDetector assoc_spoof;
	SaeFloodDetector sae_flood;
	SaQueryDosDetector sa_query_dos;
	MalformedEapol1Detector malformed_eapol1;
	ReflectionAttackDetector reflection_attack;
	InvalidCurveDetector invalid_curve;
	BeaconDowngradeDetector beacon_downgrade;
	for_each_dot11(pcap, [&](const int64_t ts, const Dot11Frame &f) {
		if(run_auth_spoof) { auth_spoof.on_frame(ts, f); }
		if(run_assoc_spoof) { assoc_spoof.on_frame(ts, f); }
		if(run_sae_flood) { sae_flood.on_frame(ts, f); }
		if(run_sa_query_dos) { sa_query_dos.on_frame(ts, f); }
		if(run_malformed_eapol1) { malformed_eapol1.on_frame(ts, f); }
		if(run_reflection_attack) { reflection_attack.on_frame(ts, f); }
		if(run_invalid_curve) { invalid_curve.on_frame(ts, f); }
		if(run_beacon_downgrade) { beacon_downgrade.on_frame(ts, f); }
	});
	std::vector<Alert> out;
	if(run_auth_spoof) { out.append_range(auth_spoof.finish()); }
	if(run_assoc_spoof) { out.append_range(assoc_spoof.finish()); }
	if(run_sae_flood) { out.append_range(sae_flood.finish()); }
	if(run_sa_query_dos) { out.append_range(sa_query_dos.finish()); }
	if(run_malformed_eapol1) { out.append_range(malformed_eapol1.finish()); }
	if(run_reflection_attack) { out.append_range(reflection_attack.finish()); }
	if(run_invalid_curve) { out.append_range(invalid_curve.finish()); }
	if(run_beacon_downgrade) { out.append_range(beacon_downgrade.finish()); }
	return out;
}
