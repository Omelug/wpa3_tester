#include "attacks/scanner/external_info.h"
#include <map>
#include <variant>

#include "attacks/components/sniffer_helper.h"
#include "config/RunStatus.h"
#include "logger/devices.h"
#include "logger/report.h"
#include "net_parser/channel_defs.h"
#include "net_parser/dot11_defs.h"
#include "net_parser/radiotap_defs.h"
#include "scan/active/scan_STA.h"
#include "scan/active/scan_active.h"
#include "visual/suite_helper.h"

using namespace std;
using namespace chrono;

namespace wpa3_tester::external_info {
static void try_add_sta(ApInfoMap &ap_map, StaInfoMap &sta_map, const MacAddr &bssid, const MacAddr &mac) {
	if(mac.is_broadcast() || mac == bssid) return;
	ap_map[bssid].stations.insert(mac);
	if(!sta_map.contains(mac)) {
		Actor_Config_external cfg;
		cfg.set(SK::mac, mac);
		cfg.set(SK::permanent_mac, mac);
		sta_map.emplace(mac, std::move(cfg));
	}
}

static bool parse_frame(const frame_raw_t &frame, ApInfoMap &ap_map, StaInfoMap &sta_map) {
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len || components::radiotap_bad_fcs(frame, rt_len)) return false;
	if(frame.size() < rt_len + sizeof(dot11::MgmtHdr)) return false;

	const auto *hdr     = reinterpret_cast<const dot11::MgmtHdr *>(frame.data() + rt_len);
	const uint8_t *body     = frame.data() + rt_len + sizeof(dot11::MgmtHdr);
	const size_t   body_len = frame.size() - rt_len - sizeof(dot11::MgmtHdr);

	if(hdr->type() == dot11::TYPE_MGMT) {
		const MacAddr sta(hdr->addr2);
		switch(hdr->subtype()) {
		case dot11::MGMT_BEACON:
		case dot11::MGMT_PROBE_RESP: {
			const MacAddr bssid(hdr->addr3);
			if(!ap_map.contains(bssid)) {
				scan::fill_actor_caps_from_beacon(frame, ap_map[bssid].cfg);
				log(LogLevel::DEBUG, "Found AP: {} on channel {}", bssid, ap_map[bssid].cfg[SK::channel].value_or("?"));
				return true;
			}
			return false;
		}
		case dot11::MGMT_ASSOC_REQ:
		case dot11::MGMT_REASSOC_REQ: {
			const MacAddr bssid(hdr->addr1);
			scan::fill_actor_caps_from_assoc_req(frame, sta_map[sta]);
			if(ap_map.contains(bssid)) ap_map[bssid].stations.insert(sta);
			log(LogLevel::DEBUG, "STA caps from assoc/reassoc-req: {}", sta);
			break;
		}
		case dot11::MGMT_PROBE_REQ: { // HT/VHT/HE caps + signal from probe-req IEs
			auto &cfg = sta_map[sta];
			cfg.set(SK::mac, sta);
			cfg.set(SK::permanent_mac, sta);
			scan::fill_caps_from_ies(body, body_len,
				radiotap::get_signal(frame, rt_len), radiotap::get_channel_freq(frame, rt_len), cfg);
			cfg.set(BK::STA, true);
			cfg.set(BK::AP, false);
			log(LogLevel::DEBUG, "STA caps from probe-req: {}", sta);
			break;
		}
		case dot11::MGMT_AUTH: { // signal + SAE detection from algorithm field
			auto &cfg = sta_map[sta];
			cfg.set(SK::mac, sta);
			cfg.set(SK::permanent_mac, sta);
			scan::fill_caps_from_ies(nullptr, 0,
				radiotap::get_signal(frame, rt_len), radiotap::get_channel_freq(frame, rt_len), cfg);
			if(body_len >= sizeof(dot11::AuthAlg)) {
				const auto alg = static_cast<dot11::AuthAlg>(
					static_cast<uint16_t>(body[0]) | (static_cast<uint16_t>(body[1]) << 8));
				if(alg == dot11::AUTH_ALG_SAE) cfg.set(BK::WPA3_SAE, true);
			}
			cfg.set(BK::STA, true);
			cfg.set(BK::AP, false);
			log(LogLevel::DEBUG, "STA caps from auth frame: {}", sta);
			break;
		}
		default: break;
		}
		return false;
	}

	if(hdr->type() == dot11::TYPE_DATA) {
		const MacAddr a1(hdr->addr1);
		const MacAddr a2(hdr->addr2);
		if(ap_map.contains(a2))
			try_add_sta(ap_map, sta_map, a2, a1);
		else if(ap_map.contains(a1))
			try_add_sta(ap_map, sta_map, a1, a2);
	}
	return false;
}

static void generate_report(const RunStatus &rs, const ApInfoMap &ap_map, const StaInfoMap &sta_map);

void run_attack(RunStatus &rs) {
	rs.start_observers();
	const auto &att_cfg = rs.config().at("attack_config");
	const auto scanner = rs.get_actor("scanner");
	log(LogLevel::INFO, "Scanning on channel {}", scanner.get(SK::channel));

	const int timeout_sec = att_cfg.at("timeout_sec").get<int>();
	const int actor_limit = att_cfg.value("actor_limit", 0);

	optional<Actor_Config_external> actor_filter;
	if(att_cfg.contains("actor_filter")) actor_filter = Actor_Config_external(att_cfg.at("actor_filter"));

	ApInfoMap ap_map;
	StaInfoMap sta_map;

	const string filter = "type mgt subtype beacon or type mgt subtype assoc-req or type mgt subtype reassoc-req "
						  "or type mgt subtype probe-req or type mgt subtype auth or type data";
	components::poll_sniffer<monostate>(nullptr, seconds(timeout_sec),
		[&](const frame_raw_t &frame) -> optional<monostate> {
			const bool new_ap = parse_frame(frame, ap_map, sta_map);
			if(new_ap && actor_limit > 0 && static_cast<int>(ap_map.size()) >= actor_limit) return monostate{};
			return nullopt;
		},
		scanner.get(SK::iface), filter);

	auto passes_filter = [&](const Actor_Config_external &cfg) -> bool {
		return !actor_filter || actor_filter->matches(cfg);
	};

	nlohmann::json aps = nlohmann::json::array();
	for(auto &entry: ap_map | views::values) {
		if(!passes_filter(entry.cfg)) continue;
		auto ap_json = entry.cfg.to_json();
		nlohmann::json sta_list = nlohmann::json::array();
		for(const auto &mac: entry.stations) sta_list.push_back(mac.to_string());
		ap_json["sta_count"] = static_cast<int>(entry.stations.size());
		ap_json["stations"] = sta_list;
		aps.push_back(ap_json);
	}

	nlohmann::json stas = nlohmann::json::array();
	for(auto &sta_cfg: sta_map | views::values) {
		if(!passes_filter(sta_cfg)) continue;
		stas.push_back(sta_cfg.to_json());
	}

	auto save_external = [](const Actor_Config_external &cfg) {
		Actor_Config_external dev = cfg;
		if(!dev[SK::permanent_mac].has_value()) dev.set(SK::permanent_mac, dev.get_or(SK::mac, ""));
		report::add_device(ActorPtr(make_shared<Actor_Config_external>(std::move(dev))));
	};
	for(const auto &entry: ap_map | views::values) save_external(entry.cfg);
	for(const auto &cfg: sta_map | views::values) save_external(cfg);

	rs.save_result({
		{ "aps", aps },
		{ "stations", stas },
	});
}

static MacAddr hw_from_json(const nlohmann::json &j) {
	if(j.is_string()) return MacAddr(j.get<string>());
	uint8_t b[6]{};
	for(size_t i = 0; i < 6 && i < j.size(); ++i) b[i] = j[i].get<uint8_t>();
	return MacAddr(b);
}

void stats(const RunStatus &rs) {
	const nlohmann::json result = rs.load_result();
	ApInfoMap ap_map;
	StaInfoMap sta_map;
	for(const auto &ap_json: result.at("aps")) {
		Actor_Config_external cfg(ap_json);
		const MacAddr bssid(ap_json.at("selection").at("mac").get<string>());
		ApEntry &entry = ap_map[bssid];
		entry.cfg = std::move(cfg);
		for(const auto &mac_j: ap_json.at("stations")) entry.stations.insert(hw_from_json(mac_j));
	}
	for(const auto &sta_json: result.at("stations"))
		sta_map.emplace(
			MacAddr(sta_json.at("selection").at("mac").get<string>()), Actor_Config_external(sta_json));
	generate_report(rs, ap_map, sta_map);
}

static void generate_report(const RunStatus &rs, const ApInfoMap &ap_map, const StaInfoMap &sta_map) {
	report::ReportGuard report(rs.run_folder());
	if(!report) return;

	report << "# External Info Scanner Report\n\n";
	report::attack_config_table(report, rs);
	report::attack_mapping_table(report, rs);

	report << "## Access Points (" << ap_map.size() << ")\n\n";
	if(ap_map.empty()) {
		report << "No access points found.\n\n";
	} else {
		report << "| MAC | SSID | Channel | Signal | MFP | PBAC | OCVC | WPA3 | Beacon prot | STAs |\n";
		report << "|-----|------|---------|--------|-----|------|------|-------------|------|\n";
		for(const auto &[bssid, entry]: ap_map) {
			const auto &cfg = entry.cfg;
			auto yn = [&](const BK k) { return cfg.get_or(k, false) ? "yes" : "no"; };
			report << "| " << bssid << " | " << cfg.get_or(SK::ssid, "?") << " | " << cfg.get_or(SK::channel, "?")
				   << " | " << cfg.get_or(SK::signal, "?") << " | " << yn(BK::MFP) << " | " << yn(BK::PBAC) << " | "
				   << yn(BK::OCV) << " | " << yn(BK::WPA3_SAE) << " | " << yn(BK::beacon_prot) << " | "
				   << entry.stations.size() << " |\n";
		}
		report << "\n";
	}

	report << "## Stations (" << sta_map.size() << ")\n\n";
	if(sta_map.empty()) {
		report << "No stations found.\n\n";
	} else {
		report << "| MAC | Signal | WPA3 | MFP | OCV |\n";
		report << "|-----|--------|------|-----|-----|\n";
		for(const auto &[mac, cfg]: sta_map) {
			auto yn = [&](const BK k) { return cfg.get_or(k, false) ? "yes" : "no"; };
			report << "| " << mac << " | " << cfg.get_or(SK::signal, "?") << " | " << yn(BK::WPA3_SAE) << " | "
				   << yn(BK::MFP) << " | " << yn(BK::OCV) << " |\n";
		}
		report << "\n";
	}
}
}
