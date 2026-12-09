#include "config/RunStatus.h"
#include "overview/html_guard.h"
#include "config/global_config.h"
#include "default.h"
#include "ex_program/external_actors/openwrt/openwrt_helper.h"
#include "ex_program/hostapd/hostapd_helper.h"
#include "logger/log_util.h"
#include "observer/observers.h"
#include "observer/tshark_wrapper.h"
#include "overview/described.h"
#include "system/hw_capabilities.h"
#include <fstream>

namespace wpa3_tester::visual::helper{
using namespace std;
using namespace filesystem;
using json = nlohmann::json;

TimeWindow get_run_window(const RunStatus &rs){
	if(!exists(rs.combined_log())) return {};
	//first @END preferred (included @END_STOP)
	return {get_tag_time(rs.combined_log(), START_tag), get_tag_time(rs.combined_log(), END_tag)};
}

TimeWindow get_run_window(const RunStatus &rs, const ActorPtr &actor){
	const path actor_log = rs.run_folder() / "logger" / (actor.get(SK::actor_name) + ".log");
	if(!exists(actor_log)) return {};
	//first @END preferred (included @END_STOP)
	return {get_tag_time(actor_log, START_tag), get_tag_time(actor_log, END_tag)};
}

optional<json> load_result_json(const path &test_folder){
	const auto result_json = test_folder / RESULT_NAME;
	if(!exists(result_json)) return nullopt;
	ifstream rf(result_json);
	return json::parse(rf);
}


// return (rogue_ap_connected, crack results)
pair<optional<bool>,optional<hostapd::CrackResult>> hostapd_mana_crack(const RunStatus &rs, vector<unique_ptr<GraphElements>> &elements){
	if(rs.actor("rogue_ap")){
		const auto mana_events = get_time_logs(rs, "rogue_ap", "Captured a WPA");
		elements.push_back(make_unique<EventLines>(mana_events, "MANA", "black"));
		string psk = hostapd::get_password(rs, "client");
		if(psk.empty()) psk = hostapd::get_password(rs, "ap");
		if(psk.empty()){
			psk = get_global_config().at("global_variables").at("default_password").get<string>();
			log(LogLevel::ERROR, "password for hostapd_mana not found, used default password {}", psk);
		}
		return {!mana_events.empty(),hostapd::crack_pmk_hashes(rs.run_folder()/"captured_hashes.txt", psk)};
	}
	return {nullopt, nullopt};
}

// have to be prefiltered with actors only
described_bool get_ap_ocv(const RunStatus &rs){
	// at least one possible source
	assert(rs.actor("attacker") || rs.actor("ap"));

	described_bool ap_ocv;
	if(rs.actor("ap")) {
		const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();
		if(exists(rs.run_folder() / "ap_hostapd.conf") && program_str == "hostapd")
			ap_ocv += {hostapd::get_ocv(rs, "ap").value_or(false), "hostapd_conf"}; // ocv is implicitly false if absent

		const auto uci_conf = rs.run_folder() / "ap_wireless_uci.conf";
		if(exists(uci_conf) && program_str == "openwrt"){
			const string ocv = openwrt::uci_get_option(uci_conf, "wifi-iface", "device", rs.get_actor("ap").get(SK::radio), "ocv");
			if(!ocv.empty())
				ap_ocv += {ocv == "1", "uci_conf"};
		}
	}

	string ap_mac;
	if(rs.actor("ap")) {
		ap_mac = rs.get_actor("ap").get(SK::mac);
		if(ap_mac.empty()) ap_mac = rs.get_actor("ap").get(SK::permanent_mac);
	}
	if(const auto v = observer::tshark::ap_ocv_from_pcap(observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap", ap_mac))
		ap_ocv += {*v, "pcap (beacon)"};
	return ap_ocv;
}

described_bool get_client_ocv(const RunStatus &rs){
	described_bool client_ocv;
	if(exists(rs.run_folder() / "client_wpa_supplicant.conf"))
		client_ocv +=  {hostapd::get_ocv(rs, "client").value_or(false), "wpa_supplicant_conf"};
	const path attacker_pcap = observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
	if(const auto v = observer::tshark::client_ocv_from_pcap(attacker_pcap))
		client_ocv += {*v, "pcap (probe req)"};
	return client_ocv;
}

described_str get_client_scanning(const RunStatus &rs, const TimeWindow window){
	// at least one possible source
	assert(rs.actor("client"));
	assert(rs.actor("attacker") || rs.actor("ap"));

	described_str client_scanning;
	const path attacker_pcap = observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
	const string sta_mac = rs.get_actor("client").get(SK::mac);

	if(const string ch = observer::tshark::client_scanning_from_pcap(attacker_pcap, sta_mac, window); !ch.empty())
		client_scanning += {ch, "attacker pcap"};

	if(const string ch = hostapd::client_scanning_from_ap_log(rs.run_folder() / "logger" / "ap.log", sta_mac, window); !ch.empty())
		client_scanning += {ch, "ap log"};

	return client_scanning;
}

described_str get_client_mfp(const RunStatus &rs, const TimeWindow window){
	assert(rs.actor("client") && (rs.actor("ap") || rs.actor("attacker")));
	described_str client_mfp{};
	const auto wpa_config = rs.run_folder() / "client_wpa_supplicant.conf";
	if(exists(wpa_config))
		client_mfp += {hostapd::get_mfp_from_supplicant(wpa_config), "wpa_supplicant_conf"};

	if(rs.actor("ap")) {
		const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();

		const path ap_log = rs.run_folder() / "logger" / "ap.log";
		if(exists(ap_log) && program_str == "hostapd")
			client_mfp += {hostapd::mfp_from_ap_log(ap_log, rs.get_actor("client").get(SK::mac), window), "hostapd"};
	}
	if(rs.actor("attacker")) {
		const path attacker_pcap = observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
		client_mfp += {observer::tshark::client_mfp_from_pcap(attacker_pcap, rs.get_actor("client").get(SK::mac)), "probe_req_pcap"};
	}
	return client_mfp;
};

described_str get_client_WPA_support(const RunStatus &rs, const TimeWindow window){
	assert(rs.actor("ap") || rs.actor("client"));
	described_str client_WPA_support{};
	const auto wpa_config = rs.run_folder() / "client_wpa_supplicant.conf";
	if(exists(wpa_config)){
		client_WPA_support += {hostapd::get_conf_value(wpa_config, {"key_mgmt"}), "wpa_supplicant_conf"};
	}
	const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();
	const path ap_log = rs.run_folder() / "logger" / "ap.log";

	if(exists(ap_log)){
		if(program_str == "hostapd"){
			if(client_WPA_support.value().empty())
				client_WPA_support += {hostapd::client_akm_from_ap_log(ap_log, rs.get_actor("client").get(SK::mac), window), "hostapd"};
		}
		if(program_str == "openwrt"){
			if(client_WPA_support.value().empty())
				client_WPA_support += {openwrt::akm_from_openwrt_log(ap_log, rs.get_actor("client").get(SK::mac), window), "openwrt log "};
		}
	}
	return client_WPA_support;
};

described_str get_ap_WPA_support(const RunStatus &rs){
	assert(rs.actor("ap"));

	described_str ap_WPA_support{};
	const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();

	const auto hostapd_config = rs.run_folder() / "ap_hostapd.conf";
	if(exists(hostapd_config) && program_str == "hostapd"){
		ap_WPA_support += {hostapd::get_conf_value(hostapd_config, {"wpa_key_mgmt"}), "hostapd_conf"};
	}

	const auto uci_conf = rs.run_folder() / "ap_wireless_uci.conf";
	if(exists(uci_conf) && program_str == "openwrt") {
		ap_WPA_support += { openwrt::uci_get_option(uci_conf, "wifi-iface", "device", rs.get_actor("ap").get(SK::radio), "encryption"), "uci_conf"};
	}
	return ap_WPA_support;
};

described_str get_conn_WPA_version(const RunStatus &rs, const TimeWindow window){
	assert(rs.actor("ap"));

	described_str conn_WPA_version{};
	const path ap_log = rs.run_folder() / "logger" / "ap.log";
	const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();

	if(exists(ap_log)){
		if(program_str == "hostapd"){
			conn_WPA_version += {hostapd::akm_from_ap_log(ap_log, rs.get_actor("client").get(SK::mac), window), "hostapd"};
		}
		if(program_str == "openwrt"){
			conn_WPA_version += {openwrt::akm_from_openwrt_log(ap_log, rs.get_actor("client").get(SK::mac), window), "openwrt log"};
		}
	}
	const path attacker_pcap =  observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
	if(exists(attacker_pcap))
		conn_WPA_version += {observer::tshark::akm_from_pcap(attacker_pcap), "attacker pcap"};

	return conn_WPA_version;
}

described_bool get_client_disconnected(const RunStatus &rs, TimeWindow window){
	assert(rs.actor("client"));
	described_bool client_disconnected{};
	const string sta_mac = rs.get_actor("client").get(SK::mac);

	if(rs.get_actor("client")->is_WB()){
		const path client_log = rs.run_folder() / "logger" / "client.log";
		if(exists(client_log)){
			const auto ev = get_time_logs(rs, "client", "CTRL-EVENT-DISCONNECTED", window);
			client_disconnected += {!ev.empty(), "client log"};
		}
	} else {
		const path pcap_path = observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
		if(exists(pcap_path)){
			const string filter = "wlan.fc.type_subtype == 0x000c && wlan.sa == " + sta_mac;
			const auto ev = observer::tshark::get_tshark_events(rs, "attacker", filter, "DISCONNECTED", window);
			client_disconnected += {!ev.empty(), "att pcap"};
		}
	}
	return client_disconnected;
}

described_bool get_ap_disconnected(const RunStatus &rs, const string &client_mac, TimeWindow window){
	assert(rs.actor("ap"));
	described_bool ap_disconnected{};
	const auto program_str = rs.config().at("actors").at("ap").at("setup").at("program").get<string>();
	const path ap_log = rs.run_folder() / "logger" / "ap.log";
	if(exists(ap_log)){
		if(program_str == "hostapd"){
			ap_disconnected += {!get_time_logs(rs, "ap", "AP-STA-DISCONNECTED", window).empty(), "hostapd"};
		}
		if(program_str == "openwrt"){
			const Tins::HWAddress<6> mac(client_mac);
			ap_disconnected += {openwrt::sta_disconnected_from_openwrt_log(ap_log, mac, window), "openwrt log"};
		}
	}
	return ap_disconnected;
}

// transition_disable=0xNN bitmask (802.11-2024 / WPA3 spec)
//  Bit 0: WPA3-Personal - client must not fall back to PSK after seeing this
//  Bit 1: SAE-PK
//  Bit 2: WPA3-Enterprise
//  Bit 3: Enhanced Open
described_str get_ap_wpa3_trans_disable(const RunStatus &rs,
										TimeWindow time_window, string password) {
	assert(rs.actor("ap"));
	described_str result;

	const path config = rs.run_folder() / "ap_hostapd.conf";
	if (exists(config)) {
		const string val = hostapd::get_conf_value(config, {"transition_disable"});
		if (!val.empty() && stoul(val, nullptr, 0) != 0)
			result += {val, "hostapd_conf"};
	}
	if (rs.get_actor("ap")->is_external_WB()) {
		const path uci_conf = rs.run_folder() / "ap_wireless_uci.conf";
		if (exists(uci_conf)) {
			const string radio = rs.get_actor("ap").get(SK::radio);
			if (!radio.empty()) {
				const string val = openwrt::uci_get_option(uci_conf, "wifi-device", radio, "transition_disable");
				if (!val.empty()) result += {val, "uci_conf"};
			}
		}
	}

	const path pcap = observer::get_observer_folder(rs, "tshark") / "attacker_capture.pcap";
	const string ap_mac = rs.get_actor("ap").get(SK::mac);

	// Beacon / Probe Response
	// Transition Disable element (IE 255 ext 35) - unencrypted, no password needed
	if (const string val = observer::tshark::ap_trans_disable_from_beacon_pcap(pcap, ap_mac, time_window); !val.empty())
		result += {val, "pcap (beacon/probe req)"};

	// EAPOL M3 key data: Transition Disable KDE (50:6f:9a:20) - encrypted with PTK, password required
	if (!password.empty()) {
		const string ssid = hostapd::get_ssid(rs, "ap");
		if (const string val = observer::tshark::ap_trans_disable_from_eapol_pcap(pcap, ssid, password, ap_mac, time_window); !val.empty())
			result += {val, "pcap (eapol m3)"};
	}

	return result;
}

void img_cell(overview::HtmlGuard &hg, const filesystem::path &png, const filesystem::path &page_dir) {
	if(!png.empty() && exists(png))
		hg << R"(<img src=")" << filesystem::relative(png, page_dir).string() << R"(" style="max-height:160px;">)";
	else
		hg << "-";
}

}
