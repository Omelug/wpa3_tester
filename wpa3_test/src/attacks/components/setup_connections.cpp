#include <net/if.h>
#include <set>
#include "config/RunStatus.h"
#include "config/global_config.h"
#include "ex_program/external_actors/ExternalConn.h"
#include "ex_program/hostapd/hostapd_helper.h"
#include "interrupt.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "net_parser/mac_addr.h"
#include "setup/program.h"
#include "system/hw_capabilities.h"
#include "system/ip.h"
#include "system/utils.h"
using namespace std;
using namespace chrono;

namespace wpa3_tester::components {
void setup_AP(RunStatus &rs, const string &ap_actor_name, const bool apply_wifi) {
	program::start(rs, ap_actor_name, apply_wifi);
	//FIXME this dont work with external logread  (some issue with buffering?)
	// rs.process_manager.wait_for(actor_name, "AP-ENABLED", chrono::seconds(40));
	interruptible_sleep(seconds(2)); //FIXME magic number
	log(LogLevel::INFO, "{} is running", ap_actor_name);
	const auto &ap = rs.get_actor(ap_actor_name);
	if(ap[SK::ip_addr]) {
		ip::set_ip(rs, ap_actor_name);
		if(ap.is(SK::source, "external") && ap[SK::whitebox_ip] && get_global_config().contains("internet_interface")) {
			const string router_ip = ap.get(SK::whitebox_ip);
			ip::setup_router_nat(ap.get(SK::ip_addr),
				router_ip,
				hw_capabilities::get_iface(router_ip, nullopt),
				get_global_config().at("internet_interface").get<string>());
		}
	}
	if(ap.is(SK::source, "internal")) {
		//FIXME openwrt dont need set up?
		rs.get_actor(ap_actor_name)->set_iface_up();
		if(get_global_config().contains("internet_interface")) {
			ip::setup_nat(rs.get_actor(ap_actor_name).get(SK::iface),
				get_global_config().at("internet_interface").get<string>(),
				rs.get_actor(ap_actor_name)[SK::netns]);
		}
	}
}

void stop_AP(RunStatus &rs, const string &actor_name) {
	const auto &actor = rs.get_actor(actor_name);
	assert(actor->is_WB());
	if(actor->is_external_WB()) {
		actor->conn->exec("wifi down");
	} else {
		rs.process_manager.stop(actor_name);
	}
}

void setup_STA(RunStatus &rs, const string &actor_name) {
	program::start(rs, actor_name);
	rs.process_manager.wait_for(actor_name, "Successfully initialized wpa_supplicant", seconds(10));
	rs.get_actor(actor_name)->set_iface_up();
}

void setup_APs(RunStatus &rs) {
	const auto &ap = rs.get_actor("ap");
	if(ap->is_WB()) { setup_AP(rs, "ap", false); }
	// start additional AP actors on the same whitebox
	const auto &actors_cfg = rs.config().at("actors");
	for(const auto &[name, actor_cfg]: rs.actors) {
		if(name == "ap" || !name.starts_with("ap_")) { continue; }
		if(!actor_cfg->is_WB()) { continue; }
		if(!actors_cfg.contains(name)) { continue; }
		const auto &setup_cfg = actors_cfg.at(name);
		if(!setup_cfg.contains("setup") || !setup_cfg.at("setup").contains("program")) { continue; }
		log(LogLevel::INFO, "Starting secondary AP actor {}", name);
		setup_AP(rs, name, false);
	}
	// actors have written their config, then wait until every radio is really up
	// apply the committed wifi config once per whitebox after all AP
	set<ExternalConn *> applied;
	for(const auto &[name, actor_cfg]: rs.actors) {
		if(name != "ap" && !name.starts_with("ap_")) { continue; }
		if(!actor_cfg->conn || !actor_cfg->conn->is_connected()) { continue; }
		if(!actors_cfg.contains(name)) { continue; }
		const auto &setup_cfg = actors_cfg.at(name);
		if(!setup_cfg.contains("setup") || !setup_cfg.at("setup").contains("program")) { continue; }
		const string radio = (*actor_cfg)[SK::radio].value_or("");
		if(radio.empty()) { continue; }
		if(!applied.insert(actor_cfg->conn.get()).second) { continue; }
		int ret = 0;
		const auto &ap_setup = setup_cfg.at("setup");
		// reconf always regenerates hostapd config.
		const bool is_openwrt = ap_setup.value("program", "") == "openwrt"; //FIXME shoul dbe in OpenWrTConn
		const string wifi_cmd = is_openwrt ? "wifi reconf 2>&1" : "wifi reload 2>&1";
		const string cmd_name = is_openwrt ? "wifi reconf" : "wifi reload";
		const string out = actor_cfg->conn->exec(wifi_cmd, false, &ret);
		if(ret != 0) {
			log(LogLevel::WARNING, "{} failed (rc={}): {}", cmd_name, ret, out);
		} else {
			log(LogLevel::INFO, "Applied AP wifi config once ({})", cmd_name);
		}
	}
	for(const auto &[name, actor_cfg]: rs.actors) {
		if(name != "ap" && !name.starts_with("ap_")) { continue; }
		if(!actor_cfg->conn || !actor_cfg->conn->is_connected()) { continue; }
		if(!actors_cfg.contains(name)) { continue; }
		const auto &setup_cfg = actors_cfg.at(name);
		if(!setup_cfg.contains("setup") || !setup_cfg.at("setup").contains("program")) { continue; }
		const string radio = (*actor_cfg)[SK::radio].value_or("");
		if(radio.empty()) { continue; }
		actor_cfg->conn->wait_ap_settled(actor_cfg);
		actor_cfg->conn->save_ap_config(rs, actor_cfg);
		log(LogLevel::INFO, "AP radio {} is up and settled ({})", radio, name);
	}
}

void client_ap_setup(RunStatus &rs, const bool check_way_eapol) {
	// check if contains rs.getactor("attacker").get(SK::source) != "internal"
	const auto &ap = rs.get_actor("ap");
	setup_APs(rs);
	if(ap.is(SK::source, "internal")) {
		if(ap[SK::ip_addr]) {
			const string ip = ap.get(SK::ip_addr);
			const string iface = ap.get(SK::iface);
			const string pfx = ip.substr(0, ip.rfind('.'));
			hw_capabilities::run_cmd(
				{ "ip", "addr", "replace", ip + "/24", "dev", iface }, std::nullopt, RunPrint::NO_PRINT);
			ap->set_iface_up();
			interruptible_sleep(milliseconds(1500)); //FIXme hardcoded
			hw_capabilities::run_cmd({ "pkill", "dnsmasq" }, std::nullopt, RunPrint::NO_PRINT);
			vector<string> dmesg_cmd = { "dnsmasq",
				"--no-daemon",
				"-C",
				"/dev/null",
				"--interface=" + iface,
				"--dhcp-range=" + pfx + ".100," + pfx + ".200,12h",
				"--log-dhcp",
				"--log-queries" };
			if(ap[SK::netns]) { dmesg_cmd.insert(dmesg_cmd.begin(), { "ip", "netns", "exec", ap.get(SK::netns) }); }
			rs.process_manager.run("dnsmasq_ap", dmesg_cmd, rs.run_folder());
			log(LogLevel::INFO, "dnsmasq DHCP started on {} ({})", iface, ip);
		}
	}
	if(rs.get_actor("client")->is_WB()) {
		setup_STA(rs, "client");
		rs.process_manager.wait_for("client", "EVENT-CONNECTED", seconds(80)); //FIXME hardcoded timeout
		if(rs.get_actor("client")[SK::ip_addr]) { ip::set_ip(rs, "client"); }
		if(const auto gateway = rs.get_actor("ap")[SK::ip_addr]) { ip::set_default_route(rs, "client", *gateway); }
	} else if(rs.get_actor("client").is(SK::source, "external") && rs.get_actor("ap").is(SK::source, "internal")) {
		log(LogLevel::INFO,
			"Connect external client to AP - ssid='{}' password='{}'",
			hostapd::get_ssid(rs, "ap"),
			hostapd::get_password(rs, "ap"));
		const auto required_mac = (*rs.get_actor("client"))[SK::permanent_mac];
		const string event = check_way_eapol ? "EAPOL-4WAY-HS-COMPLETED" : "AP-STA-CONNECTED";
		while(!g_interrupted) {
			string matched_line;
			if(!rs.process_manager.wait_for("ap", event, seconds(120), true, &matched_line)) {
				break; //FIXME hardcoded timeout
			}
			smatch m;
			if(!regex_search(matched_line, m, regex(R"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"))) {
				log(LogLevel::WARNING, "{}: could not parse MAC from '{}'", event, matched_line);
				break;
			}
			const string mac = m[0].str();
			if(required_mac.has_value() && mac != *required_mac) {
				log(LogLevel::INFO, "Ignoring connection from {} (waiting for {})", mac, *required_mac);
				continue;
			}
			rs.get_actor("client")->set(SK::mac, mac);
			rs.get_actor("client")->set(SK::permanent_mac, mac);
			log(LogLevel::INFO, "client connected: {}", matched_line);
			break;
		}
		return;
	}
	if(rs.get_actor("ap").get(SK::source) != "external") {
		if(check_way_eapol) {
			rs.process_manager.wait_for("ap", "EAPOL-4WAY-HS-COMPLETED", seconds(40));
		} else {
			rs.process_manager.wait_for("ap", "AP-STA-CONNECTED", seconds(10));
		}
	}
	log(LogLevel::INFO, "client is connected");
}

void setup_rogue_ap(RunStatus &rs, const std::optional<std::string> &fake_actor) {
	if(rs.actor("rogue_ap")) {
		//TODO test
		if(fake_actor.has_value()) {
			rs.get_actor("rogue_ap")->set_mac_address(rs.get_actor(fake_actor.value()).get(SK::permanent_mac));
		}
		const auto conf = rs.config_path().parent_path() / "config" / "hostapd-mana.conf";
		if(exists(conf)) { copy_f(conf, rs.run_folder() / "rogue_ap_hostapd_mana.conf"); }
		program::start(rs, "rogue_ap");
		rs.process_manager.wait_for("rogue_ap", "AP-ENABLED", seconds(30)); //FIXME hardcoded timeout
		log(LogLevel::INFO, "Rogue AP up");
		if(rs.get_actor("rogue_ap")[BK::sniff_iface]) { rs.get_actor("rogue_ap")->up_sniff_iface(); }
		if(get_global_config().contains("internet_interface")) {
			ip::setup_nat(rs.get_actor("rogue_ap").get(SK::iface),
				get_global_config().at("internet_interface").get<string>(),
				rs.get_actor("rogue_ap")[SK::netns]);
		}
	}
}

void client_ap_attacker_setup_enterprise(RunStatus &rs) {
	if((rs.get_actor("attacker").get(SK::source) != "simulation" ||
		   rs.get_actor("client").get(SK::source) != "simulation") &&
		(rs.get_actor("attacker").get(SK::source) != "internal" ||
			rs.get_actor("client").get(SK::source) != "internal")) {
		throw run_err("only internal actors are supported");
	}
	if(rs.get_actor("ap")->is_WB()) { setup_AP(rs, "ap", true); }
	setup_STA(rs, "client");
	rs.process_manager.wait_for("client", "EVENT-CONNECTED", seconds(40)); //TODO hardcoded
	if(rs.get_actor("client")[SK::ip_addr]) { ip::set_ip(rs, "client"); }
	if(const auto gateway = rs.get_actor("ap")[SK::ip_addr]) { ip::set_default_route(rs, "client", *gateway); }
	log(LogLevel::INFO, "client is connected");
}
}
