#include "setup/program.h"
#include "ex_program/external_actors/ExternalConn.h"
#include "ex_program/hostapd/hostapd.h"
#include "logger/error_log.h"
using namespace std;
namespace wpa3_tester {
void program::start(RunStatus &rs, const string &actor_name, const bool apply_wifi) {
	auto setup = rs.config().at("actors").at(actor_name).at("setup");
	const auto program = setup.at("program").get<string>();
	auto actor = rs.get_actor(actor_name);
	if(program == "hostapd") {
		if(actor.get(SK::source) != "internal" && actor.get(SK::source) != "simulation")
			throw setup_err(program + " can be only internal");
		hostapd::run_hostapd(rs, actor_name);
		return;
	}
	if(program == "wpa_supplicant") {
		if(actor.get(SK::source) != "internal" && actor.get(SK::source) != "simulation")
			throw setup_err(program + " can be only internal");
		hostapd::run_wpa_supplicant(rs, actor_name);
		return;
	}
	if(program == "openwrt") {
		if(actor->conn == nullptr) throw setup_err("openwrt have to have connection");
		actor->conn.get()->setup_ap(rs, actor);
		// apply once here unless the caller wants to batch several actors and apply later
		if(apply_wifi) actor->conn.get()->apply_ap_config(rs, actor);
		// router has one global syslog -> re-run would kill primary one
		if(actor_name == "ap" || !rs.actor("ap"))
			actor->conn.get()->logger(rs, actor_name);
		return;
	}
	if(program == "hostapd-mana") {
		if(actor.get(SK::source) != "internal" && actor.get(SK::source) != "simulation")
			throw setup_err(program + " can be only internal");
		hostapd::run_hostapd_mana(rs, actor_name);
		return;
	}
	throw setup_err(program + " not found for start");
}
}
