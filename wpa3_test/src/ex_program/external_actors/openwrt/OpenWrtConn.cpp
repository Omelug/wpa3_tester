#include "ex_program/external_actors/openwrt/OpenWrtConn.h"
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>
#include "config/Actor_Config/Actor_Config_external.h"
#include "config/global_config.h"
#include "default.h"
#include "ex_program/external_actors/openwrt/openwrt_helper.h"
#include "interrupt.h"
#include "logger/error_log.h"
#include "observer/observers.h"
#include "system/hw_capabilities.h"
#include "system/utils.h"

namespace wpa3_tester {
using namespace std;
using namespace filesystem;

static path resolve_run_file(const RunStatus &rs, const path &file) {
	const path local_run = rs.run_folder() / file.filename();
	return exists(local_run) ? local_run : rs.config_path().parent_path() / file;
}

string OpenWrtConn::wait_for_ifname(const string &section) const {
	constexpr int retries = 15;
	const string cmd = "ubus call network.wireless status | "
					   "jsonfilter -e \"$.*.interfaces[@.section='" +
		section + "'].ifname\"";
	for(int i = 0; i < retries; i++) {
		string ifname = exec(cmd);
		erase(ifname, '\n');
		erase(ifname, '\r');
		if(!ifname.empty()) {
			int ret = 0;
			exec("ls /sys/class/net/" + ifname + " >/dev/null 2>&1", false, &ret);
			if(ret == 0) {
				log(LogLevel::DEBUG, "Found ifname: {} for section {}", ifname, section.c_str());
				return ifname;
			}
		}
		log(LogLevel::DEBUG, "Waiting for ifname of {} ({}/{})", section, i + 1, retries);
		interruptible_sleep(chrono::seconds(1));
	}
	const string syslog = exec("logread 2>/dev/null | tail -30", false);
	log(LogLevel::DEBUG, "Router syslog (last 30 lines):\n{}", syslog);
	if(syslog.find("unknown configuration item 'eap_") != string::npos) {
		throw ex_conn_err("Installed OpenWrt wpad/hostapd package lacks EAP-server support");
	}
	throw ex_conn_err("ifname not available for section: " + section);
}

void OpenWrtConn::setup_monitor_iface(
	const string &radio_name, const ActorPtr &actor, const nlohmann::json &program_config) const {
	// Bypass UCI/Wi-Fi for monitor mode - wpa_supplicant fights with netifd and prevents interface creation.
	// Use iw directly to create the monitor interface on the phy.
	const string phy = "phy" + radio_name.substr(5); // "radio0" -> "phy0"
	const string ifname = phy + "-mon0";
	exec("wifi down " + radio_name + " 2>/dev/null; true");
	// delete ALL VIFs on this phy - driver limits concurrent interfaces
	exec("for dev in $(iw dev | awk '/phy#" + phy.substr(3) +
		"/{p=1} p && /Interface/{print $2; p=0}'); do iw dev $dev del 2>/dev/null; done; true");
	exec("iw phy " + phy + " interface add " + ifname + " type monitor");
	if(program_config.contains("channel")) {
		const string ch = program_config.at("channel").is_string() ? program_config.at("channel").get<string>()
																   : to_string(program_config.at("channel").get<int>());
		const string htmode = program_config.value("htmode", "HT20");
		exec("iw dev " + ifname + " set channel " + ch + " " + htmode);
	}
	exec("ip link set " + ifname + " up");
	actor->set(SK::iface, ifname);
	const string mon_mac = get_mac_address(ifname);
	actor->set(SK::mac, mon_mac);
	if(!(*actor)[SK::permanent_mac].has_value()) { actor->set(SK::permanent_mac, mon_mac); }
	actor->set(SK::radio, radio_name);
}

string OpenWrtConn::uci_batch(const vector<string> &cmds, const bool log_errors, int *ret) const {
	string body = "uci batch <<'EOF'\n";
	for(const auto &cmd: cmds) {
		body += cmd;
		body += '\n';
	}
	body += "EOF";
	return exec(body, log_errors, ret);
}

void OpenWrtConn::check_req(const nlohmann::json &config, const string &actor_name) {
	const auto &actor_cfg = config.at("actors").at(actor_name);
	if(!actor_cfg.contains("setup")) { return; }
	const auto &setup_node = actor_cfg.at("setup");
	if(!setup_node.contains("ex_WB_programs")) { return; }
	auto ex_WB_programs = setup_node.at("ex_WB_programs");
	for(const auto &req_name: ex_WB_programs) {
		const string pkg = req_name.get<string>();
		if(pkg == "remote_injector") {
			ensure_inject_binary();
			continue;
		}
		int ret = 0;
		exec("opkg status " + pkg + " | grep -q 'Status:.*installed'", false, &ret);
		if(ret == 0) { continue; }
		exec("opkg install " + pkg, false, &ret);
		if(ret) {
			exec("opkg update", false, &ret); //FIXME hardcoded conflict packages
			exec("opkg remove wpad wpad-wolfssl wpad-basic wpad-basic-wolfssl 2>/dev/null", false, &ret);
			exec("opkg install " + pkg, false, &ret);
			if(ret) { throw config_err("Cannot install " + pkg + " after opkg update"); }
			exec("reboot", false, &ret);
			throw config_err("Rebooting router to activate " + pkg + " - re-run the test after reboot");
		}
	}
}

void OpenWrtConn::forward_internet(const string &remote_ip) const {
	//FIXME hardcoded DNS servers
	// here is only configuration - give it a default route pointing to the Pi
	const string local_iface = hw_capabilities::get_iface(remote_ip, nullopt);
	const string route = hw_capabilities::run_cmd_output({ "ip", "route", "get", remote_ip });
	istringstream route_tokens(route);
	string token, local_ip;
	while(route_tokens >> token) {
		if(token == "src" && route_tokens >> local_ip) { break; }
	}
	if(local_ip.empty()) {
		throw ex_conn_err("Could not determine local source IP for route to {}: {}", remote_ip, route);
	}
	exec("uci -q delete network.wpa3_tester_default_route", false);
	int ret = 0;
	const string config_output = uci_batch(
		{
			"set network.wpa3_tester_default_route=route",
			"set network.wpa3_tester_default_route.interface=lan",
			"set network.wpa3_tester_default_route.target=0.0.0.0/0",
			"set network.wpa3_tester_default_route.gateway=" + local_ip,
			"set network.lan.dns=8.8.8.8",
			"commit network",
		},
		false,
		&ret);
	if(ret != 0) { throw ex_conn_err("Failed to persist router default route: " + config_output); }
	// ip may not support replace, use del+add and report failures.
	const string route_output =
		exec("ip route del default 2>/dev/null || true; ip route add default via " + local_ip, false, &ret, true);
	if(ret != 0) { throw ex_conn_err("Failed to route router traffic via Pi {}: {}", local_ip, route_output); }
	exec("echo 'nameserver 8.8.8.8' > /etc/resolv.conf");
	log(LogLevel::INFO, "Internet forwarded to router: default via {} ({})", local_ip, local_iface);
}

void OpenWrtConn::time_fix() const {
	// OpenWrt/BusyBox date does not reliably accept "@epoch"
	const auto now = chrono::system_clock::now();
	const auto epoch = chrono::duration_cast<chrono::seconds>(now.time_since_epoch()).count();
	const string tz = "CET-1CEST,M3.5.0,M10.5.0/3";
	int ret = 0;
	const string tz_out = exec("echo '" + tz + "' > /etc/TZ 2>&1", false, &ret, true);
	if(ret != 0) { log(LogLevel::WARNING, "AP timezone update failed: {}", tz_out); }
	const auto t = static_cast<time_t>(epoch);
	tm local_tm{};
	localtime_r(&t, &local_tm);
	char date_buf[64]{};
	strftime(date_buf, sizeof(date_buf), "%Y-%m-%d %H:%M:%S", &local_tm);
	const string local_date(date_buf);
	// prefer a local-time string (portable across BusyBox versions)
	// fall back to @epoch for builds that support it.
	int date_ret = 0;
	const string date_out = exec("TZ='" + tz + "' date -s '" + local_date + "' 2>&1", false, &date_ret, true);
	if(date_ret != 0) {
		int epoch_ret = 0;
		const string epoch_out = exec("date -s @" + to_string(epoch) + " 2>&1", false, &epoch_ret, true);
		if(epoch_ret != 0) {
			log(LogLevel::WARNING, "AP clock update failed: local='{}' epoch='{}'", date_out, epoch_out);
			return;
		}
	}
	const string remote_epoch_before = exec("date +%s");
	const long long remote_epoch_num = strtoll(remote_epoch_before.c_str(), nullptr, 10);
	if(llabs(remote_epoch_num - epoch) > 2) {
		int epoch_ret = 0;
		const string epoch_out = exec("date -s @" + to_string(epoch) + " 2>&1", false, &epoch_ret, true);
		if(epoch_ret != 0) { log(LogLevel::WARNING, "AP epoch correction failed: {}", epoch_out); }
	}
	const string remote_epoch = exec("date +%s");
	const string remote_date = exec("date '+%Y-%m-%d %H:%M:%S %z'");
	log(LogLevel::INFO,
		"AP clock fixed: remote_epoch={} local_epoch={} remote_date='{}'",
		remote_epoch,
		epoch,
		remote_date);
}

//TODO this sis probably uselessly complicated
void OpenWrtConn::setup_iface(const string &radio_name, ActorPtr &actor, const nlohmann::json &config, RunStatus *rs) {
	const auto j = nlohmann::json::parse(exec("wifi status 2>/dev/null"));
	if(!j.contains(radio_name)) { throw ex_conn_err("Radio not found: " + radio_name); }
	const auto &radio = j.at(radio_name);
	// enable disabled radio
	if(radio.value("disabled", false)) { exec("uci set wireless." + radio_name + ".disabled=0"); }
	// remove every BSS on this radio (stale wifinet*/phyX_ap/wpa3_tester_*)
	// keeping only one tester BSS per radio
	exec("for s in $(uci show wireless | grep '=wifi-iface' | sed 's/wireless\\.//;s/=.*//'); do "
		 "dev=\"$(uci -q get wireless.$s.device)\"; "
		 "[ \"$dev\" = \"" +
		radio_name +
		"\" ] && uci delete wireless.$s 2>/dev/null; "
		"done; uci commit wireless 2>/dev/null; true");
	const string section = TESTER_NAME + "_" + radio_name;
	log(LogLevel::DEBUG, "Setting up wifi-iface {} for {}", section, radio_name);
	exec("uci delete wireless." + section + "_open 2>/dev/null");
	exec("uci delete wireless." + section + " 2>/dev/null");
	uci_batch({
		"set wireless." + section + "=wifi-iface",
		"set wireless." + section + ".device=" + radio_name,
	});
	const auto program_config = config.at("actors").at(actor[SK::actor_name].value()).at("setup").at("program_config");
	const string mode = program_config.value("mode", "ap");
	if(mode == "monitor") {
		setup_monitor_iface(radio_name, actor, program_config);
		return;
	}
	if(program_config.value("owe_transition_mode", false)) {
		const string open_ssid = program_config.at("open_ssid").get<string>();
		const string owe_ssid = program_config.at("owe_ssid").get<string>();
		const string open_section = section + "_open";
		static const set<string> trans_skip = { "owe_transition_mode", "open_ssid", "owe_ssid", "mode" };
		static const set<string> owe_bss_only = { "ieee80211w" };
		auto add_keys = [&](vector<string> &cmds, const string &sec, const bool skip_owe_only) {
			for(const auto &[key, value]: program_config.items()) {
				if(trans_skip.contains(key)) { continue; }
				if(skip_owe_only && owe_bss_only.contains(key)) { continue; }
				string v;
				if(value.is_string()) {
					v = value.get<string>();
				} else if(value.is_number()) {
					v = value.dump();
				} else {
					continue;
				}
				cmds.push_back(format("set wireless.{}.{}='{}'", sec, key, v));
			}
		};
		// OWE BSS (hidden)
		exec("uci delete wireless." + section + " 2>/dev/null");
		vector owe_cmds = {
			"set wireless." + section + "=wifi-iface",
			"set wireless." + section + ".device=" + radio_name,
		};
		add_keys(owe_cmds, section, false);
		owe_cmds.insert(owe_cmds.end(),
			{
				"set wireless." + section + ".ssid='" + owe_ssid + "'",
				"set wireless." + section + ".encryption=owe",
				"set wireless." + section + ".mode=ap",
				"set wireless." + section + ".hidden=1",
				"set wireless." + section + ".network=lan",
			});
		uci_batch(owe_cmds);
		// Open BSS
		exec("uci delete wireless." + open_section + " 2>/dev/null");
		vector open_cmds = {
			"set wireless." + open_section + "=wifi-iface",
			"set wireless." + open_section + ".device=" + radio_name,
		};
		add_keys(open_cmds, open_section, true);
		open_cmds.insert(open_cmds.end(),
			{
				"set wireless." + open_section + ".ssid='" + open_ssid + "'",
				"set wireless." + open_section + ".encryption=none",
				"set wireless." + open_section + ".mode=ap",
				"set wireless." + open_section + ".network=lan",
			});
		uci_batch(open_cmds);
		exec("uci commit wireless");
		exec("wifi down " + radio_name + " 2>/dev/null; wifi up " + radio_name);
		// get real ifnames to link the two BSSes
		const string owe_ifname = wait_for_ifname(section);
		const string open_ifname = wait_for_ifname(open_section);
		uci_batch({
			"set wireless." + section + ".owe_transition_ifname=" + open_ifname,
			"set wireless." + open_section + ".owe_transition_ifname=" + owe_ifname,
			"commit wireless",
		});
		exec("wifi down " + radio_name + " 2>/dev/null; wifi up " + radio_name);
		wait_for_ifname(section);
		actor->set(SK::iface, owe_ifname);
		const MacAddr m = get_mac_address(owe_ifname);
		actor->set(SK::mac, m);
		actor->set(SK::permanent_mac, m);
		actor->set(SK::radio, radio_name);
		return;
	}
	for(const auto &key: { "eap_server", "eap_server_erp", "eap_user_file", "pwd_group" }) {
		if(!program_config.contains(key)) { exec("uci -q delete wireless." + section + "." + string(key)); }
	}
	for(auto &[key, value]: program_config.items()) {
		string v;
		if(value.is_string()) {
			v = value.get<string>();
		} else if(value.is_number()) {
			v = value.dump();
		} else {
			continue;
		}
		if(key == "eap_user_file") {
			if(!rs) { throw config_err("Run status is required to resolve eap_user_file"); }
			const path local_file = resolve_run_file(*rs, path(v));
			constexpr string_view remote_file = "/etc/hostapd.eap_user";
			upload_file(local_file, remote_file);
			v = remote_file;
		}
		exec(string("uci set wireless.").append(section).append(".").append(key).append("='").append(v).append("'"));
	}
	exec("uci set wireless." + section + ".network=lan");
	exec("uci commit wireless");
	exec("wifi down " + radio_name + " 2>/dev/null; wifi up " + radio_name);
	// wait for ifname and store in actor
	const string ifname = wait_for_ifname(section);
	actor->set(SK::iface, ifname);
	const string iface_mac = get_mac_address(ifname);
	actor->set(SK::mac, iface_mac);
	if(!(*actor)[SK::permanent_mac].has_value()) { actor->set(SK::permanent_mac, iface_mac); }
	actor->set(SK::radio, radio_name);
	actor->set(SK::uci_section, section);
}

bool OpenWrtConn::connect(const ActorPtr &actor) {
	const bool success = ExternalConn::connect(actor);
	if(success) {
		forward_internet(actor.get(SK::whitebox_ip));
		time_fix();
	}
	return success;
}

vector<string> OpenWrtConn::get_radio_list() {
	const string output = exec("wifi status 2>/dev/null");
	const auto j = nlohmann::json::parse(output);
	vector<string> radios;
	for(const auto &[radio_name, radio]: j.items()) { radios.push_back(radio_name); }
	return radios;
}

void OpenWrtConn::set_monitor_mode(const string &iface) const {
	exec("wifi down"); // stop hostapd/supplicant
	ExternalConn::set_monitor_mode(iface);
}

void OpenWrtConn::set_managed_mode(const string &iface) const {
	ExternalConn::set_managed_mode(iface);
	exec("wifi up"); // restart hostapd/supplicant
}

auto OpenWrtConn::set_ip(const string &iface, const string &ip_addr) const -> void {
	int rc = 0;
	const string link_info = exec("ip link show dev " + iface + " 2>/dev/null", false, &rc, true);
	if(rc != 0) { throw ex_conn_err("Cannot find OpenWrt interface {}: {}", iface, link_info); }
	string target = iface;
	const auto master_pos = link_info.find("master ");
	if(master_pos != string::npos) {
		target = link_info.substr(master_pos + 7);
		target = target.substr(0, target.find_first_of(" \t\n\r"));
	}
	const string addresses = exec("ip -o -4 addr show", false, &rc, true);
	if(rc != 0) { throw ex_conn_err("Cannot inspect OpenWrt IPv4 addresses: {}", addresses); }
	vector<pair<string, string>> stale_addresses;
	istringstream address_lines(addresses);
	string line;
	while(getline(address_lines, line)) {
		istringstream fields(line);
		string index, device, family, cidr;
		if(!(fields >> index >> device >> family >> cidr) || family != "inet") { continue; }
		const auto slash = cidr.find('/');
		if(cidr.substr(0, slash) == ip_addr) { stale_addresses.emplace_back(device, cidr); }
	}
	for(const auto &[device, cidr]: stale_addresses) {
		const string removed =
			exec(string("ip addr del ").append(cidr).append(" dev ").append(device), false, &rc, true);
		if(rc != 0) { throw ex_conn_err("Failed to remove stale test address {} from {}: {}", cidr, device, removed); }
		if(device != target) { log(LogLevel::INFO, "Removed stale test address {} from {}", cidr, device); }
	}
	const string configured = exec("ip addr replace " + ip_addr + "/24 dev " + target, false, &rc, true);
	if(rc != 0) { throw ex_conn_err("Failed to configure test address {}/24 on {}: {}", ip_addr, target, configured); }
	const string verified = exec("ip -o -4 addr show dev " + target, false, &rc, true);
	if(rc != 0) { throw ex_conn_err("Cannot verify IPv4 address on {}: {}", target, verified); }
	istringstream verified_lines(verified);
	bool address_found = false;
	while(getline(verified_lines, line)) {
		istringstream fields(line);
		string index, device, family, cidr;
		if(fields >> index >> device >> family >> cidr; family == "inet" && cidr == ip_addr + "/24") {
			address_found = true;
			break;
		}
	}
	if(!address_found) {
		throw ex_conn_err("OpenWrt did not retain test address {}/24 on {}: {}", ip_addr, target, verified);
	}
	log(LogLevel::INFO, "set_ip: configured and verified {}/24 on {} (master of {})", ip_addr, target, iface);
}

string OpenWrtConn::get_radio(const string &iface) const {
	return exec("uci show wireless | grep " + iface + " | cut -d. -f2");
}

string OpenWrtConn::get_wifi_iface_section(const string &iface) const {
	const auto j = nlohmann::json::parse(exec("ubus call network.wireless status 2>/dev/null"));
	for(const auto &[radio_name, radio]: j.items()) {
		if(!radio.contains("interfaces")) { continue; }
		for(const auto &wifi_iface: radio.at("interfaces")) {
			// OpenWrt <21.02: "ifname" string; >=21.02: "ifnames" array
			bool match = wifi_iface.value("ifname", "") == iface;
			if(!match && wifi_iface.contains("ifnames") && wifi_iface.at("ifnames").is_array()) {
				for(const auto &n: wifi_iface.at("ifnames")) {
					if(n.get<string>() == iface) {
						match = true;
						break;
					}
				}
			}
			if(match && wifi_iface.contains("section")) { return wifi_iface.at("section").get<string>(); }
		}
	}
	throw ex_conn_err("No section found for iface: " + iface);
}

void OpenWrtConn::ensure_hostapd_sae_groups_support(const RunStatus &rs, const string &actor_name) const {
	constexpr string_view remote_hostapd_sh = "/lib/netifd/hostapd.sh";
	const path local_copy = rs.run_folder() / (actor_name + "_hostapd.sh");
	download_file(remote_hostapd_sh, local_copy);
	set_public_perms(local_copy);
	string script;
	{
		ifstream in(local_copy, ios::binary);
		if(!in) { throw ex_conn_err("Cannot read downloaded {}", remote_hostapd_sh); }
		script.assign(istreambuf_iterator(in), istreambuf_iterator<char>());
	}
	const auto result = openwrt::patch_hostapd_sae_groups(script);
	if(result == openwrt::SaeGroupsPatchResult::AlreadySupported) {
		log(LogLevel::DEBUG, "OpenWrt hostapd.sh already supports sae_groups");
		return;
	}
	if(result == openwrt::SaeGroupsPatchResult::Unsupported) {
		throw ex_conn_err("Cannot enable sae_groups: unsupported OpenWrt {} layout (downloaded copy: {})",
			remote_hostapd_sh,
			local_copy);
	}
	{
		ofstream out(local_copy, ios::binary | ios::trunc);
		out << script;
		if(!out) { throw ex_conn_err("Cannot write patched local hostapd.sh: {}", local_copy); }
	}
	const string remote_tmp = "/tmp/hostapd.sh.wpa3_tester";
	upload_file(local_copy, remote_tmp);
	int ret = 0;
	const string cmd = format("sh -n {0} && {{ [ -f {1} ] || cp -a {2} {1}; }} && cat {0} > {2} && rm -f {0}",
		remote_tmp,
		string(remote_hostapd_sh) + ".bak-wpa3-tester",
		remote_hostapd_sh);
	const string output = exec(cmd, false, &ret, true);
	if(ret != 0) {
		exec("rm -f " + remote_tmp, false);
		throw ex_conn_err("Failed to patch OpenWrt hostapd.sh (rc={}): {}", ret, output);
	}
	log(LogLevel::INFO, "Patched OpenWrt hostapd.sh for sae_groups passthrough ({})", remote_hostapd_sh);
}

void OpenWrtConn::setup_ap(const RunStatus &rs, ActorPtr &actor) {
	nlohmann::json program_config =
		rs.config().at("actors").at(actor.get(SK::actor_name)).at("setup").at("program_config");
	const string sae_groups = program_config.value("sae_groups", "");
	if(!sae_groups.empty()) { ensure_hostapd_sae_groups_support(rs, actor.get(SK::actor_name)); }
	const string ssid_key = program_config.value("owe_transition_mode", false) ? "owe_ssid" : "ssid";
	actor->set(SK::ssid, program_config.at(ssid_key).get<string>());
	actor->set(SK::channel, to_string(program_config.at("channel").get<int>()));
	// radio level keys
	static const set<string> radio_keys = {
		"channel", "htmode", "txpower", "country", "beacon_int", "noscan", "disabled", "log_level", "transition_disable"
	};
	const string wifi_iface = actor.get(SK::iface);
	const string section = actor[SK::uci_section].value_or([&] {
		string s = wifi_iface;
		ranges::replace(s, '-', '_');
		return s;
	}());
	log(LogLevel::DEBUG, "setup_ap: configuring UCI section '{}' for iface '{}'", section, wifi_iface);
	// netifd caches the wireless config schema at startup
	// -> netifd need restart
	// pass sae_groups through a per-interface file that our patched hostapd.sh reads as a fallback
	const string sae_groups_file = "/tmp/wpa3_tester_sae_groups_" + wifi_iface;
	if(!sae_groups.empty()) {
		int write_ret = 0;
		const string write_out = exec("echo " + sae_groups + " > " + sae_groups_file, false, &write_ret);
		if(write_ret != 0) {
			throw ex_conn_err(
				"Failed to write sae_groups override {} (rc={}): {}", sae_groups_file, write_ret, write_out);
		}
		log(LogLevel::DEBUG, "Wrote sae_groups override {} -> {}", sae_groups_file, sae_groups);
	} else {
		exec("rm -f " + sae_groups_file, false);
	}
	// delete stale WPA3/PMF options from previous tests that aren't in this config
	for(const auto &opt:
		{ "ieee80211w", "ocv", "transition_disable", "sae_require_mfp", "sae_groups", "sae_password" }) {
		if(!program_config.contains(opt)) { exec("uci -q delete wireless." + section + "." + string(opt)); }
	}
	exec("uci -q delete wireless." + actor.get(SK::radio) + ".ocv");
	exec("uci -q delete wireless." + actor.get(SK::radio) + ".transition_disable");
	vector cmds = { format("set wireless.{}.disabled=0", actor.get(SK::radio)) };
	for(const auto &[key, val]: program_config.items()) {
		const string value = val.is_string() ? val.get<string>() : val.dump();
		if(key == "eap_user_file") {
			const path local_run = rs.run_folder() / path(value).filename();
			const path local = exists(local_run) ? local_run : rs.config_path().parent_path() / value;
			constexpr string_view remote = "/etc/hostapd.eap_user";
			upload_file(local, remote);
			cmds.push_back(format("set wireless.{}.eap_user_file={}", section, remote));
		} else if(radio_keys.contains(key)) {
			cmds.push_back(format("set wireless.{}.{}={}", actor.get(SK::radio), key, value));
		} else {
			cmds.push_back(format("set wireless.{}.{}={}", section, key, value));
		}
	}
	cmds.emplace_back("commit wireless");
	int ret = 0;
	const string commit_out = uci_batch(cmds, false, &ret);
	if(ret != 0) { log(LogLevel::WARNING, "setup_ap uci batch failed (rc={}): {}", ret, commit_out); }
	// config is applied once by setup_APs() after every AP actor has written its config
	const string current_iface = wait_for_ifname(section);
	if(current_iface != wifi_iface) {
		log(LogLevel::INFO, "OpenWrt AP interface changed after reload: {} -> {}", wifi_iface, current_iface);
		actor->set(SK::iface, current_iface);
		actor->set(SK::mac, get_mac_address(current_iface));
	}
	const string actor_name = actor.get(SK::actor_name);
	auto try_download = [&](const path &remote, const path &local) {
		try {
			download_file(remote, local);
			set_public_perms(local);
			log(LogLevel::DEBUG, "Downloaded {} -> {}", remote, local);
		} catch(const exception &e) { log(LogLevel::WARNING, "Could not download {}: {}", remote, e.what()); }
	};
	try_download("/etc/config/wireless", rs.run_folder() / (actor_name + "_wireless_uci.conf"));
}

void OpenWrtConn::apply_ap_config(const RunStatus &rs, const ActorPtr &actor) {
	// netifd ignores UCI options added/removed while it is running (notably sae_groups)
	// so a plain reload can be a no-op; reconf always regenerates hostapd config.
	int ret = 0;
	const string out = exec("wifi reconf 2>&1", false, &ret);
	if(ret != 0) {
		log(LogLevel::WARNING, "wifi reconf failed (rc={}): {}", ret, out);
	} else {
		log(LogLevel::INFO, "Applied AP wifi config (wifi reconf)");
	}
	wait_ap_settled(actor);
	save_ap_config(rs, actor);
}

void OpenWrtConn::wait_ap_settled(const ActorPtr &actor) {
	const string radio = actor.get(SK::radio);
	const string section = actor[SK::uci_section].value_or(actor.get(SK::iface));
	const string old_iface = actor[SK::iface].value_or("");
	//FIXMe hardcoded
	constexpr auto poll_interval = chrono::milliseconds(300);
	constexpr auto stable_for = chrono::seconds(3);
	constexpr auto recovery_after = chrono::seconds(10);
	constexpr auto timeout = chrono::seconds(45);
	log(LogLevel::DEBUG, "Waiting for AP radio {} (section {}) to settle", radio, section);
	const auto start = chrono::steady_clock::now();
	const auto deadline = start + timeout;
	auto stable_since = chrono::steady_clock::time_point{};
	string stable_sig;
	bool recovery_sent = false;
	// give netifd a moment to pick up the pending reload before polling its state
	interruptible_sleep(chrono::milliseconds(500));
	while(chrono::steady_clock::now() < deadline) {
		bool ready = false;
		string ifname;
		string sig = "not-ready";
		try {
			const nlohmann::json status = nlohmann::json::parse(exec("ubus call network.wireless status 2>/dev/null"));
			if(status.contains(radio)) {
				const auto &r = status.at(radio);
				const bool disabled = r.value("disabled", false);
				const bool up = r.value("up", false);
				const bool pending = r.value("pending", false);
				if(r.contains("interfaces") && r.at("interfaces").is_array()) {
					for(const auto &i: r.at("interfaces")) {
						const string i_section = i.value("section", "");
						// OpenWrt <21.02: "ifname" string; >=21.02: "ifnames" array
						string i_ifname = i.value("ifname", "");
						if(i_ifname.empty() && i.contains("ifnames") && i.at("ifnames").is_array() &&
							!i.at("ifnames").empty()) {
							i_ifname = i.at("ifnames").at(0).get<string>();
						}
						if(!i_ifname.empty() && (i_section == section || i_ifname == section)) {
							ifname = i_ifname;
							break;
						}
					}
				}
				bool netdev_exists = false;
				if(!ifname.empty()) {
					int ret = 0;
					exec("ls /sys/class/net/" + ifname + " >/dev/null 2>&1", false, &ret);
					netdev_exists = ret == 0;
				}
				ready = !disabled && up && !pending && netdev_exists;
				sig = format("{}|{}|{}|{}|{}", disabled, up, pending, ifname, netdev_exists);
			}
		} catch(const exception &e) { log(LogLevel::DEBUG, "wait_ap_settled status query failed: {}", e.what()); }
		const auto now = chrono::steady_clock::now();
		if(ready) {
			// require the state to stay unchanged for a quiet window, so a pending
			// netifd reload/restart is not mistaken for a settled AP
			if(sig != stable_sig || stable_since == chrono::steady_clock::time_point{}) {
				stable_sig = sig;
				stable_since = now;
			} else if(now - stable_since >= stable_for) {
				if(!ifname.empty() && ifname != old_iface) {
					log(LogLevel::INFO,
						"AP radio {} interface changed while settling: {} -> {}",
						radio,
						old_iface,
						ifname);
					actor->set(SK::iface, ifname);
					actor->set(SK::mac, get_mac_address(ifname));
				}
				log(LogLevel::INFO, "AP radio {} settled, iface {} is up", radio, ifname);
				return;
			}
		} else {
			stable_sig.clear();
			stable_since = chrono::steady_clock::time_point{};
			if(!recovery_sent && now - start >= recovery_after) {
				log(LogLevel::WARNING, "AP radio {} did not come up in time, retrying 'wifi up'", radio);
				exec("wifi up " + radio + " 2>/dev/null; true");
				recovery_sent = true;
			}
		}
		interruptible_sleep(poll_interval);
	}
	const string syslog = exec("logread 2>/dev/null | tail -30", false);
	log(LogLevel::DEBUG, "Router syslog (last 30 lines):\n{}", syslog);
	throw ex_conn_err("AP radio {} (section {}) did not settle within {} s", radio, section, timeout.count());
}

void OpenWrtConn::save_ap_config(const RunStatus &rs, const ActorPtr &actor) {
	// running hostapd config only exists after the wifi config was applied
	const string iface = actor.get(SK::iface);
	vector candidates = { "/var/run/hostapd-" + iface + ".conf" };
	const string radio = actor.get(SK::radio);
	if(!radio.empty()) {
		try {
			const nlohmann::json status = nlohmann::json::parse(exec("ubus call network.wireless status 2>/dev/null"));
			if(status.contains(radio) && status.at(radio).contains("phy")) {
				candidates.push_back("/var/run/hostapd-" + status.at(radio).at("phy").get<string>() + ".conf");
			}
		} catch(const exception &e) { log(LogLevel::DEBUG, "Could not resolve PHY name for {}: {}", radio, e.what()); }
	}
	const path local = rs.run_folder() / (actor.get(SK::actor_name) + "_hostapd.conf");
	for(const auto &remote: candidates) {
		int ret = 0;
		const string present = exec("test -f " + remote + " && echo yes", false, &ret, true);
		if(ret != 0 || present.find("yes") == string::npos) { continue; }
		try {
			download_file(remote, local);
			set_public_perms(local);
			log(LogLevel::DEBUG, "Downloaded hostapd config {} -> {}", remote, local.string());
		} catch(const exception &e) { log(LogLevel::WARNING, "Could not download {}: {}", remote, e.what()); }
		return;
	}
	log(LogLevel::DEBUG, "No hostapd config file found for {} ({} candidates)", iface, candidates.size());
}

void OpenWrtConn::logger(RunStatus &rs, const string &actor_name) {
	const ActorPtr &ap = rs.get_actor(actor_name);
	create_directories(rs.run_folder() / "logger");
	const string remote_log = "/tmp/logread_" + actor_name + ".log";
	const string remote_pid = "/tmp/logread_" + actor_name + ".pid";
	const string remote_tz_offset = normalize_timezone_offset(exec("date +%z"));
	if(remote_tz_offset.empty()) {
		log(LogLevel::WARNING, "Could not determine AP timezone offset for {}", actor_name);
	}
	exec("kill $(pidof logread) 2>/dev/null; logread -f -l 100 2>&1 | tee " + remote_log + " >/dev/null & echo $! >" +
		remote_pid);
	// Resolve the local log path on disconnect: actor_filler renames the run folder
	// after setup, so a path captured here would point to the old hash folder.
	RunStatus *run_status = &rs;
	ap->conn->on_disconnect([this, remote_log, remote_pid, run_status, actor_name, remote_tz_offset]() {
		exec("kill $(cat " + remote_pid + ") 2>/dev/null; rm " + remote_pid);
		const path log_dir = run_status->run_folder() / "logger";
		create_directories(log_dir);
		const path local_log = log_dir / (actor_name + ".log");
		download_file(remote_log, local_log);
		openwrt::normalize_openwrt_syslog(local_log, remote_tz_offset);
		set_public_perms(local_log);
		exec("rm " + remote_log + " 2>/dev/null");
	});
}

void OpenWrtConn::get_hw_capabilities(
	const ActorPtr &actor) { //TODOd should not be in OPenWRtConn, should be in iw helper
	const string phy = "phy" + actor.get(SK::radio).substr(5);
	int ret = 0;
	const string output = exec("iw phy " + phy + " info", false, &ret);
	if(ret != 0) { throw ex_conn_err("Failed to get hw capabilities for phy {}:{}", phy, output); }
	parse_hw_capabilities(actor, output);
	string mac = exec("cat /sys/class/ieee80211/" + phy + "/macaddress 2>/dev/null");
	while(!mac.empty() && (mac.back() == '\n' || mac.back() == '\r')) { mac.pop_back(); }
	if(!mac.empty()) {
		actor->set(SK::mac, mac);
		actor->set(SK::permanent_mac, mac);
	}
	const string driver = get_driver(actor.get(SK::radio));
	if(!driver.empty()) {
		actor->set(SK::driver_name, driver);
		actor->set(SK::driver_hash, get_driver_hash(driver));
		actor->set(SK::module_hash, get_module_hash(driver));
	}
}

void OpenWrtConn::get_router_info(RunStatus &rs, const std::string &actor_name) {
	const auto dir = rs.run_folder();
	if(dir.empty()) { return; }
	auto save = [&](const std::string &cmd, const std::string &filename) {
		int ret = 0;
		const std::string out = exec(cmd, false, &ret);
		if(ret == 0 && !out.empty()) {
			std::ofstream f(dir / filename);
			f << out;
		}
	};
	save("uci show wireless", actor_name + "_uci_wireless.txt");
	save("uci show network", actor_name + "_uci_network.txt");
}

void OpenWrtConn::disable_actor(const ActorPtr &a) {
	if(!is_connected()) {
		log(LogLevel::WARNING, "disable_actor: not connected, skipping (actor {})", a.get(SK::actor_name));
		return;
	}
	const string radio = a.get(SK::radio);
	if(radio.empty()) {
		log(LogLevel::WARNING, "delete_actor: no radio for actor {}", a.get(SK::actor_name));
		return;
	}
	exec("wifi down " + radio + " 2>/dev/null; true");
	log(LogLevel::INFO, "delete_actor: wifi down {} (actor {})", radio, a.get(SK::actor_name));
}

void OpenWrtConn::disable_all_aps() {
	if(!is_connected()) { return; }
	// no radio argument: OpenWrt's wifi script takes down every radio/hostapd instance on this whitebox
	// dedicated test router, so this is desired.
	exec("wifi down 2>/dev/null; true");
	log(LogLevel::INFO, "disable_all_aps: wifi down (all radios)");
}

void OpenWrtConn::parse_hw_capabilities(const ActorPtr &actor, const string &output) {
	auto has = [&](const string &tag) { return output.find(tag) != string::npos; };
	actor->set(BK::GHz2_4, has("Band 1:"));
	actor->set(BK::GHz5, has("Band 2:"));
	actor->set(BK::GHz6, has("* 6.0 GHz") || has("Band 3:"));
	actor->set(BK::AP, has(" * AP"));
	actor->set(BK::STA, has(" * managed"));
	actor->set(BK::monitor, has(" * monitor"));
	actor->set(BK::active_monitor, has("active monitor"));
	actor->set(BK::w80211n, has("HT20") || has("HT40"));
	actor->set(BK::w80211ac, has("VHT"));
	actor->set(BK::w80211ax, has("HE"));
	actor->set(BK::netns_change, has("set_wiphy_netns"));
	actor->set(BK::CSA, has("channel_switch"));
	actor->set(BK::OCV, has("operating channel validation"));
	actor->set(BK::beacon_prot, has("beacon protection"));
	actor->set(BK::MFP, has("00-0f-ac:6") || has("CMAC"));
	actor->set(BK::WPA_PSK, has("00-0f-ac:4") || has("CCMP"));
	actor->set(BK::WPA3_SAE, has("SAE"));
}
}
