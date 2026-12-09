#include "ex_program/hostapd/hostapd.h"
#include "ex_program/hostapd/hostapd_helper.h"
#include <filesystem>
#include <fstream>
#include "logger/error_log.h"
#include "logger/log.h"
#include "observer/observers.h"
#include "system/hw_capabilities.h"
#include "system/utils.h"
namespace wpa3_tester::hostapd{
using namespace std;
using namespace filesystem;
using namespace nlohmann;
using namespace wpa3_tester;
// --------------- HOSTAPD -----------------------
static void write_hostapd_kv(ofstream &out, const json &setup){
	static const set<string> skip = {"hostapd_path", "hostapd-mana_path", "version", "openssl", "other_options", "debug", "debug_level"};
	for (const auto& [key, val] : setup.items()) {
		if (skip.contains(key)) continue;
		out << key << "=";
		if (val.is_string()) out << val.get<string>();
		else out << val.dump();
		out << "\n";
	}
}
string hostapd_config(const string &run_folder, const string &actor_name, const json &ap_setup,
					const path &config_folder
){
	path folder(run_folder);
	path cfg_path = folder / (actor_name + "_hostapd.conf");
	error_code ec;
	create_directories(folder, ec);
	if(ec){
		log(LogLevel::ERROR, "hostapd_config: failed to ensure run folder: {}:{}", folder.string(), ec.message());
		throw run_err("hostapd_config: unable to create run folder");
	}
	if(ap_setup.contains("hostapd_path")){
		path hostapd_path = ap_setup["hostapd_path"].get<string>();
		path src = hostapd_path.is_absolute() ? hostapd_path : config_folder / hostapd_path;
		copy_f(src, cfg_path);
		ofstream out(cfg_path, ios::app);
		write_hostapd_kv(out, ap_setup);
	} else{
		ofstream out(cfg_path);
		if(!out){
			log(LogLevel::ERROR, "hostapd_config: failed to open config file: {}", cfg_path.string());
			throw run_err("hostapd_config: unable to open config file");
		}
		write_hostapd_kv(out, ap_setup);
	}
	set_public_perms(cfg_path);
	log(LogLevel::INFO, "hostapd_config: written {}", cfg_path.string());
	return cfg_path.string();
}
static const set<string> owe_trans_skip = {
	"owe_transition_mode", "open_ssid", "owe_ssid",
	"hostapd_path", "version", "openssl", "other_options", "debug", "debug_level"
};
static const set<string> owe_bss_only = {
	"wpa", "wpa_key_mgmt", "rsn_pairwise", "ieee80211w",
	"rsn_group_mgmt_cipher", "group_mgmt_cipher", "wpa_psk", "wpa_passphrase",
	"sae_password", "sae_groups"
};
static string hostapd_owe_trans_config(RunStatus &rs, const string &actor_name){
	const json &pc = rs.config().at("actors").at(actor_name).at("setup").at("program_config");
	const string primary_mac = rs.get_actor(actor_name).get(SK::mac);
	const string primary_iface = rs.get_actor(actor_name).get(SK::iface);
	const string secondary_bssid = owe_trans_bssid(primary_mac);
	const string secondary_iface = primary_iface.substr(0, 11) + "_owe"; // Linux iface name <= 15 chars
	const string open_ssid = pc.at("open_ssid").get<string>();
	const string owe_ssid = pc.at("owe_ssid").get<string>();
	path cfg_path = path(rs.run_folder()) / (actor_name + "_hostapd.conf");
	error_code ec;
	create_directories(rs.run_folder(), ec);
	if(ec) throw run_err("hostapd_owe_trans_config: unable to create run folder");
	ofstream out(cfg_path);
	if(!out) throw run_err("hostapd_owe_trans_config: unable to open config file");
	// ---- primary (open) BSS
	for (const auto& [key, val] : pc.items()) {
		if(owe_trans_skip.contains(key) || owe_bss_only.contains(key)) continue;
		out << key << "=";
		if(val.is_string()) out << val.get<string>(); else out << val.dump();
		out << "\n";
	}
	out << "ssid=" << open_ssid << "\n"
		<< "owe_transition_bssid=" << secondary_bssid << "\n"
		<< "owe_transition_ssid=\"" << owe_ssid << "\"\n\n";
	// ---- secondary (OWE) BSS
	out << "bss=" << secondary_iface << "\n"
		<< "bssid=" << secondary_bssid << "\n"
		<< "ssid=" << owe_ssid << "\n";
	for (const auto& [key, val] : pc.items()) {
		if(!owe_bss_only.contains(key)) continue;
		out << key << "=";
		if(val.is_string()) out << val.get<string>(); else out << val.dump();
		out << "\n";
	}
	out << "owe_transition_bssid=" << primary_mac << "\n"
		<< "owe_transition_ssid=\"" << open_ssid << "\"\n";
	out.close();
	set_public_perms(cfg_path);
	log(LogLevel::INFO, "hostapd_owe_trans_config: written {} (open={}, owe={})",
		cfg_path.string(), open_ssid, owe_ssid);
	return cfg_path.string();
}
void run_hostapd(RunStatus &rs, const string &actor_name){
	json program_config = rs.config().at("actors").at(actor_name).at("setup").at("program_config");
	string hostapd_config_path;
	if(program_config.value("owe_transition_mode", false)){
		const string secondary_iface = rs.get_actor(actor_name).get(SK::iface).substr(0, 11) + "_owe";
		hw_capabilities::run_cmd({"iw", "dev", secondary_iface, "del"}, nullopt, RunPrint::NO_PRINT);
		hostapd_config_path = hostapd_owe_trans_config(rs, actor_name);
		rs.get_actor(actor_name)->set(SK::ssid, program_config.at("owe_ssid").get<string>());
	} else{
		hostapd_config_path = hostapd_config(rs.run_folder(), actor_name, program_config,
											rs.config_path().parent_path());
		rs.get_actor(actor_name)->set(SK::ssid, get_ssid(rs, actor_name));
	}
	rs.get_actor(actor_name)->set(SK::channel, get_channel(program_config, hostapd_config_path));
	string version;
	if(program_config.contains("version") && !program_config["version"].is_null()){
		version = program_config["version"].get<string>();
	}
	vector<string> command = {};
	observer::add_nets_header(rs, command, actor_name);
	string hostapd_bin;
	if(program_config.contains("openssl") && !program_config["openssl"].is_null()){
		const string openssl_version = program_config["openssl"].get<string>();
		const OpenSSLPaths ssl = get_openssl_paths(openssl_version);
		// static build (.a): symbols are baked into the binary, LD_PRELOAD only works for .so
		if(ssl.libcrypto.extension() != ".a"){
			command.insert(command.end(), {
								"env", "LD_LIBRARY_PATH=" + ssl.lib_dir.string(), "LD_PRELOAD=" + ssl.libcrypto.string(),
							});
		}
		hostapd_bin = get_hostapd_with_openssl(version, openssl_version);
	} else{
		hostapd_bin = get_hostapd(version);
	}
	const string &iface = rs.get_actor(actor_name).get(SK::iface);
	const auto &netns = rs.get_actor(actor_name)[SK::netns];
	// reset to managed mode so mac80211 clears AP frame registrations before
	// hostapd does its own full AP-mode setup via nl80211
	hw_capabilities::run_cmd({"ip", "link", "set", iface, "down"}, netns, RunPrint::NO_PRINT);
	hw_capabilities::set_wifi_type(iface, NL80211_IFTYPE_STATION, netns, {});
	command.insert(command.end(), {hostapd_bin, "-i", iface, hostapd_config_path,});
	if(program_config.contains("other_options") && !program_config["other_options"].is_null()){
		istringstream ss(program_config["other_options"].get<string>());
		string token;
		while(ss >> token) command.push_back(token);
	}
	if(program_config.value("debug", false)){
		const int debug_level = program_config.value("debug_level", 1);
		command.emplace_back(debug_level >= 2 ? "-dd" : "-d");
	}
	rs.process_manager.run(actor_name, command, rs.run_folder());
}
// --------- WPA_SUPPLICANT ---------------
static const set<string> wpa_global_keys = {"sae_pwe", "okc", "pmf", "ctrl_interface", "eapol_version", "update_config"};
static const set<string> wpa_quoted_keys = {"ssid", "sae_password", "psk", "identity", "password"};
static const set<string> wpa_skip_keys = {"wpa_supplicant_path", "version", "other_options", "debug", "debug_level"};
static string wpa_network_format(const string &key, const json &val){
	if(val.is_string() && !wpa_quoted_keys.contains(key)) return val.get<string>();
	return val.dump();
}
static void write_wpa_global_kv(ofstream &out, const json &setup){
	for (const auto& [key, val] : setup.items()) {
		if(!wpa_global_keys.contains(key)) continue;
		out << key << "=" << wpa_network_format(key, val) << "\n";
	}
}
static void write_wpa_network_block(ofstream &out, const json &setup){
	out << "network={\n";
	for (const auto& [key, val] : setup.items()) {
		if(wpa_skip_keys.contains(key)) continue;
		if(wpa_global_keys.contains(key)) continue;
		out << "\t" << key << "=" << wpa_network_format(key, val) << "\n";
	}
	out << "}\n";
}
void apply_wpa_overrides(const path &cfg, const json &overrides){
	map<string,string> global_ov, network_ov;
	for (const auto& [key, val] : overrides.items()) {
		if(wpa_skip_keys.contains(key)) continue;
		if(wpa_global_keys.contains(key)) global_ov[key] = wpa_network_format(key, val);
		else network_ov[key] = wpa_network_format(key, val);
	}
	if(global_ov.empty() && network_ov.empty()) return;
	ifstream in(cfg);
	vector<string> lines;
	string line;
	while(getline(in, line)) lines.push_back(line);
	bool in_block = false, block_seen = false;
	ofstream out(cfg);
	for(auto &l: lines){
		string s = trim(l);
		if(s == "network={"){
			block_seen = in_block = true;
			for(auto &[k, v]: global_ov) out << k << "=" << v << "\n";
			global_ov.clear();
			out << l << "\n";
			continue;
		}
		if(in_block && s == "}"){
			in_block = false;
			for(auto &[k, v]: network_ov) out << "\t" << k << "=" << v << "\n";
			network_ov.clear();
			out << l << "\n";
			continue;
		}
		if(auto eq = s.find('='); eq != string::npos){
			string key = s.substr(0, eq);
			if(!in_block){
				if(auto it = global_ov.find(key); it != global_ov.end()){
					out << key << "=" << it->second << "\n";
					global_ov.erase(it);
					continue;
				}
			} else {
				if(auto it = network_ov.find(key); it != network_ov.end()){
					out << "\t" << key << "=" << it->second << "\n";
					network_ov.erase(it);
					continue;
				}
			}
		}
		out << l << "\n";
	}
	if(!block_seen){
		for(auto &[k, v]: global_ov) out << k << "=" << v << "\n";
		if(!network_ov.empty()){
			out << "network={\n";
			for(auto &[k, v]: network_ov) out << "\t" << k << "=" << v << "\n";
			out << "}\n";
		}
	}
}
string wpa_supplicant_config(const string &run_folder, const string &actor_name, const json &client_setup,
							const path &config_folder
){
	path folder(run_folder);
	path cfg_path = folder / (actor_name + "_wpa_supplicant.conf");
	error_code ec;
	create_directories(folder, ec);
	if(ec){
		log(LogLevel::ERROR, "wpa_supplicant_config: failed to ensure run folder: {}: {}", run_folder, ec.message());
		throw run_err("wpa_supplicant_config: unable to create run folder");
	}
	if(client_setup.contains("wpa_supplicant_path")){
		path src_path = client_setup["wpa_supplicant_path"].get<string>();
		path src = src_path.is_absolute() ? src_path : config_folder / src_path;
		copy_f(src, cfg_path);
		apply_wpa_overrides(cfg_path, client_setup);
	} else{
		ofstream out(cfg_path);
		if(!out){
			log(LogLevel::ERROR, "wpa_supplicant_config: failed to open config file: {}", cfg_path.string());
			throw run_err("wpa_supplicant_config: unable to open config file");
		}
		write_wpa_global_kv(out, client_setup);
		write_wpa_network_block(out, client_setup);
	}
	set_public_perms(cfg_path);
	log(LogLevel::INFO, "wpa_supplicant_config: written {}", cfg_path.string());
	return cfg_path.string();
}
void run_wpa_supplicant(RunStatus &rs, const string &actor_name){
	json program_config = rs.config().at("actors").at(actor_name).at("setup").at("program_config");
	string version;
	if(program_config.contains("version") && !program_config["version"].is_null()){
		version = program_config["version"].get<string>();
	}
	const string wpa_supp_config_path = wpa_supplicant_config(rs.run_folder(), actor_name, program_config,
															rs.config_path().parent_path());
	vector<string> command = {};
	observer::add_nets_header(rs, command, actor_name);
	command.insert(command.end(), {
						get_wpa_supplicant(version), "-i", rs.get_actor(actor_name).get(SK::iface), "-c", wpa_supp_config_path
					});
	if(program_config.contains("other_options") && !program_config["other_options"].is_null()){
		istringstream ss(program_config["other_options"].get<string>());
		string token;
		while(ss >> token) command.push_back(token);
	}
	if(program_config.value("debug", false)){
		const int debug_level = program_config.value("debug_level", 1);
		command.emplace_back(debug_level >= 2 ? "-dd" : "-d");
	}
	rs.process_manager.run(actor_name, command, rs.run_folder());
}
// --------- HOSTAPD_MANA ---------
static string hostapd_mana_config(const string &run_folder, const string &actor_name, const json &ap_setup,
								const path &config_folder
){
	path folder(run_folder);
	path cfg_path = folder / (actor_name + "_hostapd_mana.conf");
	error_code ec;
	create_directories(folder, ec);
	if(ec) throw run_err("hostapd_mana_config: unable to create run folder");
	if(ap_setup.contains("hostapd-mana_path")){
		path src_path = ap_setup["hostapd-mana_path"].get<string>();
		path src = src_path.is_absolute() ? src_path : config_folder / src_path;
		copy_f(src, cfg_path);
		ofstream out(cfg_path, ios::app);
		write_hostapd_kv(out, ap_setup);
	} else{
		ofstream out(cfg_path);
		if(!out) throw run_err("hostapd_mana_config: unable to open config file");
		write_hostapd_kv(out, ap_setup);
	}
	set_public_perms(cfg_path);
	log(LogLevel::INFO, "hostapd_mana_config: written {}", cfg_path.string());
	return cfg_path.string();
}
void run_hostapd_mana(RunStatus &rs, const string &actor_name){
	const json program_config = rs.config().at("actors").at(actor_name).at("setup").at("program_config");
	const string mana_config_path = hostapd_mana_config(rs.run_folder(), actor_name, program_config,
														rs.config_path().parent_path());
	if(rs.get_actor(actor_name)["source"] == "internal"){
		rs.get_actor(actor_name)->set(SK::ssid, get_ssid(rs, actor_name));
		rs.get_actor(actor_name)->set(SK::channel, get_channel(program_config, mana_config_path));
	}
	string version;
	if(program_config.contains("version") && !program_config["version"].is_null()){
		version = program_config["version"].get<string>();
	}
	const string &mana_iface = rs.get_actor(actor_name).get(SK::iface);
	const auto &mana_netns = rs.get_actor(actor_name)[SK::netns];
	hw_capabilities::run_cmd({"ip", "link", "set", mana_iface, "down"}, mana_netns, RunPrint::NO_PRINT);
	hw_capabilities::set_wifi_type(mana_iface, NL80211_IFTYPE_STATION, mana_netns, {});
	vector<string> command = {};
	observer::add_nets_header(rs, command, actor_name);
	command.insert(command.end(), {
						get_hostapd_mana(version),
						//"-P", pid_file, // write PID to file, don't work without -B (background)
						"-i", mana_iface, mana_config_path,
					});
	if(program_config.contains("other_options") && !program_config["other_options"].is_null()){
		istringstream ss(program_config["other_options"].get<string>());
		string token;
		while(ss >> token) command.push_back(token);
	}
	rs.process_manager.run(actor_name, command, rs.run_folder());
	rs.process_manager.after_stop(actor_name, [&rs, actor_name](){
		const path log_path = rs.run_folder() / "logger" / (actor_name + ".log");
		const path output_path = rs.run_folder() / "captured_hashes.txt";
		ofstream out(output_path);
		set<string> seen;
		// dedup by AP+STA+SSID: same credentials produce multiple EAPOL replays with distinct MICs
		auto identity = [](const string &h) -> string {
			size_t p = 0;
			for(int i = 0; i < 3; i++) { p = h.find('*', p); if(p == string::npos) return h; p++; }
			const size_t start = p;
			for(int i = 0; i < 3; i++) { p = h.find('*', p); if(p == string::npos) return h; p++; }
			return h.substr(start, p - start - 1);
		};
		auto add = [&](const string &hash){
			if(!hash.empty() && seen.insert(identity(hash)).second){
				out << hash << "\n";
				log(LogLevel::INFO, "Captured hash: {}...", hash.substr(0, 32));
			}
		};
		if(exists(log_path)) {
		   ifstream log_file(log_path);
		   string line;
		   while(getline(log_file, line)){
			  const auto pos = line.find("MANA WPA2 HASHCAT | ");
			  if(pos == string::npos) continue;
			  add(line.substr(pos + 20));
		   }
		}
		if(exists(output_path)) set_public_perms(output_path);
	});
}
}