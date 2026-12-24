#include "system/hw_capabilities.h"
#include <fstream>
#include <iterator>
#include <mutex>
#include <net/if.h>
#include <openssl/evp.h>
#include <queue>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "config/RunStatus.h"
#include "config/global_config.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "system/netlink_guards.h"
#include "system/netlink_helper.h"

namespace wpa3_tester {
using namespace std;
using namespace filesystem;
mutex hash_cache_mutex;
unordered_map<string, optional<string>> driver_hash_cache;
unordered_map<string, optional<string>> module_hash_cache;

string normalize_module_name(string name) {
	for(char &c: name) {
		if(c == '-') { c = '_'; }
	}
	return name;
}

optional<vector<string>> read_proc_modules_deps(const string &driver_name) {
	ifstream ifs("/proc/modules");
	if(!ifs.is_open()) { return nullopt; }
	const string target = normalize_module_name(driver_name);
	string line;
	while(getline(ifs, line)) {
		istringstream ls(line);
		string name, size, refcnt, deps;
		if(!(ls >> name >> size >> refcnt >> deps)) { continue; }
		if(normalize_module_name(name) != target) { continue; }
		vector<string> result;
		if(deps != "-" && !deps.empty()) {
			stringstream ds(deps);
			string tok;
			while(getline(ds, tok, ',')) {
				while(!tok.empty() && isspace(static_cast<unsigned char>(tok.back()))) { tok.pop_back(); }
				if(!tok.empty()) { result.push_back(tok); }
			}
		}
		return result;
	}
	return nullopt;
}

string md5_hex(const string &input) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_len = 0;
	if(EVP_Digest(input.data(), input.size(), digest, &digest_len, EVP_md5(), nullptr) != 1) {
		throw config_err("md5_hex: EVP_Digest failed");
	}
	static constexpr char hex[] = "0123456789abcdef";
	string out;
	out.reserve(digest_len * 2);
	for(unsigned int i = 0; i < digest_len; ++i) {
		out.push_back(hex[digest[i] >> 4]);
		out.push_back(hex[digest[i] & 0x0f]);
	}
	return out;
}

string hw_capabilities::read_sysfs(const string &iface, const string &file) {
	const string path = "/sys/class/net/" + iface + "/" + file;
	ifstream ifs(path);
	if(!ifs.is_open()) { throw config_err("read_sysfs failed"); }
	string content;
	getline(ifs, content);
	if(!content.empty() && content.back() == '\n') { content.pop_back(); }
	return content;
}

string hw_capabilities::get_driver_name(const string &iface, const optional<string> &netns) {
	//need new process for netns change (read_sys dont reflect it)
	string target = run_cmd_output({ "readlink", "/sys/class/net/" + iface + "/device/driver" }, netns);
	while(!target.empty() && (target.back() == '\n' || target.back() == '\r')) { target.pop_back(); }
	if(target.empty()) { throw config_err("get_driver_name: no driver symlink for " + iface); }
	return path(target).filename().string();
}

optional<string> hw_capabilities::get_driver_hash(const string &driver_name) {
	{
		scoped_lock lock(hash_cache_mutex);
		if(const auto it = driver_hash_cache.find(driver_name); it != driver_hash_cache.end()) { return it->second; }
	}
	const auto compute = [&]() -> optional<string> {
		// try srcversion (fast, kernel-embedded)
		{
			ifstream ifs("/sys/module/" + driver_name + "/srcversion");
			if(ifs.is_open()) {
				string s;
				getline(ifs, s);
				if(!s.empty()) { return s; }
			}
		}
		// fallback: read srcversion field from .ko file directly (same format as sysfs)
		string sv = run_cmd_output({ "modinfo", "-F", "srcversion", driver_name });
		while(!sv.empty() && (sv.back() == '\n' || sv.back() == '\r' || sv.back() == ' ')) { sv.pop_back(); }
		if(!sv.empty()) { return sv; }
		// md5sum the .ko binary
		string ko_path = run_cmd_output({ "modinfo", "-F", "filename", driver_name });
		while(!ko_path.empty() && (ko_path.back() == '\n' || ko_path.back() == '\r' || ko_path.back() == ' ')) {
			ko_path.pop_back();
		}
		if(ko_path.empty() || ko_path == "(builtin)") { return nullopt; }
		ifstream ko(ko_path, ios::binary);
		if(!ko.is_open()) { return nullopt; }
		const string data{ istreambuf_iterator(ko), istreambuf_iterator<char>{} };
		return md5_hex(data);
	};
	const auto result = compute();
	{
		scoped_lock lock(hash_cache_mutex);
		driver_hash_cache.emplace(driver_name, result);
	}
	return result;
}

optional<string> hw_capabilities::get_module_hash(const string &driver_name) {
	{
		scoped_lock lock(hash_cache_mutex);
		if(const auto it = module_hash_cache.find(driver_name); it != module_hash_cache.end()) { return it->second; }
	}
	const auto compute = [&]() -> optional<string> {
		// module list: driver itself + direct dependencies from /proc/modules (fallback modinfo)
		vector<string> modules;
		modules.push_back(driver_name);
		if(const auto proc_deps = read_proc_modules_deps(driver_name)) {
			modules.insert(modules.end(), proc_deps->begin(), proc_deps->end());
		} else {
			string deps = run_cmd_output({ "modinfo", "-F", "depends", driver_name });
			while(!deps.empty() && (deps.back() == '\n' || deps.back() == '\r' || deps.back() == ' ')) {
				deps.pop_back();
			}
			if(!deps.empty()) {
				stringstream ss(deps);
				string tok;
				while(getline(ss, tok, ',')) {
					while(!tok.empty() && (tok.back() == ' ' || tok.back() == '\r')) { tok.pop_back(); }
					if(!tok.empty()) { modules.push_back(tok); }
				}
			}
		}
		// collect "module:hash;" for each module (same fallback chain as get_driver_hash)
		string combined;
		for(const auto &mod: modules) {
			if(const auto h = get_driver_hash(mod)) { combined += format("{}:{};", mod, *h); }
		}
		if(combined.empty()) { return nullopt; }
		return md5_hex(combined);
	};
	const auto result = compute();
	{
		scoped_lock lock(hash_cache_mutex);
		module_hash_cache.emplace(driver_name, result);
	}
	return result;
}

string hw_capabilities::get_phy(const string &iface, const optional<string> &netns) {
	if(netns) {
		const string out = run_cmd_output({ "readlink", "/sys/class/net/" + iface + "/phy80211" }, netns);
		if(out.empty()) { return ""; }
		return path(out.substr(0, out.find_first_of("\r\n"))).filename().string();
	}
	const path link = "/sys/class/net/" + iface + "/phy80211";
	if(!exists(link)) { return ""; }
	return read_symlink(link).filename().string();
}

int get_interface_arphrd_type(const path &iface_path) {
	ifstream file(iface_path / "type");
	if(int type = 0; file >> type) { return type; }
	return 0;
}

vector<InterfaceInfo> hw_capabilities::list_interfaces(
	const optional<InterfaceType> filter, const optional<string> &netns) {
	vector<InterfaceInfo> result;
	const path net_path = "/sys/class/net";
	if(!exists(net_path)) { return result; }
	for(const auto &entry: directory_iterator(net_path)) {
		string iface = entry.path().filename().string();
		vector<string> ignored_list{};
		if(auto g = get_global_config(); !g.empty()) {
			ignored_list = g.at("actors").value("ignore_interfaces", vector<string>{});
		}
		if(set ignored_set(ignored_list.begin(), ignored_list.end()); ignored_set.contains(iface)) {
			log(LogLevel::DEBUG, "Ignoring interface {} due to ignore_interfaces config", iface);
			continue;
		}
		auto type = InterfaceType::Unknown;
		if(iface == "lo") {
			type = InterfaceType::Loopback; // Loopback ('lo')
		} else if(exists(entry.path() / "wireless") || exists(entry.path() / "phy80211")) {
			if(iface.starts_with(AP_IFACE_PREFIX)) {
				type = InterfaceType::WifiVirtualAP;
			} else if(iface.starts_with(MONITOR_IFACE_PREFIX)) {
				// start with prefix, not good fix
				type = InterfaceType::WifiVirtualMon; // Virtual wireless Wi-Fi (for monitor mode)
			} else if(iface.starts_with(HWSIM_IFACE_PREFIX)) {
				type = InterfaceType::WifiVirtualHwsim; // mac80211_hwsim simulation interface
			} else {
				type = InterfaceType::Wifi; // wireless Wi-Fi
			}
		} else if(exists(entry.path() / "bridge")) {
			type = InterfaceType::DockerBridge; // Docker Bridge ('bridge')
		} else if(exists(entry.path() / "tun_flags")) {
			type = InterfaceType::VPN; // VPN / TUN (tun_flags)
		} else if(iface.find("veth") == 0) {
			type = InterfaceType::VirtualVeth; // virtual veth docker container etc
		} else if(exists(entry.path() / "device")) {
			type = InterfaceType::Ethernet; // Wire ethernet
		}
		const string radio = get_phy(iface, netns);
		if(filter.has_value()) {
			if(filter.value() == type) { result.push_back({ iface, radio, type }); }
		} else {
			result.push_back({ iface, radio, type });
		}
	}
	return result;
}

void hw_capabilities::create_netns(const string &ns_name) {
	run_cmd({ "ip", "netns", "add", ns_name }, nullopt, RunPrint::NO_PRINT); // ok if exists
	run_cmd({ "ip", "netns", "exec", ns_name, "ip", "link", "set", "lo", "up" });
}

bool hw_capabilities::move_to_netns(const string &iface, const string &netns) {
	log(LogLevel::INFO, "Moving interface {} to netns {}", iface, netns);
	const string phy_cmd = "iw dev " + iface + " info | grep wiphy | awk '{print \"phy\"$2}'";
	// Already in target netns?
	{
		string phy = run_cmd_output({ "/bin/sh", "-c", "ip netns exec " + netns + " " + phy_cmd });
		erase(phy, '\n');
		if(!phy.empty()) {
			log(LogLevel::DEBUG, "{} already in netns {}, skipping move", iface, netns);
			return true;
		}
	}
	// Must be in default netns
	string phy_name = run_cmd_output({ "/bin/sh", "-c", phy_cmd });
	erase(phy_name, '\n');
	if(phy_name.empty()) {
		throw run_err("Interface {} not in default netns (and not already in target {}). "
					  "Likely left in a wrong netns by a failed previous run.",
			iface,
			netns);
	}
	log(LogLevel::DEBUG, "Moving {} ({}) to netns {}", iface, phy_name, netns);
	if(run_cmd({ "iw", "phy", phy_name, "set", "netns", "name", netns }, nullopt) != 0) { return false; }
	if(const auto res = netlink_helper::wait_for_iface_appear(iface, netns, 2000); res) {
		log(LogLevel::ERROR,
			"move_to_netns: {} not visible in {} after move (phy {}): {}",
			iface,
			netns,
			phy_name,
			res.message());
		return false;
	}
	return true;
}

string hw_capabilities::get_iface(const string &ip_address, const optional<string> &netns) {
	const string output = run_cmd_output({ "ip", "route", "get", ip_address }, netns);
	if(output.empty()) { throw run_err("Failed to get route for IP: " + ip_address); }
	smatch match;
	if(!regex_search(output, match, regex(R"(dev (\S+))"))) {
		throw run_err("Could not find interface for IP: " + ip_address);
	}
	return match[1].str();
}

// return mac address (actual if spoofed, return spoofed )
MacAddr hw_capabilities::get_mac_address(const string &iface, const optional<string> &netns) {
	netlink_helper::NetNSContext ns_guard(netns);
	ifreq ifr{};
	iface.copy(ifr.ifr_name, IFNAMSIZ - 1);
	const int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if(sock < 0) { throw config_err("get_mac_address: socket failed for {}", iface); }
	if(ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
		close(sock);
		throw config_err("get_mac_address: ioctl failed for {}", iface);
	}
	close(sock);
	return MacAddr(reinterpret_cast<const uint8_t *>(ifr.ifr_hwaddr.sa_data));
}

string hw_capabilities::detect_mac_layer(const std::string &interface) {
	const path driver_path = path("/sys/class/net") / interface / "device" / "driver";
	if(!exists(driver_path)) { return "unknown"; }
	const path module_link = driver_path / "module";
	if(!exists(module_link)) { return "unknown"; }
	const string module_name = read_symlink(module_link).filename().string();
	const path mac80211_holders = "/sys/module/mac80211/holders";
	if(exists(mac80211_holders)) {
		// BFS through the holder tree: layered drivers are transitive holders only
		unordered_set<string> visited;
		queue<string> q;
		q.emplace("mac80211");
		while(!q.empty()) {
			const string mod = q.front();
			q.pop();
			if(!visited.insert(mod).second) { continue; }
			const path holders = path("/sys/module") / mod / "holders";
			if(!exists(holders)) { continue; }
			for(const auto &entry: directory_iterator(holders)) {
				const string holder = entry.path().filename().string();
				if(holder == module_name) { return "SoftMAC"; }
				q.push(holder);
			}
		}
		return "FullMAC";
	}
	// mac80211 built into kernel (no /sys/module/mac80211) - fall back to debugfs
	const path phy_dbg = path("/sys/kernel/debug/ieee80211") / get_phy(interface, nullopt);
	if(!exists(phy_dbg)) { return "unknown"; }
	return exists(phy_dbg / "mac80211stats") ? "SoftMAC" : "FullMAC";
}

string hw_capabilities::get_permanent_mac(const string &iface, const optional<string> &netns) {
	const string output = run_cmd_output({ "ip", "-j", "link", "show", iface }, netns);
	if(output.empty()) { return {}; }
	try {
		auto j = nlohmann::json::parse(output);
		if(!j.empty()) {
			if(j[0].contains("permaddr")) { return j[0]["permaddr"].get<string>(); }
			if(j[0].contains("address")) { return j[0]["address"].get<string>(); }
		}
	} catch(const exception &e) { log(LogLevel::WARNING, "permanent mac error: {}, ignoring", e.what()); }
	return {};
}

void hw_capabilities::set_mac_address(const string &iface, const MacAddr &new_mac, const optional<string> &netns) {
	if(get_mac_address(iface, netns) == new_mac) { return; }
	set_iface_down(iface, netns);
	run_cmd({ "ip", "link", "set", iface, "address", new_mac.to_string() }, netns);
}

void hw_capabilities::set_channel(const string &iface, const Channel &ch, const optional<string> &netns) {
	log(LogLevel::INFO, "Setting interface {} to channel {}", iface, ch.ch_num);
	// monitor-mode channel changes require the vif to already be up
	// (cfg80211 needs a running monitor iface to apply the channel immediately)
	// - callers bring the iface up beforehand.
	const auto res = netlink_helper::set_channel_nl(iface, netns, ch);
	if(!res) { return; }
	// some drivers (e.g. ath9k_htc after managed -> monitor switch) reject NL80211_CMD_SET_CHANNEL with EOPNOTSUPP
	// fall back to SET_WIPHY (same command iw sends)
	log(LogLevel::WARNING,
		"set_channel_nl({} -> {}) failed: {}, trying SET_WIPHY fallback",
		iface,
		ch.ch_num,
		res.message());
	const auto wiphy_res = netlink_helper::set_channel_wiphy_nl(iface, netns, ch);
	if(!wiphy_res) { return; }
	// some monitor drivers (e.g. mt76x2u after managed -> monitor switch) return EBUSY while the monitor vif is up
	// retry SET_WIPHY with the vif down.
	log(LogLevel::WARNING,
		"SET_WIPHY set channel on {} while up failed: {}, trying down/SET_WIPHY/up",
		iface,
		wiphy_res.message());
	set_iface_down(iface, netns);
	if(const auto down_res = netlink_helper::set_channel_wiphy_nl(iface, netns, ch)) {
		set_iface_up(iface, netns);
		throw run_err("Failed to set '{}' to channel {}: SET_CHANNEL: {}, SET_WIPHY: {}, after down: {}",
			iface,
			to_string(ch.ch_num),
			res.message(),
			wiphy_res.message(),
			down_res.message());
	}
	set_iface_up(iface, netns);
}

string get_iface_type(const string &iface, const optional<string> &netns) {
	const string output = hw_capabilities::run_cmd_output({ "iw", iface, "info" }, netns);
	if(output.empty()) { throw run_err("Failed to get interface info for: " + iface); }
	smatch match;
	if(!regex_search(output, match, regex(R"(type (\w+))"))) {
		throw run_err("Could not determine interface type for: " + iface);
	}
	return match[1].str();
}

void hw_capabilities::set_iface_down(const string &iface, const optional<string> &netns) {
	if(run_cmd({ "ip", "link", "set", iface, "down" }, netns) != 0) {
		if(run_cmd({ "ip", "link", "show", iface }, netns, RunPrint::NO_PRINT) != 0) {
			return; // interface gone (e.g. USB driver race)
		}
		throw run_err("Failed to set '{}' down", iface);
	}
	if(const auto res = netlink_helper::wait_for_link_flags(iface, netns, false); res) {
		throw timeout_err("Timeout waiting for '" + iface + "' to go DOWN:" + res.message());
	}
}

void hw_capabilities::set_iface_up(const string &iface, const optional<string> &netns) {
	if(run_cmd({ "ip", "link", "set", iface, "up" }, netns) != 0) { throw run_err("Failed to set '{}' up", iface); }
	if(const auto res = netlink_helper::wait_for_link_flags(iface, netns, true); res) {
		throw timeout_err("Timeout waiting for '" + iface + "' to go UP:" + res.message());
	}
}

void hw_capabilities::set_wifi_type(const string_view iface, const nl80211_iftype type, const optional<string> &netns,
	const vector<string> &monitor_flags) {
	constexpr int MONITOR_INTERFACE_MTU = 2304;
	const auto set_monitor_mtu = [&]() {
		if(type != NL80211_IFTYPE_MONITOR) { return; }
		const string mtu = to_string(MONITOR_INTERFACE_MTU);
		if(run_cmd({ "ip", "link", "set", iface.data(), "mtu", mtu }, netns, RunPrint::NO_PRINT) != 0) {
			log(LogLevel::WARNING, "Failed to set MTU {} on monitor interface {}", MONITOR_INTERFACE_MTU, iface);
		}
	};
	if(netlink_helper::query_wifi_iftype(iface, netns) == type) {
		set_monitor_mtu();
		return;
	}
	const auto *type_str = [&]() -> const char * {
		switch(type) {
		case NL80211_IFTYPE_MONITOR: return "monitor";
		case NL80211_IFTYPE_STATION: return "managed";
		case NL80211_IFTYPE_AP: return "__ap";
		default: throw run_err("Unsupported nl80211 iftype: {}", static_cast<int>(type));
		}
	}();
	if(type == NL80211_IFTYPE_AP) {
		// del + recreate is required for ath9k_htc (in-place set type corrupts state first)
		// fall back to set type if del fails (e.g. iface already gone)
		const string phy = get_phy(string(iface), netns);
		if(run_cmd({ "iw", "dev", iface.data(), "del" }, netns, RunPrint::NO_PRINT) == 0) {
			if(run_cmd({ "iw", phy, "interface", "add", iface.data(), "type", "__ap" }, netns) != 0) {
				throw run_err("iw {} interface add {} type __ap failed", phy, iface);
			}
		} else {
			if(run_cmd({ "iw", "dev", iface.data(), "set", "type", "__ap" }, netns) != 0) {
				throw run_err("iw set type __ap on '{}' failed", iface);
			}
		}
	} else {
		if(run_cmd({ "iw", "dev", iface.data(), "set", "type", type_str }, netns) != 0) {
			throw run_err("iw set type {} on '{}' failed", type_str, iface);
		}
	}
	if(const auto res = netlink_helper::wait_for_wifi_iftype(iface, netns, type); res) {
		throw run_err("Timeout waiting for '{}' to reach type '{}': {}", iface, type_str, res.message());
	}
	if(type == NL80211_IFTYPE_MONITOR && !monitor_flags.empty()) {
		vector<string> cmd = { "iw", "dev", iface.data(), "set", "monitor" };
		cmd.insert(cmd.end(), monitor_flags.begin(), monitor_flags.end());
		run_cmd(cmd, netns);
	}
	set_monitor_mtu();
}

// TX power control
int hw_capabilities::get_tx_power(const string &iface, const optional<string> &netns) {
	const string output = run_cmd_output({ "iw", "dev", iface, "info" }, netns);
	if(output.empty()) { throw run_err("Failed to get interface info for: " + iface); }
	smatch match;
	if(regex_search(output, match, regex(R"(txpower ([0-9.]+) dBm)"))) { return stoi(match[1].str()); }
	throw run_err("Could not find TX power for interface: " + iface);
}

void hw_capabilities::set_tx_power(const string &iface, const int power_dbm, const optional<string> &netns) {
	const vector<string> cmd = { "iw", "dev", iface, "set", "txpower", "fixed", to_string(power_dbm) };
	if(run_cmd(cmd, netns) != 0) {
		throw run_err("Failed to set TX power for interface " + iface + " to " + to_string(power_dbm) + " dBm");
	}
}
}
