#include "setup/usb_helper.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <vector>
#include "config/Observer_config.h"
#include "config/RunStatus.h"
#include "config/global_config.h"
#include "ex_program/external_actors/ExternalConn.h"
#include "interrupt.h"
#include "system/hw_capabilities.h"
using namespace std;
using namespace filesystem;
using nlohmann::json;
namespace wpa3_tester {
static constexpr int TRY_USB3 = 5;
vector<string> find_switchable_hubs() {
	const string out = hw_capabilities::run_cmd_output({ "uhubctl" }, nullopt);
	const string prefix = "Current status for hub ";
	vector<string> locs;
	istringstream ss(out);
	string line;
	while(getline(ss, line)) {
		if(line.rfind(prefix, 0) != 0) continue;
		string loc;
		istringstream(line.substr(prefix.size())) >> loc;
		if(loc.find('-') != string::npos) // root hubs have no '-', no PPPS
			locs.push_back(loc);
	}
	return locs;
}
vector<UsbResetInfo> collect_all_usb_devices() {
	vector<UsbResetInfo> result;
	const path usb_devs = "/sys/bus/usb/devices";
	if(!exists(usb_devs)) { return result; }
	for(const auto &entry: directory_iterator(usb_devs)) {
		const path &dev_path = entry.path();
		const string name = dev_path.filename().string();
		if(name.find(':') != string::npos) { continue; }
		if(name.rfind("usb", 0) == 0) { continue; }
		bool is_device = false;
		string driver_name = "unknown";
		string module_name = "unknown";
		std::error_code ec;
		directory_iterator sub_it(dev_path, ec);
		if(ec) {
			continue; // sysfs entry vanished between outer and inner iteration
		}
		for(const auto &sub_e: sub_it) {
			if(sub_e.path().filename().string().find(':') == string::npos) { continue; }
			path drv_link = sub_e.path() / "driver";
			if(!is_symlink(drv_link)) { continue; }
			auto drv_path = canonical(drv_link);
			driver_name = drv_path.filename().string();
			if(driver_name == "hub") { continue; }
			is_device = true;
			// driver/module symlink -> /sys/module/<ko_name>; may differ from driver name
			path mod_link = drv_path / "module";
			module_name = is_symlink(mod_link) ? canonical(mod_link).filename().string() : driver_name;
		}
		if(!is_device) { continue; }
		auto read_line = [](const path &p) {
			ifstream f(p);
			string s;
			if(f) { getline(f, s); }
			return s;
		};
		auto read_int = [&](const path &p) {
			const string s = read_line(p);
			try { return s.empty() ? 0 : stoi(s); } catch(...) { return 0; }
		};
		auto read_bcd_usb = [&](const path &p) {
			// sysfs bcdUSB is e.g. "3.00" -> 300, "2.00" -> 200
			const string s = read_line(p);
			try { return static_cast<int>(lroundf(stof(s) * 100)); } catch(...) { return 0; }
		};
		result.push_back({ dev_path,
			name,
			driver_name,
			module_name,
			read_line(dev_path / "idVendor"),
			read_line(dev_path / "idProduct"),
			read_int(dev_path / "speed"),
			read_bcd_usb(dev_path / "bcdUSB") });
	}
	return result;
}
void usb_bus_reset(const vector<UsbResetInfo> &devs) {
	for(const auto &dev: devs) {
		ofstream f(dev.dev_path / "reset");
		if(f) { f << "1"; }
		log(LogLevel::DEBUG, "reset_usb_ifaces: USB reset {}", dev.iface_id);
	}
}
void reset_usb_ifaces() {
	{
		ofstream f("/sys/bus/usb/drivers_autoprobe");
		f << "1";
	}
	// Unload Wi-Fi drivers before power cycle - prevents ath9k_htc ANI workqueue
	// from firing after USB disconnect but before driver cleanup.
	auto wifi_ifaces = collect_all_usb_devices();
	auto &cfg = get_global_config();
	if(cfg.contains("only_list_reset")) {
		const auto raw = cfg.at("only_list_reset").get<vector<string>>();
		if(!raw.empty()) {
			set<string> allowed;
			for(const auto &s: raw) {
				string lc = s;
				ranges::transform(lc, lc.begin(), ::tolower);
				allowed.insert(lc);
			}
			const size_t total = wifi_ifaces.size();
			erase_if(wifi_ifaces,
				[&](const UsbResetInfo &d) { return !allowed.contains(d.vendor_id + ":" + d.product_id); });
			log(LogLevel::DEBUG,
				"reset_usb_ifaces: only_list_reset active, {}/{} devices match",
				wifi_ifaces.size(),
				total);
		}
	}
	set<string> drivers;
	for(const auto &iface: wifi_ifaces) {
		if(iface.module_name != "unknown") { drivers.insert(iface.module_name); }
	}
	const size_t expected_with_driver = wifi_ifaces.size();
	/*TODO needed in same edge cases?
	 for(const auto &dev: wifi_ifaces) {
		error_code ec;
		for(const auto &sub: directory_iterator(dev.dev_path, ec)) {
			const string usb_iface_id = sub.path().filename().string();
			if(usb_iface_id.find(':') == string::npos) continue;
			const path drv_link = sub.path() / "driver";
			if(!is_symlink(drv_link)) continue;
			const string drv = canonical(drv_link).filename().string();
			if(drv == "hub") continue;
			ofstream f(path("/sys/bus/usb/drivers") / drv / "unbind");
			if(f) {
				f << usb_iface_id;
				log(LogLevel::DEBUG, "reset_usb_ifaces: unbound {} from {}", usb_iface_id, drv);
			}
		}
	}*/
	for(const auto &drv: drivers) {
		hw_capabilities::run_cmd({ "modprobe", "-r", drv }, nullopt, RunPrint::NO_PRINT);
		log(LogLevel::DEBUG, "reset_usb_ifaces: unloaded driver {}", drv);
	}
	hw_capabilities::run_cmd({ "udevadm", "settle", "--timeout=10" }, nullopt, RunPrint::NO_PRINT);
	const auto hubs = find_switchable_hubs();
	if(hubs.empty()) {
		log(LogLevel::WARNING, "reset_usb_ifaces: no switchable hubs found - reset drivers without power cycle");
		usb_bus_reset(wifi_ifaces);
		hw_capabilities::run_cmd({ "udevadm", "settle", "--timeout=10" }, nullopt, RunPrint::NO_PRINT);
	} else {
		// USB bus reset for devices not on any switchable hub (won't get power cycled)
		vector<UsbResetInfo> non_hub;
		for(const auto &dev: wifi_ifaces) {
			bool covered =
				ranges::any_of(hubs, [&](const string &loc) { return dev.iface_id.rfind(loc + ".", 0) == 0; });
			if(!covered) { non_hub.push_back(dev); }
		}
		if(!non_hub.empty()) { usb_bus_reset(non_hub); }
		// split off/on into two invocations - uhubctl -a cycle hangs on power-on
		// because the libusb handle opened before the delay goes stale.
		for(const auto &loc: hubs) {
			hw_capabilities::run_cmd({ "uhubctl", "-l", loc, "-a", "off" }, nullopt, RunPrint::NO_PRINT);
			log(LogLevel::INFO, "reset_usb_ifaces: powered off hub {}", loc);
		}
		interruptible_sleep(chrono::seconds(3)); //FIXME hardcoded
		for(const auto &loc: hubs) {
			hw_capabilities::run_cmd({ "uhubctl", "-l", loc, "-a", "on" }, nullopt, RunPrint::NO_PRINT);
			log(LogLevel::INFO, "reset_usb_ifaces: powered on hub {}", loc);
		}
		hw_capabilities::run_cmd({ "udevadm", "settle", "--timeout=10" }, nullopt, RunPrint::NO_PRINT);
	}
	// retry power cycle per-port for USB 3.0-capable adapters that enumerated at USB 2.0 speed
	auto hub_loc_and_port = [](const string &id) -> pair<string, string> {
		const auto dot = id.rfind('.');
		if(dot == string::npos) return { "", "" };
		return { id.substr(0, dot), id.substr(dot + 1) };
	};
	set<string> usb3_vids; // vendor:product IDs known to be USB 3.0-capable
	for(const auto &d: wifi_ifaces) {
		if(d.bcd_usb >= 300) usb3_vids.insert(d.vendor_id + ":" + d.product_id);
	}
	if(!usb3_vids.empty()) {
		auto read_line_p = [](const path &p) {
			ifstream f(p); string s; if(f) getline(f, s); return s;
		};
		struct SpeedEntry { string iface_id; int speed_mbps; };
		auto scan_speeds = [&]() {
			vector<SpeedEntry> out;
			error_code ec;
			for(const auto &e: directory_iterator("/sys/bus/usb/devices", ec)) {
				const string name = e.path().filename().string();
				if(name.find(':') != string::npos || name.rfind("usb", 0) == 0) continue;
				const string vp = read_line_p(e.path() / "idVendor") + ":" +
								  read_line_p(e.path() / "idProduct");
				if(!usb3_vids.contains(vp)) continue;
				const string spd = read_line_p(e.path() / "speed");
				int speed = 0;
				try { speed = stoi(spd); } catch(...) {}
				out.push_back({ name, speed });
			}
			return out;
		};
		for(int attempt = 0; attempt < TRY_USB3; ++attempt) {
			const auto entries = scan_speeds();
			vector<SpeedEntry> stuck;
			for(const auto &e: entries) {
				if(e.speed_mbps > 0 && e.speed_mbps < 5000) stuck.push_back(e);
			}
			if(stuck.empty()) break;
			log(LogLevel::INFO,
				"reset_usb_ifaces: {} adapter(s) on USB 2.0, retry {}/{}", stuck.size(), attempt + 1, TRY_USB3);
			for(const auto &e: stuck) {
				auto [loc, port] = hub_loc_and_port(e.iface_id);
				if(loc.empty()) continue;
				hw_capabilities::run_cmd({ "uhubctl", "-l", loc, "-p", port, "-a", "off" }, nullopt, RunPrint::NO_PRINT);
			}
			interruptible_sleep(chrono::seconds(2));
			for(const auto &e: stuck) {
				auto [loc, port] = hub_loc_and_port(e.iface_id);
				if(loc.empty()) continue;
				hw_capabilities::run_cmd({ "uhubctl", "-l", loc, "-p", port, "-a", "on" }, nullopt, RunPrint::NO_PRINT);
			}
			hw_capabilities::run_cmd({ "udevadm", "settle", "--timeout=10" }, nullopt, RunPrint::NO_PRINT);
		}
	}
	// modprobe is a no-op if already loaded; ensures non-hub adapters get driver bound
	for(const auto &drv: drivers) { hw_capabilities::run_cmd({ "modprobe", drv }, nullopt, RunPrint::NO_PRINT); }
	// wait until all adapters have drivers bound AND net interface exists in sysfs
	// Driver bind happens before firmware upload (ath9k_htc)
	// - checking net/ subdir is driver-agnostic and catches the firmware-upload gap
	auto has_netdev = [](const UsbResetInfo &d) {
		return ranges::any_of(directory_iterator(d.dev_path), [](const auto &sub) {
			if(sub.path().filename().string().find(':') == string::npos) return false;
			const auto net = sub.path() / "net";
			return exists(net) && directory_iterator(net) != directory_iterator{};
		});
	};
	if(expected_with_driver > 0) {
		const auto deadline = chrono::steady_clock::now() + chrono::seconds(60);
		while(chrono::steady_clock::now() < deadline) {
			const auto current = collect_all_usb_devices();
			const size_t net_ready =
				ranges::count_if(current, [&](const auto &i) { return i.driver_name != "unknown" && has_netdev(i); });
			if(net_ready >= expected_with_driver) { break; }
			log(LogLevel::DEBUG,
				"reset_usb_ifaces: {}/{} adapters net-ready, waiting...",
				net_ready,
				expected_with_driver);
			interruptible_sleep(chrono::seconds(3)); //TODo hardcoded
		}
	} else {
		log(LogLevel::WARNING, "Reset USB fallback");
		interruptible_sleep(chrono::seconds(8)); // fallback when no adapters were in sysfs before reset
	}
	hw_capabilities::run_cmd({ "udevadm", "settle", "--timeout=10" }, nullopt, RunPrint::NO_PRINT);
}
}
