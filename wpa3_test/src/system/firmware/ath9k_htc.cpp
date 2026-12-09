#include <atomic>
#include <bits/ios_base.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <ios>
#include <iosfwd>
#include <random>
#include <string>
#include <vector>

#include "config/global_config.h"
#include "logger/error_log.h"
#include "system/hw_capabilities.h"

using namespace std;

namespace wpa3_tester::firmware{
string get_rotating_ath_masker_mac(const string &attacker_mac) {
	static atomic<uint32_t> counter = 0;
	const uint32_t c = counter++ & 0xFFFFFF;
	stringstream ss;
	ss << attacker_mac.substr(0, 9) // keep first 3 octets, ath_masker masks last 3
	   << hex << setw(2) << setfill('0') << ((c >> 16) & 0xFF) << ':'
	   << setw(2) << setfill('0') << ((c >> 8) & 0xFF) << ':'
	   << setw(2) << setfill('0') << (c & 0xFF);
	return ss.str();
}

string get_random_ath_masker_mac(const string &attacker_mac) {
	static thread_local mt19937 gen(random_device{}());
	uniform_int_distribution<uint32_t> dis(0, 0xFFFFFF);
	const uint32_t c = dis(gen);
	stringstream ss;
	ss << attacker_mac.substr(0, 9)
	   << hex << setw(2) << setfill('0') << ((c >> 16) & 0xFF) << ':'
	   << setw(2) << setfill('0') << ((c >> 8) & 0xFF) << ':'
	   << setw(2) << setfill('0') << (c & 0xFF);
	return ss.str();
}

bool is_ath_masker_loaded(){
	ifstream modules("/proc/modules");
	string line;
	while(getline(modules, line)){
		if(line.starts_with("ath_masker ")) return true;
	}
	return false;
}

void load_ath_masker(const bool git_install){
	if(is_ath_masker_loaded()) return;
	const string ath_folder = get_global_config().at("paths").at("ath_masker");
	if(ath_folder.empty()) throw req_err("Setup paths/ath_masker in global_config:" + global_config_path().string());
	if(filesystem::exists(filesystem::path(ath_folder) / "ath_masker.ko")){
		hw_capabilities::run_cmd({"modprobe", "ath"}, nullopt, RunPrint::PRINT);
		hw_capabilities::run_in("insmod ./ath_masker.ko", ath_folder);
		return;
	}
	if(git_install){
		hw_capabilities::git_clone_or_pull("https://github.com/Omelug/ath_masker", ath_folder);
	} else {
		throw req_err("ath_masker folder not found: " + ath_folder + ". Enable git_install or clone it manually.");
	}
	hw_capabilities::run_in("bash ./load.sh", ath_folder);
}

void unload_ath_masker(){
	hw_capabilities::run_cmd({"rmmod", "ath_masker"});
}

void load_ath9k_noorder_change(){
	const string fw_dir = root_dir().string() + "/src/system/firmware/ath9k-firmware";
	hw_capabilities::run_in("bash ./install.sh", fw_dir);
}

void unload_ath9k_noorder_change(){
	const string fw_dir = root_dir().string() + "/src/system/firmware/ath9k-firmware";
	hw_capabilities::run_in("bash ./unload.sh", fw_dir);
}

bool is_ath9k_noorder_loaded(){
	ifstream mounts("/proc/mounts");
	string line;
	while(getline(mounts, line)){
		if(line.find("ath9k_htc") != string::npos) return true;
	}
	return false;
}

void disable_custom_drivers(){
	if(is_ath_masker_loaded()) try{ unload_ath_masker(); } catch(...){}
	if(is_ath9k_noorder_loaded()) try{ unload_ath9k_noorder_change(); } catch(...){}
}
}