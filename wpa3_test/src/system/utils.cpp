#include "system/utils.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <sys/utsname.h>
#include "logger/error_log.h"

namespace wpa3_tester {
using namespace std;
using namespace filesystem;

const path &root_dir(const optional<path> &set_to) {
	static path dir = PROJECT_ROOT_DIR;
	if(set_to) { dir = *set_to; }
	return dir;
}

string current_timestamp(const string_view fmt) {
	using clock = chrono::system_clock;
	const auto now = clock::now();
	const time_t t = clock::to_time_t(now);
	tm buf{};
	localtime_r(&t, &buf);
	const auto ns = chrono::duration_cast<chrono::nanoseconds>(now.time_since_epoch()) % 1'000'000'000;
	char tz[8], datetime[32], out[64];
	strftime(tz, sizeof(tz), "%z", &buf);
	strftime(datetime, sizeof(datetime), fmt.data(), &buf);
	snprintf(out, sizeof(out), "%s.%09lld%s", datetime, static_cast<long long>(ns.count()), tz);
	return out;
}

string kernel_version() {
	utsname uts{};
	if(uname(&uts) != 0) { return "unknown"; }
	return string(uts.sysname) + " " + uts.release + " " + uts.machine;
}

string kernel_boot_profile() {
	ifstream in("/proc/cmdline");
	string cmdline;
	getline(in, cmdline);
	istringstream iss(cmdline);
	string token;
	constexpr string_view prefix = "wpa3.kernel_profile=";
	while(iss >> token) {
		if(token.starts_with(prefix)) { return token.substr(prefix.size()); }
	}
	return {};
}

string relative_from(const string &base_dir_name, const path &config_path) {
	const path config_full_path = absolute(config_path);
	const path config_dir = config_full_path.parent_path();
	path current = config_dir;
	string relative_path;
	while(current != current.parent_path()) {
		if(current.filename() == base_dir_name) { return relative_path.empty() ? "." : relative_path; }
		if(!relative_path.empty()) {
			relative_path = current.filename().string().append("/").append(relative_path);
		} else {
			relative_path = current.filename().string();
		}
		current = current.parent_path();
	}
	if(!current.empty() && current.filename() == base_dir_name) { return relative_path.empty() ? "." : relative_path; }
	throw config_err("folder name not found");
}

string trim(string s) {
	s.erase(0, s.find_first_not_of(" \t\r\n"));
	if(const auto last = s.find_last_not_of(" \t\r\n"); last != string::npos) {
		s.erase(last + 1);
	} else {
		s.clear();
	}
	return s;
}

static constexpr auto PUBLIC_FILE_PERMS = perms::owner_read | perms::owner_write | perms::group_read |
	perms::group_write | perms::others_read | perms::others_write; // 0666

void resolve_relative_paths(nlohmann::json &node, const path &base_dir) {
	if(node.is_string()) {
		const string &s = node.get<string>();
		if(s.size() >= 2 && s[0] == '.' && (s[1] == '/' || s[1] == '.')) {
			node = weakly_canonical(base_dir / path(s)).string();
		}
	} else if(node.is_object()) {
		for(auto &[key, val]: node.items()) { resolve_relative_paths(val, base_dir); }
	} else if(node.is_array()) {
		for(auto &elem: node) { resolve_relative_paths(elem, base_dir); }
	}
}

void create_public_dirs(const path &p) {
	error_code ec;
	create_public_dirs(p, ec);
	if(ec) { throw filesystem_error("create_public_dirs", p, ec); }
}

void create_public_dirs(const path &p, error_code &ec) {
	vector<path> to_chmod;
	path current = p;
	while(!current.empty()) {
		if(!exists(current)) {
			to_chmod.push_back(current);
		} else {
			break;
		}
		path parent = current.parent_path();
		if(parent == current) { break; }
		current = parent;
	}
	create_directories(p, ec);
	if(ec) { return; }
	for(const auto &dir: to_chmod) {
		permissions(dir, perms::all, ec);
		if(ec) { return; }
	}
}

void set_public_perms(const path &p) {
	error_code ec;
	constexpr auto exec_bits = perms::owner_exec | perms::group_exec | perms::others_exec;
	const auto mode = is_directory(p, ec) ? perms::all : PUBLIC_FILE_PERMS | exec_bits;
	permissions(p, mode, ec);
}

void set_public_perms_recursive(const path &root) {
	error_code ec;
	set_public_perms(root);
	if(is_directory(root, ec)) {
		for(const auto &entry: recursive_directory_iterator(root, ec)) { set_public_perms(entry.path()); }
	}
}

void copy_f(const path &src, const path &dst) {
	copy_file(src, dst, copy_options::overwrite_existing);
	set_public_perms(dst);
}
}
