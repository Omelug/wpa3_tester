#pragma once
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include "logger/log.h"

namespace wpa3_tester {
// Returns PROJECT_ROOT_DIR by default; pass a value to override it (tests use this to
// point at a temp fixture dir instead of the real wpa3_test/ source tree).
const std::filesystem::path &root_dir(const std::optional<std::filesystem::path> &set_to = std::nullopt);
std::string current_timestamp(std::string_view fmt = DEFAULT_TIME_FORMAT);
std::string kernel_version();
// value of wpa3.kernel_profile=<name> from /proc/cmdline, empty when booted normally
std::string kernel_boot_profile();
std::string relative_from(const std::string &base_dir_name, const std::filesystem::path &config_path);
//void print_exception_tree(const std::exception &e, std::ostream &os, int level = 0);
std::string trim(std::string s);

template<typename Range>
std::string join(const Range &v, const std::string &sep = "") {
	std::string out;
	for(auto it = std::begin(v); it != std::end(v); ++it) {
		if(it != std::begin(v)) { out += sep; }
		out += *it;
	}
	return out;
}

template<typename Range, typename Proj>
std::string join(const Range &v, const std::string &sep, Proj proj) {
	std::string out;
	for(auto it = std::begin(v); it != std::end(v); ++it) {
		if(it != std::begin(v)) { out += sep; }
		out += proj(*it);
	}
	return out;
}

void resolve_relative_paths(nlohmann::json &node, const std::filesystem::path &base_dir);

// creates directories and sets world read+write+execute (0777) permissions
void create_public_dirs(const std::filesystem::path &p);
void create_public_dirs(const std::filesystem::path &p, std::error_code &ec);

// set file to 0666 (rw-rw-rw-) or directory to 0777 (rwxrwxrwx) permissions
void set_public_perms(const std::filesystem::path &p);
void set_public_perms_recursive(const std::filesystem::path &root);
void copy_f(const std::filesystem::path &src, const std::filesystem::path &dst);
}
