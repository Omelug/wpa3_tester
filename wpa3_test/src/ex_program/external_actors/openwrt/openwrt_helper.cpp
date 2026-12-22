#include "ex_program/external_actors/openwrt/openwrt_helper.h"
#include <algorithm>
#include <cctype>
#include <ctime>
#include <fstream>
#include <optional>
#include "ex_program/external_actors/ExternalConn.h"
#include "logger/log.h"
#include "overview/described.h"
#include "system/utils.h"

namespace wpa3_tester::openwrt {
using namespace std;
using namespace filesystem;

static constexpr auto SYSLOG_TIME_FORMAT = "%a %b %d %H:%M:%S %Y";

optional<int> get_sae_anti_clogging_threshold(const ExternalConn &conn, const string_view section) {
	const string value =
		trim(conn.exec("uci -q get wireless." + string(section) + ".sae_anti_clogging_threshold 2>/dev/null", false));
	if(value.empty() || !all_of(value.begin(), value.end(), [](const unsigned char c) { return isdigit(c); })) {
		return nullopt;
	}
	try {
		return stoi(value);
	} catch(const exception &) { return nullopt; }
}

void normalize_openwrt_syslog(const path &log_path, const string &tz_offset) {
	if(!exists(log_path)) { return; }
	if(tz_offset.empty()) {
		log(LogLevel::WARNING,
			"AP timezone offset unavailable, leaving syslog timestamps without offset: {}",
			log_path);
		return;
	}
	const path tmp_path = log_path.string() + ".normalize.tmp";
	ifstream in(log_path);
	ofstream out(tmp_path, ios::binary | ios::trunc);
	if(!in || !out) {
		log(LogLevel::WARNING, "Cannot normalize AP syslog timestamps: {}", log_path);
		error_code ec;
		remove(tmp_path, ec);
		return;
	}
	for(string line; getline(in, line);) {
		tm t{};
		const char *end = strptime(line.c_str(), SYSLOG_TIME_FORMAT, &t);
		if(end != nullptr && (*end == ' ' || *end == '\0')) {
			char date_buf[32]{};
			strftime(date_buf, sizeof(date_buf), DEFAULT_TIME_FORMAT, &t);
			out << date_buf << tz_offset << end << '\n';
		} else {
			out << line << '\n';
		}
	}
	out.close();
	in.close();
	error_code ec;
	rename(tmp_path, log_path, ec);
	if(ec) {
		log(LogLevel::WARNING, "Cannot replace normalized AP log {}: {}", log_path, ec.message());
		remove(tmp_path, ec);
	}
}

bool is_script_word_char(const char c) { return isalnum(static_cast<unsigned char>(c)) || c == '_'; }

bool has_script_word(const string_view line, const string_view word) {
	size_t pos = 0;
	while((pos = line.find(word, pos)) != string_view::npos) {
		const bool start_ok = pos == 0 || !is_script_word_char(line[pos - 1]);
		const size_t end = pos + word.size();
		const bool end_ok = end >= line.size() || !is_script_word_char(line[end]);
		if(start_ok && end_ok) { return true; }
		pos += word.size();
	}
	return false;
}

string_view trim_script_left(string_view s) {
	while(!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) { s.remove_prefix(1); }
	return s;
}

string leading_whitespace(const string_view s) {
	size_t n = 0;
	while(n < s.size() && (s[n] == ' ' || s[n] == '\t')) { ++n; }
	return string(s.substr(0, n));
}

bool continues_shell_line(const string_view line) {
	size_t end = line.size();
	while(end > 0 && (line[end - 1] == ' ' || line[end - 1] == '\t' || line[end - 1] == '\r')) { --end; }
	return end > 0 && line[end - 1] == '\\';
}

constexpr string_view sae_groups_uci_fallback = "[ -z \"$sae_groups\" ] && json_get_var _wpa3_ifname _ifname && "
												"[ -n \"$_wpa3_ifname\" ] && "
												"[ -f \"/tmp/wpa3_tester_sae_groups_$_wpa3_ifname\" ] && "
												"sae_groups=\"$(cat \"/tmp/wpa3_tester_sae_groups_$_wpa3_ifname\")\"";

struct SaeGroupsSupport {
	bool config_add = false;
	bool json_get = false;
	bool bss_conf = false;
	bool uci_fallback = false;

	[[nodiscard]] bool all() const { return config_add && json_get && bss_conf && uci_fallback; }
};

SaeGroupsSupport scan_hostapd_sae_groups(const string &script) {
	SaeGroupsSupport result;
	bool in_bss_options = false;
	bool in_json_get_vars = false;
	size_t pos = 0;
	while(pos < script.size()) {
		const size_t nl = script.find('\n', pos);
		const bool has_nl = nl != string::npos;
		const string_view line(script.data() + pos, (has_nl ? nl : script.size()) - pos);
		const auto trimmed = trim_script_left(line);
		if(trimmed.starts_with("hostapd_set_bss_options()")) {
			in_bss_options = true;
		} else if(in_bss_options && !line.empty() && line.front() == '}') {
			in_bss_options = false;
			in_json_get_vars = false;
		}
		if(in_bss_options) {
			if(trimmed.starts_with("json_get_vars")) { in_json_get_vars = true; }
			if(in_json_get_vars) {
				if(has_script_word(line, "sae_groups")) { result.json_get = true; }
				if(!continues_shell_line(line)) { in_json_get_vars = false; }
			}
		}
		if(trimmed.starts_with("config_add_string") && has_script_word(line, "sae_groups")) {
			result.config_add = true;
		}
		if(line.find("append bss_conf \"sae_groups=$sae_groups\"") != string_view::npos) { result.bss_conf = true; }
		if(line.find(sae_groups_uci_fallback) != string_view::npos) { result.uci_fallback = true; }
		if(!has_nl) { break; }
		pos = nl + 1;
	}
	return result;
}

SaeGroupsPatchResult patch_hostapd_sae_groups(string &script) {
	const auto support = scan_hostapd_sae_groups(script);
	if(support.all()) { return SaeGroupsPatchResult::AlreadySupported; }
	const bool need_config_add = !support.config_add;
	const bool need_json_get = !support.json_get;
	const bool need_bss_conf = !support.bss_conf;
	const bool need_uci_fallback = !support.uci_fallback;
	string patched;
	patched.reserve(script.size() + 256);
	bool added_config_add = false;
	bool added_json_get = false;
	bool added_bss_conf = false;
	bool added_uci_fallback = false;
	bool in_bss_options = false;
	bool in_json_get_vars = false;
	size_t pos = 0;
	while(pos < script.size()) {
		const size_t nl = script.find('\n', pos);
		const bool has_nl = nl != string::npos;
		string line = script.substr(pos, has_nl ? nl - pos : string::npos);
		const string_view line_view(line);
		const auto trimmed = trim_script_left(line_view);
		const bool insert_config_add = need_config_add && !added_config_add && trimmed.starts_with("config_add_int") &&
			has_script_word(line_view, "sae_pwe");
		const string config_indent = leading_whitespace(line_view);
		if(trimmed.starts_with("hostapd_set_bss_options()")) {
			in_bss_options = true;
		} else if(in_bss_options && !line.empty() && line.front() == '}') {
			in_bss_options = false;
			in_json_get_vars = false;
		}
		bool insert_json_get = false;
		if(in_bss_options) {
			if(trimmed.starts_with("json_get_vars")) { in_json_get_vars = true; }
			if(in_json_get_vars && need_json_get && !added_json_get && !has_script_word(line_view, "sae_groups") &&
				has_script_word(line_view, "sae_pwe")) {
				insert_json_get = true;
			}
			if(in_json_get_vars && !continues_shell_line(line_view)) { in_json_get_vars = false; }
		}
		const bool insert_bss_conf =
			need_bss_conf && !added_bss_conf && line.find("append bss_conf \"sae_pwe=$sae_pwe\"") != string::npos;
		const bool insert_fallback_before_bss_conf = need_uci_fallback && !added_uci_fallback &&
			line.find("append bss_conf \"sae_groups=$sae_groups\"") != string::npos;
		if(insert_json_get) {
			const size_t p = line.find("sae_pwe");
			line.insert(p + string("sae_pwe").size(), " sae_groups");
			added_json_get = true;
		}
		const string statement_indent = leading_whitespace(line_view);
		if(insert_fallback_before_bss_conf) {
			patched += statement_indent + string(sae_groups_uci_fallback) + "\n";
			added_uci_fallback = true;
		}
		patched += line;
		if(has_nl) { patched += '\n'; }
		if(insert_config_add) {
			patched += config_indent + "config_add_string sae_groups\n";
			added_config_add = true;
		}
		if(insert_bss_conf) {
			if(need_uci_fallback && !added_uci_fallback) {
				patched += statement_indent + string(sae_groups_uci_fallback) + "\n";
				added_uci_fallback = true;
			}
			patched +=
				statement_indent + "[ -n \"$sae_groups\" ] && append bss_conf \"sae_groups=$sae_groups\" \"$N\"\n";
			added_bss_conf = true;
		}
		if(!has_nl) { break; }
		pos = nl + 1;
	}
	if(scan_hostapd_sae_groups(patched).all()) {
		script = std::move(patched);
		return SaeGroupsPatchResult::Patched;
	}
	return SaeGroupsPatchResult::Unsupported;
}

struct AssociatedSta {
	MacAddr mac;
	string auth_alg;
};

optional<MacAddr> mac_after_tag(const string &line, const string_view tag) {
	const auto pos = line.find(tag);
	if(pos == string::npos) { return nullopt; }
	const auto start = pos + tag.size();
	const auto end = line.find_first_of(" \t\n\r", start);
	try {
		return MacAddr(line.substr(start, end == string::npos ? string::npos : end - start));
	} catch(...) { return nullopt; }
}

optional<AssociatedSta> parse_associated_sta_line(const string &line) {
	// format: "... AP-STA-CONNECTED <mac> auth_alg=<alg>"
	const auto mac = mac_after_tag(line, "AP-STA-CONNECTED ");
	if(!mac) { return nullopt; }
	const auto alg_pos = line.find("auth_alg=");
	if(alg_pos == string::npos) { return nullopt; }
	const auto alg_start = alg_pos + string_view("auth_alg=").size();
	const auto alg_end = line.find_first_of(" \t\n\r", alg_start);
	return AssociatedSta{ *mac, line.substr(alg_start, alg_end == string::npos ? string::npos : alg_end - alg_start) };
}

string auth_alg_name(const string &alg) {
	if(alg == "sae") { return "SAE"; }
	if(alg == "open") { return "Open System"; }
	if(alg == "ft-sae") { return "FT-SAE"; }
	if(alg == "fils-sk") { return "FILS SK"; }
	return alg;
}

string uci_get_option(const path &uci_file, string_view block_type, string_view block_name, string_view key) {
	ifstream f(uci_file);
	string line;
	bool in_block = false;
	while(getline(f, line)) {
		const auto start = line.find_first_not_of(" \t");
		if(start == string::npos) { continue; }
		string_view sv(line.data() + start, line.size() - start);
		if(sv.starts_with("config ")) {
			sv.remove_prefix(7);
			const auto sp = sv.find(' ');
			const string_view type = sp == string_view::npos ? sv : sv.substr(0, sp);
			string_view name;
			if(sp != string_view::npos) {
				const auto q1 = sv.find('\'', sp);
				const auto q2 = q1 != string_view::npos ? sv.find('\'', q1 + 1) : string_view::npos;
				if(q1 != string_view::npos && q2 != string_view::npos) { name = sv.substr(q1 + 1, q2 - q1 - 1); }
			}
			in_block = type == block_type && name == block_name;
		} else if(in_block && sv.starts_with("option ")) {
			sv.remove_prefix(7);
			const auto sp = sv.find(' ');
			if(sp == string_view::npos || sv.substr(0, sp) != key) { continue; }
			const auto rest = sv.substr(sp + 1);
			if(rest.starts_with('\'')) {
				const auto q2 = rest.find('\'', 1);
				if(q2 != string_view::npos) { return string(rest.substr(1, q2 - 1)); }
			} else {
				return string(rest.substr(0, rest.find_first_of(" \t\r\n")));
			}
		}
	}
	return {};
}

string uci_get_option(
	const path &uci_file, string_view block_type, string_view filter_key, string_view filter_val, string_view key) {
	ifstream f(uci_file);
	string line;
	bool in_block = false;
	bool filter_matched = false;
	string pending; // value of `key` seen before the filter matched
	auto parse_val = [](const string_view rest) -> string {
		if(rest.starts_with('\'')) {
			const auto q2 = rest.find('\'', 1);
			if(q2 != string_view::npos) { return string(rest.substr(1, q2 - 1)); }
		}
		return string(rest.substr(0, rest.find_first_of(" \t\r\n")));
	};
	auto reset = [&](const bool enter) {
		in_block = enter;
		filter_matched = false;
		pending.clear();
	};
	while(getline(f, line)) {
		const auto start = line.find_first_not_of(" \t");
		if(start == string::npos) { continue; }
		string_view sv(line.data() + start, line.size() - start);
		if(sv.starts_with("config ")) {
			sv.remove_prefix(7);
			const auto sp = sv.find(' ');
			reset((sp == string_view::npos ? sv : sv.substr(0, sp)) == block_type);
		} else if(in_block && sv.starts_with("option ")) {
			sv.remove_prefix(7);
			const auto sp = sv.find(' ');
			if(sp == string_view::npos) { continue; }
			const auto opt_key = sv.substr(0, sp);
			auto val = parse_val(sv.substr(sp + 1));
			if(opt_key == filter_key && val == filter_val) {
				filter_matched = true;
				if(!pending.empty()) { return pending; }
			} else if(opt_key == key) {
				if(filter_matched) { return val; }
				pending = val;
			}
		}
	}
	return {};
}

string akm_from_openwrt_log(const path &log_path, const MacAddr &client_mac, const TimeWindow window) {
	ifstream f(log_path);
	string line;
	const bool has_filter = !client_mac.is_zero();
	optional<AssociatedSta> last;
	while(get_line_before_window(f, line, window)) {
		const auto sta = parse_associated_sta_line(line);
		if(!sta) { continue; }
		if(has_filter && sta->mac != client_mac) { continue; }
		if(!last || sta->auth_alg == "sae") {
			last = sta; //not get info from PMKSA cache
		}
	}
	if(!last) { return {}; }
	string name = auth_alg_name(last->auth_alg);
	if(last->auth_alg == "sae") { return name + "\n(WPA3)"; }
	return name;
}

string mfp_from_openwrt_log(const path &log_path, const MacAddr &client_mac, const TimeWindow window) {
	ifstream f(log_path);
	string line;
	const bool has_filter = !client_mac.is_zero();
	optional<AssociatedSta> last;
	while(get_line_before_window(f, line, window)) {
		const auto sta = parse_associated_sta_line(line);
		if(!sta) { continue; }
		if(has_filter && sta->mac != client_mac) { continue; }
		if(!last || sta->auth_alg == "sae") {
			last = sta; //not get info from PMKSA cache
		}
	}
	if(!last) { return {}; }
	return last->auth_alg == "sae" ? "REQUIRED" : "";
}

described_bool pbac_from_uci(const path &uci_conf, const string_view radio) {
	if(!exists(uci_conf)) { return {}; }
	const string val = uci_get_option(uci_conf, "wifi-iface", "device", radio, "pbac");
	described_bool result;
	if(!val.empty()) { result += { val == "1", "uci_conf" }; }
	return result;
}

bool sta_disconnected_from_openwrt_log(const path &log_path, const MacAddr &client_mac, const TimeWindow window) {
	ifstream f(log_path);
	string line;
	const bool has_filter = !client_mac.is_zero();
	while(get_line_in_window(f, line, window)) {
		const auto mac = mac_after_tag(line, "AP-STA-DISCONNECTED ");
		if(!mac) { continue; }
		if(!has_filter || *mac == client_mac) { return true; }
	}
	return false;
}
}
