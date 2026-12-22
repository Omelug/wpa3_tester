#include "logger/log.h"
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>
#include "config/RunStatus.h"
#include "system/utils.h"

namespace wpa3_tester {
using namespace std;
using namespace chrono;
using namespace filesystem;
// global state for log file
static mutex log_mutex;
static unique_ptr<ofstream> log_file_ptr;

const char *levelToString(const LogLevel level) {
	switch(level) {
	case LogLevel::DEBUG: return "DEBUG";
	case LogLevel::INFO: return "INFO";
	case LogLevel::WARNING: return "WARNING";
	case LogLevel::ERROR: return "ERROR";
	case LogLevel::CRITICAL: return "CRITICAL";
	}
	return "UNKNOWN";
}

void set_log_file(const path &log_path) {
	scoped_lock lock(log_mutex);
	log_file_ptr.reset();
	if(!log_path.empty()) {
		// Create parent directories if needed
		const path log_dir = log_path.parent_path();
		if(!log_dir.empty() && !exists(log_dir)) { create_public_dirs(log_dir); }
		auto f = make_unique<ofstream>(log_path, ios::app);
		if(f->is_open()) {
			set_public_perms(log_path);
			log_file_ptr = std::move(f);
		}
	}
}

void close_log_file() {
	scoped_lock lock(log_mutex);
	log_file_ptr.reset();
}

void write_log_message(const LogLevel level, const string &msg) {
	const string formatted = string(levelToString(level)) + ": " + msg;
	scoped_lock lock(log_mutex);
	cerr << formatted << endl;
	// write to log file if enabled
	if(log_file_ptr && log_file_ptr->is_open()) { *log_file_ptr << current_timestamp() << " " << formatted << endl; }
}

void log(const LogLevel level, const string &msg) { write_log_message(level, msg); }

void log_actor_map(const string &name, const ActorMap &m) {
	auto keys_view = m | views::keys;
	const vector keys(keys_view.begin(), keys_view.end());
	const string keys_str = keys.empty() ? "<empty>" : join(keys, ", ");
	log(LogLevel::DEBUG, "{}:{}", name, keys_str);
}

static constexpr const char *SYSLOG_TIME_FORMAT = "%a %b %d %H:%M:%S %Y";

// return a nanosecond-precision time_point (epoch == error sentinel)
LogTimePoint log_time_to_epoch_ns(const string &time_str) {
	tm t = {};
	bool syslog_local = false; // syslog -> dont include time zone
	const char *p = strptime(time_str.c_str(), DEFAULT_TIME_FORMAT, &t);
	if(p == nullptr) { p = strptime(time_str.c_str(), "%Y-%m-%d %H:%M:%S", &t); }
	if(p == nullptr) {
		p = strptime(time_str.c_str(), SYSLOG_TIME_FORMAT, &t); // OpenWrt syslog (local time, no TZ)
		syslog_local = p != nullptr;
	}
	if(p == nullptr) { return LogTimePoint{}; }
	// parse fractional seconds ".310201504" -> nanoseconds
	int64_t frac_ns = 0;
	if(*p == '.') {
		++p;
		int64_t scale = 100'000'000; // first digit = 100ms in ns
		while(isdigit(*p) && scale > 0) {
			frac_ns += (*p - '0') * scale;
			scale /= 10;
			++p;
		}
		while(isdigit(*p)) { ++p; }
	}
	// parse timezone offset "+0100" / "-0500"
	int tz_offset_sec = 0;
	if(*p == '+' || *p == '-') {
		const int sign = *p == '+' ? 1 : -1;
		++p;
		int hhmm = 0;
		for(int i = 0; i < 4 && isdigit(*p); ++i, ++p) { hhmm = hhmm * 10 + (*p - '0'); }
		tz_offset_sec = sign * (hhmm / 100 * 3600 + hhmm % 100 * 60);
	}
	t.tm_isdst = syslog_local ? -1 : 0;
	const time_t epoch_sec = syslog_local ? mktime(&t) : timegm(&t) - tz_offset_sec;
	if(epoch_sec == -1) { return LogTimePoint{}; }
	const auto total_ns = static_cast<int64_t>(epoch_sec) * 1'000'000'000LL + frac_ns;
	return LogTimePoint{ nanoseconds{ total_ns } };
}

vector<LogTimePoint> get_time_logs(
	const RunStatus &rs, const string &process_name, const string &pattern, optional<TimeWindow> window) {
	const path actor_log = rs.run_folder() / "logger" / (process_name + ".log");
	if(!exists(actor_log)) {
		log(LogLevel::ERROR, "Could not find file '{}'", actor_log);
		return {};
	}
	vector<LogTimePoint> timestamps;
	ifstream file(actor_log);
	for(string line; getline(file, line);) {
		if(!line.contains(pattern)) { continue; }
		const LogTimePoint tp = log_time_to_epoch_ns(line);
		if(tp.time_since_epoch().count() == 0) { continue; }
		if(window && *window != TimeWindow{} && !window->contains(tp)) { continue; }
		timestamps.push_back(tp);
	}
	return timestamps;
}

LogTimePoint get_tag_time(const path &log_path, const string &tag) {
	if(!exists(log_path)) { return LogTimePoint{}; }
	ifstream file(log_path);
	for(string line; getline(file, line);) {
		if(line.contains(tag)) { return log_time_to_epoch_ns(line); }
	}
	return LogTimePoint{};
}

string normalize_timezone_offset(string offset) {
	offset = trim(std::move(offset));
	// some date implementations return +01:00 instead of +0100.
	if(offset.size() == 6 && offset[3] == ':') { offset.erase(3, 1); }
	const bool valid = offset.size() == 5 && (offset[0] == '+' || offset[0] == '-') &&
		offset.find_first_not_of("0123456789", 1) == string::npos;
	return valid ? offset : string{};
}

string escape_tex(string text) {
	size_t pos = 0;
	while((pos = text.find('_', pos)) != string::npos) {
		text.replace(pos, 1, "\\_");
		pos += 2;
	}
	return text;
}
}
