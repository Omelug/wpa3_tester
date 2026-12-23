#include <algorithm>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <print>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>
#include "cache.h"
#include "config/RunStatus.h"
#include "kismet.h"
#include "logger/log.h"
#include "logger/log_util.h"
#include "plugins/plugins.h"
#include "report.h"
#include "types.h"
using namespace std;
using namespace std::chrono;
using namespace std::filesystem;
using namespace wpa3_tester;

// return {attack_start_sec, attack_stop_sec} from the combined.log next to pcap.
// Finds combined.log by walking up to the parent of "observer/", then logger/.
static pair<int64_t, int64_t> attack_window(const path &pcap) {
	path p = pcap.parent_path();
	while(!p.empty() && p.filename() != "observer") { p = p.parent_path(); }
	if(p.empty()) { return {}; }
	const path log = p.parent_path() / "logger" / "combined.log";
	if(!exists(log)) { return {}; }
	const TimeWindow w{ get_tag_time(log, ATTACK_START_tag), get_tag_time(log, ATTACK_STOP_tag) };
	auto to_sec = [](const LogTimePoint tp) -> int64_t {
		return duration_cast<seconds>(tp.time_since_epoch()).count();
	};
	return { w.has_start() ? to_sec(w.start_tp) : 0, w.has_end() ? to_sec(w.end_tp) : 0 };
}

// trim pcap to [start_sec, stop_sec] using editcap
// return temp path on success, empty path on failure (caller uses original)
// caller must unlink the returned path when done
static path trim_pcap(const path &pcap, const int64_t start_sec, const int64_t stop_sec) {
	if(!start_sec && !stop_sec) { return {}; }
	char tmpl[] = "/tmp/wids_trimXXXXXX.pcap";
	const int fd = mkstemps(tmpl, 5);
	if(fd < 0) { return {}; }
	close(fd);
	auto fmt_utc = [](const int64_t sec) {
		tm t{};
		const time_t s = sec;
		gmtime_r(&s, &t);
		char buf[32];
		strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &t);
		return string(buf);
	};
	string cmd = "editcap";
	if(start_sec) { cmd += " -A '" + fmt_utc(start_sec) + "'"; }
	if(stop_sec) { cmd += " -B '" + fmt_utc(stop_sec) + "'"; }
	cmd += " '" + pcap.string() + "' '" + string(tmpl) + "' 2>/dev/null";
	if(system(cmd.c_str()) != 0) {
		unlink(tmpl);
		return {};
	}
	return path{ tmpl };
}

static void usage(const char *argv0) {
	std::println(stderr,
		"Usage:\n  {} --data_dir <path>   [--out <dir>] [--force]\n  {} --pcap <file>       [--out <dir>] [--force]\n  "
		"     [--test_name <n>] [--observer <o>] [--attacker <a>]\n  {} --test_data <dir>   [--out <dir>]\n\n  "
		"--data_dir   crawl for attacker_capture.pcap files (batch mode)\n  --pcap       single pcap file\n  "
		"--test_data  run plugin tests from test_data dir, write test_index.html\n  --out        output directory "
		"(default: wids_out)\n  --force      ignore cache, re-run Kismet on every pcap",
		argv0,
		argv0,
		argv0);
}

static vector<PcapRecord> run_batch(const path &data_root, const path &out_dir, bool force) {
	path cache_file = out_dir / "cache.json";
	Cache cache = force ? Cache{} : load_cache(cache_file);
	vector<path> pcaps;
	for(const auto &e: recursive_directory_iterator(data_root)) {
		const auto &ep = e.path();
		if(ep.filename() == "attacker_capture.pcap") {
			pcaps.push_back(ep);
		} else if(ep.filename() == "client_capture.pcap") {
			// bl0ck attacks have no attacker_capture (injected frames don't loopback);
			// use the client's monitor-mode pcap instead when test name contains "bl0ck"
			string tn, obs, att;
			parse_pcap_path(ep, data_root, tn, obs, att);
			if(tn.find("bl0ck") != string::npos) { pcaps.push_back(ep); }
		}
	}
	ranges::sort(pcaps);
	// Split into cached and uncached; run Kismet once for all uncached.
	vector<PcapRecord> records;
	vector<size_t> kismet_indices; // indices into records needing Kismet
	vector<path> kismet_pcaps;
	vector<path> kismet_trimmed; // temp files to unlink after (empty = not trimmed)
	for(const auto &pcap: pcaps) {
		PcapRecord rec;
		rec.path = relative(pcap, data_root).string();
		parse_pcap_path(pcap, data_root, rec.test_name, rec.observer, rec.attacker);
		if(!force && cache_hit(cache, pcap)) {
			rec.alerts = cache.at(pcap.string()).alerts;
			const size_t before = rec.alerts.size();
			filter_protected_deauth_alerts(pcap, rec.alerts);
			if(rec.alerts.size() != before) { cache_store(cache, pcap, rec.alerts); }
			println(stderr, "[cache]  {:60}  {} alert(s)", rec.test_name, rec.alerts.size());
		} else {
			kismet_indices.push_back(records.size());
			kismet_pcaps.push_back(pcap);
			auto [ws, we] = attack_window(pcap);
			path trimmed = trim_pcap(pcap, ws, we);
			kismet_trimmed.push_back(trimmed);
		}
		records.push_back(std::move(rec));
	}
	if(!kismet_pcaps.empty()) {
		println(stderr, "[kismet] processing {} pcap(s) in one session...", kismet_pcaps.size());
		// Pass trimmed paths to Kismet where available, originals otherwise.
		vector<path> effective;
		effective.reserve(kismet_pcaps.size());
		for(size_t i = 0; i < kismet_pcaps.size(); ++i) {
			effective.push_back(kismet_trimmed[i].empty() ? kismet_pcaps[i] : kismet_trimmed[i]);
		}
		auto batch = kismet_alerts_batch(effective);
		for(size_t i = 0; i < kismet_indices.size(); ++i) {
			size_t ri = kismet_indices[i];
			auto plugin_alerts = run_plugins(kismet_pcaps[i]);
			auto &alerts = records[ri].alerts;
			alerts = std::move(batch[i]);
			filter_protected_deauth_alerts(kismet_pcaps[i], alerts);
			alerts.insert(alerts.end(),
				std::make_move_iterator(plugin_alerts.begin()),
				std::make_move_iterator(plugin_alerts.end()));
			const auto &rec = records[ri];
			print(stderr, "         {:60}  {} alert(s)", rec.test_name, alerts.size());
			for(const auto &a: alerts) { print(stderr, "  [{}]", a.header); }
			println(stderr, "");
			cache_store(cache, kismet_pcaps[i], records[ri].alerts);
			if(!kismet_trimmed[i].empty()) { unlink(kismet_trimmed[i].c_str()); }
		}
	}
	save_cache(cache, cache_file);
	return records;
}

int main(int argc, char *argv[]) {
	path data_dir;
	path pcap_file;
	path test_data_dir;
	path out_dir = "wids_out";
	string test_name;
	string observer;
	string attacker;
	bool force = false;
	for(int i = 1; i < argc; ++i) {
		string_view a = argv[i];
		auto next = [&]() -> const char * { return (i + 1 < argc) ? argv[++i] : ""; };
		if(a == "--data_dir") {
			data_dir = next();
		} else if(a == "--pcap") {
			pcap_file = next();
		} else if(a == "--test_data") {
			test_data_dir = next();
		} else if(a == "--out") {
			out_dir = next();
		} else if(a == "--test_name") {
			test_name = next();
		} else if(a == "--observer") {
			observer = next();
		} else if(a == "--attacker") {
			attacker = next();
		} else if(a == "--force") {
			force = true;
		} else {
			println(stderr, "Unknown option: {}", argv[i]);
			usage(argv[0]);
			return 1;
		}
	}
	if(data_dir.empty() && pcap_file.empty() && test_data_dir.empty()) {
		usage(argv[0]);
		return 1;
	}
	create_directories(out_dir);
	if(!test_data_dir.empty()) {
		path html = out_dir / "test_index.html";
		{
			ofstream f(html);
			f << build_test_html(test_data_dir);
		}
		println("HTML: {}", html.c_str());
		return 0;
	}
	vector<PcapRecord> records;
	if(!data_dir.empty()) {
		records = run_batch(data_dir, out_dir, force);
	} else {
		PcapRecord rec;
		rec.path = pcap_file.string();
		parse_pcap_path(pcap_file, pcap_file.parent_path(), rec.test_name, rec.observer, rec.attacker);
		if(!test_name.empty()) { rec.test_name = test_name; }
		if(!observer.empty()) { rec.observer = observer; }
		if(!attacker.empty()) { rec.attacker = attacker; }
		path cache_file = out_dir / "cache.json";
		Cache cache = force ? Cache{} : load_cache(cache_file);
		if(!force && cache_hit(cache, pcap_file)) {
			rec.alerts = cache.at(pcap_file.string()).alerts;
			const size_t before = rec.alerts.size();
			filter_protected_deauth_alerts(pcap_file, rec.alerts);
			if(rec.alerts.size() != before) { cache_store(cache, pcap_file, rec.alerts); }
			println(stderr, "[cache]  {}  {} alert(s)", rec.path, rec.alerts.size());
		} else {
			println(stderr, "[kismet] {}", rec.path);
			auto [ws, we] = attack_window(pcap_file);
			path trimmed = trim_pcap(pcap_file, ws, we);
			rec.alerts = kismet_alerts_for(trimmed.empty() ? pcap_file : trimmed);
			if(!trimmed.empty()) { unlink(trimmed.c_str()); }
			filter_protected_deauth_alerts(pcap_file, rec.alerts);
			auto plugin_alerts = run_plugins(pcap_file);
			rec.alerts.insert(rec.alerts.end(),
				std::make_move_iterator(plugin_alerts.begin()),
				std::make_move_iterator(plugin_alerts.end()));
			println(stderr, "         {} alert(s)", rec.alerts.size());
			cache_store(cache, pcap_file, rec.alerts);
		}
		save_cache(cache, cache_file);
		records.push_back(std::move(rec));
	}
	path html = out_dir / "index.html";
	path csv = out_dir / "alerts.csv";
	{
		ofstream f(html);
		f << build_html(records);
	}
	write_csv(records, csv);
	println("HTML: {}\nCSV:  {}", html.c_str(), csv.c_str());
	return 0;
}
