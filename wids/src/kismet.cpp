#include "kismet.h"
#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <nlohmann/json.hpp>
#include <optional>
#include <print>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>
#include "plugins/frame.h"

using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using json = nlohmann::json;

// free port helper
static int free_port() {
	const int s = socket(AF_INET, SOCK_STREAM, 0);
	if(s < 0) { return 0; }
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if(bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
		close(s);
		return 0;
	}
	socklen_t len = sizeof(addr);
	if(getsockname(s, reinterpret_cast<sockaddr *>(&addr), &len) < 0) {
		close(s);
		return 0;
	}
	const int port = ntohs(addr.sin_port);
	close(s);
	return port;
}

// HTTP helpers (curl via popen)
static string http_get(const int port, const char *path, const int timeout_sec = 1) {
	char cmd[512];
	snprintf(cmd,
		sizeof(cmd),
		"curl -s --max-time %d -u kismet:kismet "
		"'http://127.0.0.1:%d%s' 2>/dev/null",
		timeout_sec,
		port,
		path);
	FILE *p = popen(cmd, "r");
	if(!p) { return {}; }
	ostringstream ss;
	char buf[4096];
	while(fgets(buf, sizeof(buf), p)) { ss << buf; }
	pclose(p);
	return ss.str();
}

// POST with JSON body written to a temp file (handles any chars in body).
static string http_post(const int port, const char *path, const string &body) {
	char tmp[] = "/tmp/wids_post_XXXXXX";
	const int fd = mkstemp(tmp);
	if(fd < 0) { return {}; }
	(void)write(fd, body.c_str(), body.size());
	close(fd);
	char cmd[768];
	snprintf(cmd,
		sizeof(cmd),
		"curl -s --max-time 15 -u kismet:kismet "
		"-X POST -H 'Content-Type: application/json' "
		"-d @%s "
		"'http://127.0.0.1:%d%s' 2>/dev/null",
		tmp,
		port,
		path);
	FILE *p = popen(cmd, "r");
	string result;
	if(p) {
		char buf[4096];
		while(fgets(buf, sizeof(buf), p)) { result += buf; }
		pclose(p);
	}
	unlink(tmp);
	return result;
}

// subprocess
static pid_t start_kismet(const path &log_dir, const path &kismet_log, int http_port, int cap_port) {
	path home_dir = log_dir / "home";
	create_directories(home_dir / ".kismet");
	{
		ofstream f(home_dir / ".kismet" / "kismet_httpd.conf");
		f << "httpd_username=kismet\nhttpd_password=kismet\n";
	}
	path override_conf = log_dir / "kismet_site.conf";
	{
		ofstream f(override_conf);
		f << "httpd_port=" << http_port << "\n"
		  << "httpd_bind_address=127.0.0.1\n"
		  << "remote_capture_port=" << cap_port << "\n"
		  << "remote_capture_listen=127.0.0.1\n"
		  << "alert=ROOTUSER,0/min,0/sec\n"
		  // Process each pcap in order; Kismet's packet workers reorder EAPOL frames and can
		  // falsely trigger state-based alerts such as NONCEREUSE. Parallelism is already
		  // handled by running multiple Kismet sessions across pcaps.
		  << "kismet_packet_threads=1\n";
	}
	string override = override_conf.string();
	string home = home_dir.string();
	pid_t pid = fork();
	if(pid != 0) { return pid; }
	setpgrp();
	int log_fd = open(kismet_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if(log_fd >= 0) {
		dup2(log_fd, STDOUT_FILENO);
		dup2(log_fd, STDERR_FILENO);
		close(log_fd);
	}
	const char *argv[] = { "kismet",
		"--no-ncurses",
		"-s",
		"--homedir",
		home.c_str(),
		"--log-prefix",
		log_dir.c_str(),
		"-T",
		"kismet",
		"--override",
		override.c_str(),
		nullptr };
	execvp("kismet", const_cast<char **>(argv));
	_exit(1);
}

// readiness + kill
static bool wait_for_kismet_ready(const int port, const int timeout_sec = 30) {
	using clock = chrono::steady_clock;
	const auto deadline = clock::now() + chrono::seconds(timeout_sec);
	while(clock::now() < deadline) {
		string body = http_get(port, "/system/status.json", 2);
		if(!body.empty() && body.front() == '{') { return true; }
		this_thread::sleep_for(chrono::milliseconds(200));
	}
	return false;
}

static void kill_kismet(const pid_t pid) {
	killpg(pid, SIGTERM);
	for(int i = 0; i < 50; ++i) {
		const pid_t r = waitpid(pid, nullptr, WNOHANG);
		if(r == pid || r < 0) { return; }
		this_thread::sleep_for(chrono::milliseconds(100));
	}
	killpg(pid, SIGKILL);
	waitpid(pid, nullptr, 0);
}

// source management
// Add a pcap file as a datasource; returns the source UUID or "" on failure.
static string add_pcap_source(const int port, const path &pcap) {
	// Escape double quotes in path (unlikely but safe)
	string p = pcap.string();
	for(size_t i = 0; i < p.size(); ++i) {
		if(p[i] == '"' || p[i] == '\\') {
			p.insert(i, 1, '\\');
			++i;
		}
	}
	const string body = R"({"definition":")" + p + "\"}";
	string resp = http_post(port, "/datasource/add_source.cmd", body);
	if(resp.empty()) { return {}; }
	try {
		const auto j = json::parse(resp);
		return j.value("kismet.datasource.uuid", string{});
	} catch(...) { return {}; }
}

// Poll a specific source until its packet count stops growing.
// Field-filter body - returns only the two fields we care about, keeping response tiny.
static auto SOURCE_FIELDS = R"({"fields":[["kismet.datasource.num_packets","n"],["kismet.datasource.running","r"]]})";

static void wait_for_source_eof(const int port, const pid_t pid, const string &uuid, const int timeout_sec = 60) {
	using clock = chrono::steady_clock;
	const auto t0 = clock::now();
	const auto deadline = t0 + chrono::seconds(timeout_sec);
	const string ep = "/datasource/by-uuid/" + uuid + "/source.json";
	int64_t prev = -1;
	int stable = 0;
	int http_failures = 0;
	while(clock::now() < deadline) {
		if(waitpid(pid, nullptr, WNOHANG) == pid) { return; }
		string body = http_post(port, ep.c_str(), SOURCE_FIELDS);
		auto ms = [&] { return chrono::duration_cast<chrono::milliseconds>(clock::now() - t0).count(); };
		if(!body.empty()) {
			http_failures = 0;
			try {
				auto j = json::parse(body);
				const int64_t n = j.value("n", int64_t{ 0 });
				const bool running = (j.value("r", 1) != 0);
				println(stderr,
					"  [eof? t={}ms] n={} running={} stable={}",
					ms(),
					static_cast<long>(n),
					static_cast<int>(running),
					stable);
				if(!running) { return; }
				if(n == prev) {
					if(++stable >= 3) { return; }
				} else {
					stable = 0;
				}
				prev = n;
			} catch(...) { println(stderr, "  [eof? t={}ms] parse error: {:.80}", ms(), body); }
		} else {
			if(++http_failures >= 3) { return; }
		}
		this_thread::sleep_for(chrono::milliseconds(250));
	}
	println(stderr, "  [eof? TIMEOUT at {}ms]", chrono::duration_cast<chrono::milliseconds>(clock::now() - t0).count());
}

// SQLite helpers
static path find_db(const path &log_dir) {
	error_code ec;
	for(const auto &e: directory_iterator(log_dir, ec)) {
		if(e.path().extension() == ".kismet") { return e.path(); }
	}
	return {};
}

// Wait for the .kismet DB to appear (Kismet creates it shortly after start).
static path wait_for_db(const path &log_dir, const int timeout_sec = 30) {
	using clock = chrono::steady_clock;
	const auto deadline = clock::now() + chrono::seconds(timeout_sec);
	while(clock::now() < deadline) {
		path db = find_db(log_dir);
		if(!db.empty()) { return db; }
		this_thread::sleep_for(chrono::milliseconds(500));
	}
	return {};
}

static optional<int64_t> max_alert_rowid(const path &db_path) {
	sqlite3 *db = nullptr;
	if(sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
		if(db) { sqlite3_close(db); }
		return nullopt;
	}

	struct G {
		sqlite3 *d;

		~G() { sqlite3_close(d); }
	} g{ db };

	sqlite3_busy_timeout(db, 5000);
	sqlite3_stmt *stmt = nullptr;
	if(sqlite3_prepare_v2(db, "SELECT MAX(rowid) FROM alerts", -1, &stmt, nullptr) != SQLITE_OK) {
		(void)stmt;
		const string err = sqlite3_errmsg(db);
		if(err.find("no such table") != string::npos) { return int64_t{ 0 }; }
		return nullopt;
	}

	struct S {
		sqlite3_stmt *s;

		~S() { sqlite3_finalize(s); }
	} sg{ stmt };

	if(sqlite3_step(stmt) != SQLITE_ROW) { return nullopt; }
	if(sqlite3_column_type(stmt, 0) == SQLITE_NULL) { return int64_t{ 0 }; }
	return sqlite3_column_int64(stmt, 0);
}

static vector<Alert> read_alerts_since(const path &db_path, const int64_t after_rowid) {
	sqlite3 *db = nullptr;
	if(sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
		if(db) { sqlite3_close(db); }
		return {};
	}

	struct G {
		sqlite3 *d;

		~G() { sqlite3_close(d); }
	} g{ db };

	sqlite3_busy_timeout(db, 5000);
	sqlite3_stmt *stmt = nullptr;
	const char *sql = "SELECT ts_sec, phyname, devmac, header, CAST(json AS TEXT) FROM alerts"
					  " WHERE rowid > ?";
	if(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) { return {}; }

	struct S {
		sqlite3_stmt *s;

		~S() { sqlite3_finalize(s); }
	} sg{ stmt };

	sqlite3_bind_int64(stmt, 1, after_rowid);
	auto col = [&](const int i) -> string {
		const unsigned char *p = sqlite3_column_text(stmt, i);
		return p ? reinterpret_cast<const char *>(p) : "";
	};
	vector<Alert> alerts;
	while(sqlite3_step(stmt) == SQLITE_ROW) {
		Alert a;
		a.ts_sec = sqlite3_column_int64(stmt, 0);
		a.phyname = col(1);
		a.devmac = col(2);
		a.header = col(3);
		if(auto jraw = reinterpret_cast<const char *>(sqlite3_column_text(stmt, 4))) {
			try {
				a.text = json::parse(jraw).value("kismet.alert.text", "");
			} catch(...) {}
		}
		alerts.push_back(std::move(a));
	}
	return alerts;
}

// log dump on failure
static void dump_log(const path &log, const int tail_lines = 30) {
	ifstream f(log);
	if(!f) { return; }
	vector<string> lines;
	string line;
	while(getline(f, line)) { lines.push_back(line); }
	const int start = max(0, static_cast<int>(lines.size()) - tail_lines);
	println(stderr, "    --- kismet log (last {} lines) ---", static_cast<int>(lines.size() - start));
	for(int i = start; cmp_less(i, lines.size()); ++i) { println(stderr, "    {}", lines[i]); }
	println(stderr, "    ---");
}

// single-session worker (one Kismet instance, processes pcaps serially)
static vector<vector<Alert>> kismet_session(
	const vector<path> &pcaps, const size_t global_offset, const size_t global_total) {
	vector<vector<Alert>> results(pcaps.size());
	if(pcaps.empty()) { return results; }
	char tmpl[] = "/tmp/wids_XXXXXX";
	char *tdir = mkdtemp(tmpl);
	if(!tdir) { return results; }
	const path log_dir(tdir);
	const path kismet_log = log_dir / "kismet.log";
	const int port = free_port();
	const int cap_port = free_port();
	const pid_t pid = start_kismet(log_dir, kismet_log, port, cap_port);
	if(pid < 0) {
		remove_all(log_dir);
		return results;
	}
	if(!wait_for_kismet_ready(port)) {
		dump_log(kismet_log);
		kill_kismet(pid);
		remove_all(log_dir);
		return results;
	}
	path db = wait_for_db(log_dir);
	for(size_t i = 0; i < pcaps.size(); ++i) {
		println(stderr, "[{}/{}] {}", global_offset + i + 1, global_total, pcaps[i].c_str());
		if(db.empty()) { db = find_db(log_dir); }
		optional<int64_t> rowid_before = db.empty() ? optional<int64_t>{ int64_t{ 0 } } : max_alert_rowid(db);
		if(!db.empty() && !rowid_before) {
			// Kismet may be committing to SQLite at this instant. Retry briefly;
			// never fall back to 0, which would attribute all prior alerts in
			// this Kismet session to the current pcap.
			for(int attempt = 0; attempt < 100 && !rowid_before; ++attempt) {
				this_thread::sleep_for(chrono::milliseconds(100));
				rowid_before = max_alert_rowid(db);
			}
		}
		if(!rowid_before) {
			println(stderr, "  [warn] could not read baseline alert rowid; skipping alert attribution for this pcap");
		}
		string uuid = add_pcap_source(port, pcaps[i]);
		if(uuid.empty()) {
			println(stderr, "  failed to add source");
			continue;
		}
		wait_for_source_eof(port, pid, uuid);
		if(db.empty()) { db = find_db(log_dir); }
		if(!db.empty() && rowid_before) {
			// Kismet writes alerts asynchronously after pcap processing -
			// wait for DB rowid to be stable for 3s, with a 10s minimum.
			using clock = chrono::steady_clock;
			auto min_until = clock::now() + chrono::seconds(10);
			int64_t prev_rowid = *rowid_before;
			int64_t stable_count = 0;
			for(int t = 0; t < 60; ++t) {
				this_thread::sleep_for(chrono::seconds(1));
				const auto cur = max_alert_rowid(db);
				if(!cur) {
					stable_count = 0;
					continue;
				}
				if(*cur != prev_rowid) {
					stable_count = 0;
					prev_rowid = *cur;
				} else if(clock::now() >= min_until && ++stable_count >= 3) {
					break;
				}
			}
			results[i] = read_alerts_since(db, *rowid_before);
			if(!results[i].empty()) {
				print(stderr, "  {} alert(s):", results[i].size());
				for(const auto &a: results[i]) { print(stderr, " [{}]", a.header); }
				println(stderr, "");
			}
		}
	}
	kill_kismet(pid);
	remove_all(log_dir);
	return results;
}

vector<vector<Alert>> kismet_alerts_batch(const vector<path> &pcaps) {
	if(pcaps.empty()) { return {}; }
	// Spread work across up to 8 parallel Kismet instances.
	const int njobs = min({ static_cast<int>(pcaps.size()), 8, static_cast<int>(thread::hardware_concurrency()) });
	const size_t chunk = (pcaps.size() + njobs - 1) / njobs;
	vector<vector<vector<Alert>>> per_job(njobs);
	vector<thread> threads;
	threads.reserve(njobs);
	for(int j = 0; j < njobs; ++j) {
		size_t start = static_cast<size_t>(j) * chunk;
		const size_t end = min(start + chunk, pcaps.size());
		if(start >= pcaps.size()) { break; }
		vector sub(pcaps.begin() + static_cast<ptrdiff_t>(start), pcaps.begin() + static_cast<ptrdiff_t>(end));
		// Stagger starts so free_port() calls don't race.
		this_thread::sleep_for(chrono::milliseconds(100));
		threads.emplace_back([sub = std::move(sub), start, total = pcaps.size(), &per_job, j]() mutable {
			per_job[j] = kismet_session(sub, start, total);
		});
	}
	for(auto &t: threads) { t.join(); }
	// Reassemble in original order.
	vector<vector<Alert>> results(pcaps.size());
	for(int j = 0; j < njobs; ++j) {
		const size_t start = static_cast<size_t>(j) * chunk;
		for(size_t k = 0; k < per_job[j].size(); ++k) { results[start + k] = std::move(per_job[j][k]); }
	}
	return results;
}

vector<Alert> kismet_alerts_for(const path &pcap) {
	auto r = kismet_session({ pcap }, 0, 1);
	return r.empty() ? vector<Alert>{} : std::move(r[0]);
}

static string lower_ascii(string s) {
	for(char &c: s) { c = static_cast<char>(tolower(static_cast<unsigned char>(c))); }
	return s;
}

static optional<uint32_t> parse_deauth_code(const string &text) {
	constexpr string_view prefix = "Unknown deauthentication code ";
	auto p = text.find(prefix);
	if(p == string::npos) { return nullopt; }
	p += prefix.size();
	auto end = text.find(' ', p);
	string_view tok = string_view(text).substr(p, end == string::npos ? string::npos : end - p);
	if(tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) { tok.remove_prefix(2); }
	if(tok.empty() || tok.size() > 4) { return nullopt; }
	uint32_t value = 0;
	const auto [ptr, ec] = from_chars(tok.data(), tok.data() + tok.size(), value, 16);
	if(ec != errc{} || ptr != tok.data() + tok.size()) { return nullopt; }
	return value;
}

static bool invalid_deauth_code(const uint32_t code) {
	// Same predicate as Kismet's 802.11 dissector.
	return (code >= 25 && code <= 31) || code > 45;
}

static string alert_bssid(const Alert &a) {
	constexpr string_view marker = "from network ";
	const auto p = a.text.rfind(marker);
	if(p != string::npos && p + marker.size() + 17 <= a.text.size()) {
		return lower_ascii(a.text.substr(p + marker.size(), 17));
	}
	return lower_ascii(a.devmac);
}

void filter_protected_deauth_alerts(const path &pcap, vector<Alert> &alerts) {
	const bool has_deauth_alert =
		ranges::any_of(alerts, [](const Alert &a) { return a.header == "DEAUTHCODEINVALID"; });
	if(!has_deauth_alert) { return; }

	struct ProtectedDeauth {
		string bssid;
		uint8_t first_byte;
		uint16_t le16;
	};

	vector<ProtectedDeauth> protected_frames;
	for_each_dot11(pcap, [&](int64_t, const Dot11Frame &f) {
		if(f.fc.type() != dot11::TYPE_MGMT || f.fc.subtype() != dot11::MGMT_DEAUTH) { return; }
		if(!f.fc.is_set(dot11::FC1_PROTECTED)) { return; }
		// Order bit adds 4 bytes of HT Control between header and body.
		const size_t off = f.fc.is_set(dot11::FC1_ORDER) ? dot11::HT_CONTROL_SIZE : 0;
		if(f.body.size() < off + 2) { return; }
		const uint8_t b0 = f.body[off];
		const uint8_t b1 = f.body[off + 1];
		protected_frames.push_back({
			lower_ascii(f.addr3.to_string()),
			b0,
			static_cast<uint16_t>(b0 | (static_cast<uint16_t>(b1) << 8)),
		});
	});
	if(protected_frames.empty()) { return; }

	erase_if(alerts, [&](const Alert &a) {
		if(a.header != "DEAUTHCODEINVALID") { return false; }
		const auto code = parse_deauth_code(a.text);
		if(!code || !invalid_deauth_code(*code)) { return false; }
		const string bssid = alert_bssid(a);
		return ranges::any_of(protected_frames, [&](const ProtectedDeauth &pf) {
			return pf.bssid == bssid && (*code == pf.first_byte || *code == pf.le16);
		});
	});
}
