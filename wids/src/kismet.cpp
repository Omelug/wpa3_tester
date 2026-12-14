#include "kismet.h"
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <nlohmann/json.hpp>
#include <csignal>
#include <sqlite3.h>
#include <print>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>
namespace fs = std::filesystem;
using json   = nlohmann::json;
// free port helper
static int free_port() {
	const int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = 0;
    (void)bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    socklen_t len = sizeof(addr);
    (void)getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len);
	const int port = ntohs(addr.sin_port);
    close(s);
    return port;
}
// HTTP helpers (curl via popen)
static std::string http_get(const int port, const char* path, const int timeout_sec = 1){
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
        "curl -s --max-time %d -u kismet:kismet "
        "'http://127.0.0.1:%d%s' 2>/dev/null",
        timeout_sec, port, path);
    FILE* p = popen(cmd, "r");
    if (!p) return {};
    std::ostringstream ss;
    char buf[4096];
    while (fgets(buf, sizeof(buf), p)) ss << buf;
    pclose(p);
    return ss.str();
}
// POST with JSON body written to a temp file (handles any chars in body).
static std::string http_post(const int port, const char* path, const std::string& body){
    char tmp[] = "/tmp/wids_post_XXXXXX";
	const int fd = mkstemp(tmp);
    if (fd < 0) return {};
    (void)write(fd, body.c_str(), body.size());
    close(fd);
    char cmd[768];
    snprintf(cmd, sizeof(cmd),
        "curl -s --max-time 15 -u kismet:kismet "
        "-X POST -H 'Content-Type: application/json' "
        "-d @%s "
        "'http://127.0.0.1:%d%s' 2>/dev/null",
        tmp, port, path);
    FILE* p = popen(cmd, "r");
    std::string result;
    if (p) {
        char buf[4096];
        while (fgets(buf, sizeof(buf), p)) result += buf;
        pclose(p);
    }
    unlink(tmp);
    return result;
}
// subprocess
static pid_t start_kismet(const fs::path& log_dir,
                           const fs::path& kismet_log,
                           int             http_port,
                           int             cap_port){
    fs::path home_dir = log_dir / "home";
    fs::create_directories(home_dir / ".kismet");
    { std::ofstream f(home_dir / ".kismet" / "kismet_httpd.conf");
      f << "httpd_username=kismet\nhttpd_password=kismet\n"; }
    fs::path override_conf = log_dir / "kismet_site.conf";
    { std::ofstream f(override_conf);
      f << "httpd_port=" << http_port << "\n"
        << "httpd_bind_address=127.0.0.1\n"
        << "remote_capture_port=" << cap_port << "\n"
        << "remote_capture_listen=127.0.0.1\n"
        << "alert=ROOTUSER,0/min,0/sec\n"; }
    std::string override = override_conf.string();
    std::string home     = home_dir.string();
    pid_t pid = fork();
    if (pid != 0) return pid;
    setpgrp();
    int log_fd = open(kismet_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (log_fd >= 0) {
        dup2(log_fd, STDOUT_FILENO);
        dup2(log_fd, STDERR_FILENO);
        close(log_fd);
    }
    const char* argv[] = {
        "kismet", "--no-ncurses", "-s",
        "--homedir",    home.c_str(),
        "--log-prefix", log_dir.c_str(),
        "-T",           "kismet",
        "--override",   override.c_str(),
        nullptr
    };
    execvp("kismet", const_cast<char**>(argv));
    _exit(1);
}
// readiness + kill
static bool wait_for_kismet_ready(const int port, const int timeout_sec = 30){
    using clock = std::chrono::steady_clock;
	const auto deadline = clock::now() + std::chrono::seconds(timeout_sec);
    while (clock::now() < deadline) {
        std::string body = http_get(port, "/system/status.json", 2);
        if (!body.empty() && body.front() == '{') return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return false;
}
static void kill_kismet(const pid_t pid)
{
    killpg(pid, SIGTERM);
    for (int i = 0; i < 50; ++i) {
		const pid_t r = waitpid(pid, nullptr, WNOHANG);
        if (r == pid || r < 0) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    killpg(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
}
// source management
// Add a pcap file as a datasource; returns the source UUID or "" on failure.
static std::string add_pcap_source(const int port, const fs::path& pcap)
{
    // Escape double quotes in path (unlikely but safe)
    std::string p = pcap.string();
    for (std::size_t i = 0; i < p.size(); ++i)
        if (p[i] == '"' || p[i] == '\\') { p.insert(i, 1, '\\'); ++i; }
    const std::string body = R"({"definition":")" + p + "\"}";
    std::string resp = http_post(port, "/datasource/add_source.cmd", body);
    if (resp.empty()) return {};
    try {
		const auto j = json::parse(resp);
        return j.value("kismet.datasource.uuid", std::string{});
    } catch (...) { return {}; }
}
// Poll a specific source until its packet count stops growing.
// Field-filter body - returns only the two fields we care about, keeping response tiny.
static const char* SOURCE_FIELDS =
    R"({"fields":[["kismet.datasource.num_packets","n"],["kismet.datasource.running","r"]]})";
static void wait_for_source_eof(const int port, const pid_t pid,
                                 const std::string& uuid, const int timeout_sec = 60)
{
    using clock = std::chrono::steady_clock;
	const auto t0       = clock::now();
	const auto deadline = t0 + std::chrono::seconds(timeout_sec);
	const std::string ep = "/datasource/by-uuid/" + uuid + "/source.json";
    int64_t prev   = -1;
    int     stable = 0;
    int     http_failures = 0;
    while (clock::now() < deadline) {
        if (waitpid(pid, nullptr, WNOHANG) == pid) return;
        std::string body = http_post(port, ep.c_str(), SOURCE_FIELDS);
        auto ms = [&]{ return std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count(); };
        if (!body.empty()) {
            http_failures = 0;
            try {
                auto j       = json::parse(body);
				const int64_t n    = j.value("n", int64_t{0});
				const bool running = (j.value("r", 1) != 0);
                std::println(stderr, "  [eof? t={}ms] n={} running={} stable={}",
                        ms(), static_cast<long>(n), static_cast<int>(running), stable);
                if (!running) {
                    return;
                }
                if (n == prev) {
                    if (++stable >= 3) {
                        return;
                    }
                } else {
                    stable = 0;
                }
                prev = n;
            } catch (...) {
                std::println(stderr, "  [eof? t={}ms] parse error: {:.80}",
                        ms(), body);
            }
        } else {
            if (++http_failures >= 3) return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    std::println(stderr, "  [eof? TIMEOUT at {}ms]",
            std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count());
}
// SQLite helpers
static fs::path find_db(const fs::path& log_dir)
{
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(log_dir, ec))
        if (e.path().extension() == ".kismet")
            return e.path();
    return {};
}
// Wait for the .kismet DB to appear (Kismet creates it shortly after start).
static fs::path wait_for_db(const fs::path& log_dir, const int timeout_sec = 30)
{
    using clock = std::chrono::steady_clock;
	const auto deadline = clock::now() + std::chrono::seconds(timeout_sec);
    while (clock::now() < deadline) {
        fs::path db = find_db(log_dir);
        if (!db.empty()) return db;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    return {};
}
static int64_t max_alert_rowid(const fs::path& db_path)
{
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
        return 0;
    struct G { sqlite3* d; ~G() { sqlite3_close(d); } } g{db};
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT MAX(rowid) FROM alerts", -1, &stmt, nullptr) != SQLITE_OK)
        return 0;
    struct S { sqlite3_stmt* s; ~S() { sqlite3_finalize(s); } } sg{stmt};
    if (sqlite3_step(stmt) == SQLITE_ROW)
        return sqlite3_column_int64(stmt, 0);
    return 0;
}
static std::vector<Alert> read_alerts_since(const fs::path& db_path, const int64_t after_rowid)
{
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK)
        return {};
    struct G { sqlite3* d; ~G() { sqlite3_close(d); } } g{db};
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT ts_sec, phyname, devmac, header, CAST(json AS TEXT) FROM alerts"
        " WHERE rowid > ?";
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return {};
    struct S { sqlite3_stmt* s; ~S() { sqlite3_finalize(s); } } sg{stmt};
    sqlite3_bind_int64(stmt, 1, after_rowid);
    auto col = [&](const int i) -> std::string {
        const unsigned char* p = sqlite3_column_text(stmt, i);
        return p ? reinterpret_cast<const char*>(p) : "";
    };
    std::vector<Alert> alerts;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        Alert a;
        a.ts_sec  = sqlite3_column_int64(stmt, 0);
        a.phyname = col(1);
        a.devmac  = col(2);
        a.header  = col(3);
		if (auto jraw = reinterpret_cast<const char *>(sqlite3_column_text(stmt, 4))) {
            try { a.text = json::parse(jraw).value("kismet.alert.text", ""); }
            catch (...) {}
        }
        alerts.push_back(std::move(a));
    }
    return alerts;
}
// log dump on failure
static void dump_log(const fs::path& log, const int tail_lines = 30)
{
    std::ifstream f(log);
    if (!f) return;
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(f, line)) lines.push_back(line);
	const int start = std::max(0, static_cast<int>(lines.size()) - tail_lines);
    std::println(stderr, "    --- kismet log (last {} lines) ---",
            static_cast<int>(lines.size() - start));
    for (int i = start; std::cmp_less(i ,lines.size()); ++i)
        std::println(stderr, "    {}", lines[i]);
    std::println(stderr, "    ---");
}
// single-session worker (one Kismet instance, processes pcaps serially)
static std::vector<std::vector<Alert>>
kismet_session(const std::vector<fs::path>& pcaps, const std::size_t global_offset, const std::size_t global_total)
{
    std::vector<std::vector<Alert>> results(pcaps.size());
    if (pcaps.empty()) return results;
    char tmpl[] = "/tmp/wids_XXXXXX";
    char* tdir  = mkdtemp(tmpl);
    if (!tdir) return results;
	const fs::path log_dir(tdir);
	const fs::path kismet_log = log_dir / "kismet.log";
	const int port     = free_port();
	const int cap_port = free_port();
	const pid_t pid    = start_kismet(log_dir, kismet_log, port, cap_port);
    if (pid < 0) { fs::remove_all(log_dir); return results; }
    if (!wait_for_kismet_ready(port)) {
        dump_log(kismet_log);
        kill_kismet(pid);
        fs::remove_all(log_dir);
        return results;
    }
    fs::path db = wait_for_db(log_dir);
    for (std::size_t i = 0; i < pcaps.size(); ++i) {
        std::println(stderr, "[{}/{}] {}",
                global_offset + i + 1, global_total, pcaps[i].c_str());
        if (db.empty()) db = find_db(log_dir);
		const int64_t rowid_before = db.empty() ? 0 : max_alert_rowid(db);
        std::string uuid = add_pcap_source(port, pcaps[i]);
        if (uuid.empty()) {
            std::println(stderr, "  failed to add source");
            continue;
        }
        wait_for_source_eof(port, pid, uuid);
        if (db.empty()) db = find_db(log_dir);
        if (!db.empty()) {
            // Kismet writes alerts asynchronously after pcap processing -
            // wait for DB rowid to be stable for 3s, with a 10s minimum.
            using clock = std::chrono::steady_clock;
            auto min_until = clock::now() + std::chrono::seconds(10);
            int64_t prev_rowid = rowid_before;
            int64_t stable_count = 0;
            for (int t = 0; t < 60; ++t) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
				const int64_t cur = max_alert_rowid(db);
                if (cur != prev_rowid) { stable_count = 0; prev_rowid = cur; }
                else if (clock::now() >= min_until && ++stable_count >= 3) break;
            }
            results[i] = read_alerts_since(db, rowid_before);
            if (!results[i].empty()) {
                std::print(stderr, "  {} alert(s):", results[i].size());
                for (const auto& a : results[i]) std::print(stderr, " [{}]", a.header);
                std::println(stderr, "");
            }
        }
    }
    kill_kismet(pid);
    fs::remove_all(log_dir);
    return results;
}
// public
std::vector<std::vector<Alert>>
kismet_alerts_batch(const std::vector<fs::path>& pcaps)
{
    if (pcaps.empty()) return {};
    // Spread work across up to 8 parallel Kismet instances.
	const int njobs = std::min({ static_cast<int>(pcaps.size()), 8,
                          static_cast<int>(std::thread::hardware_concurrency()) });
	const std::size_t chunk = (pcaps.size() + njobs - 1) / njobs;
    std::vector<std::vector<std::vector<Alert>>> per_job(njobs);
    std::vector<std::thread> threads;
    threads.reserve(njobs);
    for (int j = 0; j < njobs; ++j) {
        std::size_t start = static_cast<std::size_t>(j) * chunk;
		const std::size_t end   = std::min(start + chunk, pcaps.size());
        if (start >= pcaps.size()) break;
        std::vector sub(pcaps.begin() + static_cast<std::ptrdiff_t>(start), pcaps.begin() + static_cast<std::ptrdiff_t>(end));
        // Stagger starts so free_port() calls don't race.
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        threads.emplace_back([sub = std::move(sub), start, total = pcaps.size(),
                               &per_job, j]() mutable {
            per_job[j] = kismet_session(sub, start, total);
        });
    }
    for (auto& t : threads) t.join();
    // Reassemble in original order.
    std::vector<std::vector<Alert>> results(pcaps.size());
    for (int j = 0; j < njobs; ++j) {
		const std::size_t start = static_cast<std::size_t>(j) * chunk;
        for (std::size_t k = 0; k < per_job[j].size(); ++k)
            results[start + k] = std::move(per_job[j][k]);
    }
    return results;
}
std::vector<Alert> kismet_alerts_for(const fs::path& pcap)
{
    auto r = kismet_session({pcap}, 0, 1);
    return r.empty() ? std::vector<Alert>{} : std::move(r[0]);
}
