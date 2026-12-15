#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <csignal>
#include <doctest.h>
#include <fstream>
#include <iterator>
#include <optional>
#include <sstream>
#include <sys/types.h>
#include <thread>
#include <unistd.h>
#include "interrupt.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "system/ProcessManager.h"

using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace chrono_literals;

namespace {
bool wait_log_contains(const path &log_path, const string &needle, const chrono::milliseconds timeout = chrono::milliseconds(2000)) {
	const auto deadline = chrono::steady_clock::now() + timeout;
	while(chrono::steady_clock::now() < deadline) {
		ifstream f(log_path);
		const string content{ istreambuf_iterator<char>(f), istreambuf_iterator<char>{} };
		if(content.find(needle) != string::npos) return true;
		this_thread::sleep_for(10ms);
	}
	return false;
}

template <class Pred>
bool wait_until(Pred &&pred, const chrono::milliseconds timeout = 2000ms) {
	const auto deadline = chrono::steady_clock::now() + timeout;
	while(chrono::steady_clock::now() < deadline) {
		if(pred()) return true;
		this_thread::sleep_for(10ms);
	}
	return pred();
}

struct ProcInfo {
	char state = 0;
	long pgrp = 0;
};

optional<ProcInfo> read_proc_info(const pid_t pid) {
	ifstream f("/proc/" + to_string(pid) + "/stat");
	string line;
	if(!getline(f, line)) return nullopt;
	const auto comm_end = line.rfind(')');
	if(comm_end == string::npos || comm_end + 1 >= line.size()) return nullopt;
	istringstream ss(line.substr(comm_end + 1));
	ProcInfo info;
	long ppid = 0;
	if(!(ss >> info.state >> ppid >> info.pgrp)) return nullopt;
	return info;
}

bool pid_is_live(const pid_t pid) {
	const auto info = read_proc_info(pid);
	if(!info) return false;
	return info->state != 'Z' && info->state != 'X' && info->state != 'x';
}

bool pid_is_in_pgrp(const pid_t pid, const pid_t pgid) {
	const auto info = read_proc_info(pid);
	return info.has_value() && info->pgrp == pgid;
}

bool proc_comm_is(const pid_t pid, const string &comm) {
	ifstream f("/proc/" + to_string(pid) + "/comm");
	string line;
	if(!getline(f, line)) return false;
	return line == comm;
}

pid_t wait_for_pid_file(const path &pid_file, const chrono::milliseconds timeout = 2000ms) {
	const auto read_pid = [&]() -> pid_t {
		ifstream f(pid_file);
		long pid = -1;
		if(f >> pid && pid > 0) return static_cast<pid_t>(pid);
		return -1;
	};
	if(wait_until([&] { return read_pid() > 0; }, timeout)) return read_pid();
	return -1;
}

void kill_if_alive(const pid_t pid) {
	if(pid > 0 && pid_is_live(pid)) (void)::kill(pid, SIGKILL);
}

}

TEST_CASE("ProcessManager run and stop simple process") {
	{
		ProcessManager pm;
		vector<string> cmd = { "sleep", "150" };
		const auto test_dir = temp_directory_path() / "pm_test_stop_all";
		create_directories(test_dir);
		pm.init_logging(test_dir);

		pm.run("test_proc", cmd);
		CHECK(pm.process_exists("test_proc"));
		this_thread::sleep_for(50ms);
		CHECK(pm.process_exists("test_proc"));

		pm.stop("test_proc");
		CHECK(!pm.process_exists("test_proc"));
	}
	CHECK(true);
}

TEST_CASE("ProcessManager - stop_all handles multiple processes") {

	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_stop_all";
	create_directories(test_dir);

	pm.init_logging(test_dir);

	vector<string> sleep_cmd1 = { "sleep", "300" };
	vector<string> sleep_cmd2 = { "sleep", "300" };
	vector<string> sleep_cmd3 = { "sleep", "300" };

	pm.run("test_proc1", sleep_cmd1);
	pm.run("test_proc2", sleep_cmd2);
	pm.run("test_proc3", sleep_cmd3);

	CHECK_EQ(pm.processes_size(), 3);
	CHECK(pm.process_exists("test_proc1"));
	CHECK(pm.process_exists("test_proc2"));
	CHECK(pm.process_exists("test_proc3"));

	this_thread::sleep_for(chrono::milliseconds(50));
	pm.stop_all();

	CHECK_EQ(pm.processes_size(), 0);

	log(LogLevel::INFO, "stop_all test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop_all handles empty process list") {
	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_empty";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	CHECK_NOTHROW(pm.stop_all());
	CHECK_EQ(pm.processes_size(), 0);

	log(LogLevel::INFO, "stop_all empty test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop individual process") {
	const auto test_dir = temp_directory_path() / "pm_test_stop_one";
	ProcessManager pm;
	create_directories(test_dir);
	pm.init_logging(test_dir);

	vector<string> sleep_cmd1 = { "sleep", "300" };
	vector<string> sleep_cmd2 = { "sleep", "300" };

	pm.run("proc1", sleep_cmd1);
	pm.run("proc2", sleep_cmd2);

	CHECK_EQ(pm.processes_size(), 2);

	this_thread::sleep_for(20ms);
	pm.stop("proc1");

	CHECK_EQ(pm.processes_size(), 1);
	CHECK(!pm.process_exists("proc1"));
	CHECK(pm.process_exists("proc2"));

	pm.stop_all();
	CHECK_EQ(pm.processes_size(), 0);

	log(LogLevel::INFO, "stop individual process test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop nonexistent process") {
	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_nonexistent";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	CHECK_NOTHROW(pm.stop("nonexistent_process"));

	log(LogLevel::INFO, "stop nonexistent process test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - process logging") {
	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_logging";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	vector<string> echo_cmd = { "echo", "test output" };
	pm.run("echo_test", echo_cmd);

	const auto log_file = pm.log_base_dir / "echo_test.log";
	const auto combined_log = pm.log_base_dir / "combined.log";
	CHECK(wait_log_contains(log_file, "test output"));
	CHECK(exists(log_file));
	CHECK(exists(combined_log));

	pm.stop_all();
	log(LogLevel::INFO, "process logging test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - wait_for with timeout") {
	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_wait_timeout";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("Pattern found in history") {
		vector<string> echo_cmd = { "bash", "-c", "echo 'test pattern'; sleep 15" };
		pm.run("echo_test", echo_cmd);
		//pm.allow_history("echo_test");
		CHECK(wait_log_contains(pm.log_base_dir / "echo_test.log", "test pattern"));

		CHECK_NOTHROW(pm.wait_for("echo_test", "test pattern", 5s));
		pm.stop("echo_test");
	}

	SUBCASE("Pattern found within timeout") {
		vector<string> echo_cmd = { "bash", "-c", "sleep 0.5; echo 'test pattern'; " };
		pm.run("echo_test", echo_cmd);
		this_thread::sleep_for(50ms);
		CHECK_NOTHROW(pm.wait_for("echo_test", "test pattern", 5s));
		pm.stop("echo_test");
	}

	SUBCASE("Pattern found - 2 processes") {
		vector<string> echo_cmd = { "bash", "-c", "sleep 0.5; echo 'test1 pattern'; " };
		vector<string> echo_cmd2 = { "bash", "-c", "echo 'test2 pattern'; " };
		pm.run("echo_test", echo_cmd);
		pm.run("echo_test2", echo_cmd2);
		this_thread::sleep_for(50ms);
		CHECK_NOTHROW(pm.wait_for("echo_test", "test1 pattern", 5s));
		CHECK_NOTHROW(pm.wait_for("echo_test2", "test2 pattern", 5s));
		pm.stop("echo_test");
	}

	SUBCASE("Timeout waiting for pattern") {
		vector<string> sleep_cmd = { "sleep", "10" };
		pm.run("sleep_test", sleep_cmd);

		pm.allow_history("sleep_test");

		CHECK_THROWS_AS(pm.wait_for("sleep_test", "never_appears", 500ms), timeout_err);
		pm.stop("sleep_test");
	}

	SUBCASE("Custom short timeout") {
		vector<string> sleep_cmd = { "sleep", "10" };
		pm.run("short_timeout", sleep_cmd);

		pm.allow_history("short_timeout");

		auto start = chrono::steady_clock::now();
		CHECK_THROWS_AS(pm.wait_for("short_timeout", "not_found", 1s), timeout_err);
		auto duration = chrono::steady_clock::now() - start;

		CHECK_GE(duration, 1s);
		CHECK_LT(duration, 2s);

		pm.stop("short_timeout");
	}

	pm.stop_all();
	log(LogLevel::INFO, "wait_for timeout test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - on_stop callback") {
	ProcessManager pm;

	const auto test_dir = temp_directory_path() / "pm_test_on_stop";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	vector<string> sleep_cmd = { "sleep", "300" };
	pm.run("test_proc", sleep_cmd);

	bool callback_called = false;
	pm.after_stop("test_proc", [&callback_called]() { callback_called = true; });

	this_thread::sleep_for(20ms);
	pm.stop("test_proc");

	CHECK(callback_called);

	log(LogLevel::INFO, "on_stop callback test completed successfully");
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - write_log_all") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_write_log_all";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("writes to combined log") {
		pm.write_log_all("marker_combined");
		ifstream f(pm.log_base_dir / "combined.log");
		const string content{ istreambuf_iterator(f), {} };
		CHECK(content.contains("marker_combined"));
	}

	SUBCASE("writes to process log when process exists") {
		pm.run_dummy("proc_a");
		pm.write_log_all("marker_proc");
		{
			ifstream f(pm.log_base_dir / "combined.log");
			const string content{ istreambuf_iterator(f), {} };
			CHECK(content.contains("marker_proc"));
		}
		{
			ifstream f(pm.log_base_dir / "proc_a.log");
			const string content{ istreambuf_iterator(f), {} };
			CHECK(content.contains("marker_proc"));
		}
	}

	remove_all(test_dir);
}

TEST_CASE("ProcessManager - get_pid") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_get_pid";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("non-existent process throws") { CHECK_THROWS_AS(pm.get_pid("ghost"), setup_err); }
	SUBCASE("dummy process (null proc) throws") {
		pm.run_dummy("dummy");
		CHECK_THROWS_AS(pm.get_pid("dummy"), setup_err);
	}
	SUBCASE("real process returns positive pid") {
		pm.run("sleeper", { "sleep", "30" });
		CHECK_GT(pm.get_pid("sleeper"), 0);
		pm.stop("sleeper");
	}

	remove_all(test_dir);
}

TEST_CASE("ProcessManager - ignore_history") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_ignore_history";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("non-existent process throws") { CHECK_THROWS_AS(pm.ignore_history("ghost"), setup_err); }
	SUBCASE("existing process does not throw") {
		pm.run_dummy("proc");
		CHECK_NOTHROW(pm.ignore_history("proc"));
	}
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - wait_for returns false on Ctrl+C") {
	g_interrupted.store(false);

	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_ctrlc";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	pm.run("sleeper", { "sleep", "60" });
	pm.allow_history("sleeper");

	// set flag after 150 ms - simulates Ctrl+C
	thread interrupter([] {
		this_thread::sleep_for(150ms);
		g_interrupted.store(true);
	});

	const auto start = chrono::steady_clock::now();
	const bool result = pm.wait_for("sleeper", "never_matches", 30s, false);
	const auto elapsed = chrono::steady_clock::now() - start;

	interrupter.join();
	g_interrupted.store(false); // reset global for subsequent tests

	CHECK_FALSE(result);
	CHECK_LT(elapsed, 500ms); // not waiting 30s

	pm.stop_all();
	remove_all(test_dir);
}

/* FIXME can it be handled  (probably not)
 *TEST_CASE("ProcessManager - run throws run_err on start failure"){
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_run_fail";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	CHECK_THROWS_AS(pm.run("fail_proc", {"fail_proc"}), run_err);
	CHECK_FALSE(pm.process_exists("fail_proc"));

	remove_all(test_dir);
}
*/

TEST_CASE("ProcessManager - drain thread natural exit path") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_drain_natural";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("silent exit: poll() returns broken_pipe, no output, naturally_exited set") {
		// No stdout/stderr -> pure EPOLLHUP -> reproc returns broken_pipe -> if(ec) branch
		pm.run("silent", { "sleep", "0" });
		this_thread::sleep_for(400ms);
		// stop() must not deadlock or throw even though process is already gone
		CHECK_NOTHROW(pm.stop("silent"));
		CHECK_FALSE(pm.process_exists("silent"));
	}

	SUBCASE("output captured by first flush before poll() error") {
		// process writes stdout + stderr then exits; first flush (lines 52-58) drains buffered data
		pm.run("outputter", { "bash", "-c", "echo stdout_marker; echo stderr_marker >&2" });
		pm.allow_history("outputter");
		this_thread::sleep_for(400ms);

		ifstream f(pm.log_base_dir / "outputter.log");
		const string content(istreambuf_iterator<char>(f), istreambuf_iterator<char>{});
		CHECK(content.contains("stdout_marker"));
		CHECK(content.contains("stderr_marker"));

		pm.stop("outputter");
	}

	remove_all(test_dir);
}

TEST_CASE("ProcessManager - discard_history") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_discard_history";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	SUBCASE("non-existent process throws") { CHECK_THROWS_AS(pm.discard_history("ghost"), setup_err); }
	SUBCASE("existing process does not throw") {
		pm.run_dummy("proc");
		CHECK_NOTHROW(pm.discard_history("proc"));
	}
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop returns without full grace when process exits on SIGTERM") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_stop_fast_term";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	pm.run("sleeper", { "sleep", "30" });
	REQUIRE_GT(pm.get_pid("sleeper"), 0);
	const pid_t pid = static_cast<pid_t>(pm.get_pid("sleeper"));

	const auto start = chrono::steady_clock::now();
	pm.stop("sleeper");
	const auto elapsed = chrono::steady_clock::now() - start;

	CHECK_FALSE(pm.process_exists("sleeper"));
	CHECK_LT(elapsed, 450ms);
	CHECK(wait_until([&] { return !pid_is_live(pid); }, 500ms));
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop waits for process group, not only leader") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_stop_group";
	create_directories(test_dir);
	pm.init_logging(test_dir);
	const auto child_pid_file = test_dir / "child.pid";

	pm.run("group_proc", { "bash", "-c", "sleep 30 & echo $! > \"$1\"; wait", "_", child_pid_file.string() });
	const pid_t leader = static_cast<pid_t>(pm.get_pid("group_proc"));
	const pid_t child = wait_for_pid_file(child_pid_file);
	REQUIRE_GT(leader, 0);
	REQUIRE_GT(child, 0);
	REQUIRE(pid_is_in_pgrp(child, leader));

	const auto start = chrono::steady_clock::now();
	pm.stop("group_proc");
	const auto elapsed = chrono::steady_clock::now() - start;

	CHECK_LT(elapsed, 450ms);
	const bool group_dead = wait_until([&] { return !pid_is_live(leader) && !pid_is_live(child); }, 500ms);
	kill_if_alive(child);
	CHECK(group_dead);
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop waits for descendant after leader exits and escalates to SIGKILL") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_stop_stubborn";
	create_directories(test_dir);
	pm.init_logging(test_dir);
	const auto child_pid_file = test_dir / "child.pid";

	// leader exits on SIGTERM, descendant ignores SIGTERM/SIGHUP and keeps running
	pm.run("stubborn", { "bash", "-c",
		"trap 'exit 0' TERM; bash -c 'trap \"\" TERM HUP INT; exec sleep 30' & echo $! > \"$1\"; "
		"while true; do sleep 0.05; done",
		"_", child_pid_file.string() });
	const pid_t leader = static_cast<pid_t>(pm.get_pid("stubborn"));
	const pid_t child = wait_for_pid_file(child_pid_file);
	REQUIRE_GT(leader, 0);
	REQUIRE_GT(child, 0);
	REQUIRE(wait_until([&] { return pid_is_live(child) && proc_comm_is(child, "sleep"); }));
	REQUIRE(pid_is_in_pgrp(child, leader));

	const auto start = chrono::steady_clock::now();
	pm.stop("stubborn");
	const auto elapsed = chrono::steady_clock::now() - start;

	const bool descendant_dead = wait_until([&] { return !pid_is_live(child); }, 1000ms);
	kill_if_alive(child);
	CHECK_GE(elapsed, 450ms);
	CHECK_LT(elapsed, 1500ms);
	CHECK(descendant_dead);
	CHECK_FALSE(pm.process_exists("stubborn"));
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop only terminates its own process group") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_stop_isolation";
	create_directories(test_dir);
	pm.init_logging(test_dir);
	const auto child_a_file = test_dir / "child_a.pid";
	const auto child_b_file = test_dir / "child_b.pid";

	pm.run("proc_a", { "bash", "-c", "sleep 30 & echo $! > \"$1\"; wait", "_", child_a_file.string() });
	pm.run("proc_b", { "bash", "-c", "sleep 30 & echo $! > \"$1\"; wait", "_", child_b_file.string() });
	const pid_t leader_a = static_cast<pid_t>(pm.get_pid("proc_a"));
	const pid_t leader_b = static_cast<pid_t>(pm.get_pid("proc_b"));
	const pid_t child_a = wait_for_pid_file(child_a_file);
	const pid_t child_b = wait_for_pid_file(child_b_file);
	REQUIRE_GT(child_a, 0);
	REQUIRE_GT(child_b, 0);
	REQUIRE(pid_is_in_pgrp(child_a, leader_a));
	REQUIRE(pid_is_in_pgrp(child_b, leader_b));

	pm.stop("proc_a");

	const bool a_dead = wait_until([&] { return !pid_is_live(leader_a) && !pid_is_live(child_a); }, 500ms);
	const bool b_alive = pid_is_live(leader_b) && pid_is_live(child_b);
	CHECK(a_dead);
	CHECK(b_alive);
	CHECK(pm.process_exists("proc_b"));

	pm.stop("proc_b");
	kill_if_alive(child_a);
	kill_if_alive(child_b);
	remove_all(test_dir);
}

TEST_CASE("ProcessManager - stop is noexcept even when g_interrupted is set") {
	ProcessManager pm;
	const auto test_dir = temp_directory_path() / "pm_test_stop_interrupted";
	create_directories(test_dir);
	pm.init_logging(test_dir);

	pm.run("sleeper", { "sleep", "30" });
	const pid_t pid = static_cast<pid_t>(pm.get_pid("sleeper"));
	g_interrupted.store(true);
	const auto start = chrono::steady_clock::now();
	pm.stop("sleeper");
	const auto elapsed = chrono::steady_clock::now() - start;
	g_interrupted.store(false);

	CHECK_FALSE(pm.process_exists("sleeper"));
	CHECK_LT(elapsed, 450ms);
	CHECK(wait_until([&] { return !pid_is_live(pid); }, 500ms));
	remove_all(test_dir);
}
