#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <filesystem>
#include <fstream>
#include <string>
#include "observer/ping_wrapper.h"
using namespace std;
using namespace filesystem;
using namespace wpa3_tester::observer::ping;

namespace {
struct TempLog {
	path p;

	explicit TempLog(const string &content) {
		p = temp_directory_path() /
			("wpa3_ping_" + to_string(chrono::system_clock::now().time_since_epoch().count()) + ".log");
		ofstream f(p);
		f << content;
	}

	~TempLog() { remove(p); }
};

constexpr string_view REPLY1 = "2026-01-01T00:00:01.000000000+0100 [client_ping] [stdout] [1.0] 64 bytes from "
							   "172.16.100.1: icmp_seq=1 ttl=64 time=5.0 ms\n";
constexpr string_view REPLY2 = "2026-01-01T00:00:02.000000000+0100 [client_ping] [stdout] [2.0] 64 bytes from "
							   "172.16.100.1: icmp_seq=2 ttl=64 time=6.0 ms\n";
constexpr string_view NO_ANSWER1 =
	"2026-01-01T00:00:01.000000000+0100 [client_ping] [stdout] [1.0] no answer yet for icmp_seq=1\n";
constexpr string_view NO_ANSWER2 =
	"2026-01-01T00:00:02.000000000+0100 [client_ping] [stdout] [2.0] no answer yet for icmp_seq=2\n";
constexpr string_view NO_ANSWER3 =
	"2026-01-01T00:00:03.000000000+0100 [client_ping] [stdout] [3.0] no answer yet for icmp_seq=3\n";
constexpr string_view NO_ANSWER4 =
	"2026-01-01T00:00:04.000000000+0100 [client_ping] [stdout] [4.0] no answer yet for icmp_seq=4\n";
constexpr string_view NO_ANSWER5 =
	"2026-01-01T00:00:05.000000000+0100 [client_ping] [stdout] [5.0] no answer yet for icmp_seq=5\n";
constexpr string_view REPLY6 = "2026-01-01T00:00:06.000000000+0100 [client_ping] [stdout] [6.0] 64 bytes from "
							   "172.16.100.1: icmp_seq=6 ttl=64 time=7.0 ms\n";
}

TEST_CASE("ping_log_has_loss_plain - all replies -> empty") {
	TempLog tmp{ string(REPLY1) + string(REPLY2) };
	CHECK(ping_log_has_loss_plain(tmp.p).empty());
}

TEST_CASE("ping_log_has_loss_plain - one lost ping -> unstable") {
	TempLog tmp{ string(REPLY1) + string(NO_ANSWER2) + string(REPLY6) };
	CHECK_EQ(ping_log_has_loss_plain(tmp.p).value(), "unstable");
}

TEST_CASE("ping_log_has_loss_plain - 5 consecutive losses -> down") {
	TempLog tmp{ string(NO_ANSWER1) + string(NO_ANSWER2) + string(NO_ANSWER3) + string(NO_ANSWER4) +
		string(NO_ANSWER5) + string(REPLY6) };
	CHECK_EQ(ping_log_has_loss_plain(tmp.p).value(), "down");
}

TEST_CASE("ping_log_has_loss_plain - late reply overrides no answer yet") {
	TempLog tmp{ string(NO_ANSWER1) +
		"2026-01-01T00:00:01.100000000+0100 [client_ping] [stdout] [1.1] 64 bytes from 172.16.100.1: icmp_seq=1 ttl=64 "
		"time=1041 ms\n" +
		string(REPLY2) };
	CHECK(ping_log_has_loss_plain(tmp.p).empty());
}

TEST_CASE("ping_log_has_loss_plain - destination unreachable counts as loss") {
	TempLog tmp{ "2026-01-01T00:00:01.000000000+0100 [client_ping] [stdout] [1.0] From 172.16.100.2 icmp_seq=1 "
				 "Destination Host Unreachable\n" +
		string(REPLY2) };
	CHECK_EQ(ping_log_has_loss_plain(tmp.p).value(), "unstable");
}

TEST_CASE("ping_log_has_loss_plain - missing file -> empty") {
	CHECK(ping_log_has_loss_plain("/tmp/nonexistent_wpa3_ping_test.log").empty());
}
