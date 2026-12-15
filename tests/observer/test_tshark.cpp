#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstdlib>
#include <doctest.h>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "config/Actor_Config/Actor_Config_sim.h"
#include "config/Actor_Config/Actor_config.h"
#include "config/RunStatus.h"
#include "default.h"
#include "logger/log.h"
#include "observer/observers.h"
#include "observer/tshark_wrapper.h"
#include "system/utils.h"

using namespace std;
using namespace filesystem;
using namespace wpa3_tester;
using namespace wpa3_tester::observer::tshark;

namespace {
bool tshark_available() {
	static const bool available = system("tshark --version > /dev/null 2>&1") == 0;
	return available;
}

ActorPtr make_actor(const string &mac) {
	auto cfg = ActorPtr(make_shared<Actor_Config_sim>());
	cfg->set(SK::mac, mac);
	return cfg;
}

struct TempCsv {
	path p;
	explicit TempCsv(const string &content) {
		p = temp_directory_path() /
			("wpa3_test_csv_" + to_string(chrono::system_clock::now().time_since_epoch().count()) + ".csv");
		ofstream f(p);
		f << content;
	}
	~TempCsv() { remove(p); }
};
}

// ---- or_filter ----

TEST_CASE("or_filter - empty vector returns empty string") { CHECK_EQ(or_filter({}), ""); }

TEST_CASE("or_filter - single element wrapped in parens") {
	CHECK_EQ(or_filter({ "ether host aa:bb:cc:dd:ee:ff" }), "(ether host aa:bb:cc:dd:ee:ff)");
}

TEST_CASE("or_filter - multiple elements joined with ' or '") {
	const string result = or_filter({ "A", "B", "C" });
	CHECK_EQ(result, "(A or B or C)");
}

// ---- all_actors_mac_filter ----

TEST_CASE("all_actors_mac_filter - single actor no broadcast") {
	RunStatus rs;
	rs.actors["sta"] = make_actor("aa:bb:cc:dd:ee:ff");

	const string f = all_actors_mac_filter(rs, false);
	CHECK_EQ(f, "(wlan host aa:bb:cc:dd:ee:ff)");
}

TEST_CASE("all_actors_mac_filter - single actor with broadcast") {
	RunStatus rs;
	rs.actors["sta"] = make_actor("aa:bb:cc:dd:ee:ff");

	const string f = all_actors_mac_filter(rs, true);
	CHECK(f.contains("wlan host aa:bb:cc:dd:ee:ff"));
	CHECK(f.contains("wlan host ff:ff:ff:ff:ff:ff"));
}

TEST_CASE("all_actors_mac_filter - two actors both present") {
	RunStatus rs;
	rs.actors["sta1"] = make_actor("11:22:33:44:55:66");
	rs.actors["sta2"] = make_actor("aa:bb:cc:dd:ee:ff");

	const string f = all_actors_mac_filter(rs, false);
	CHECK(f.contains("wlan host 11:22:33:44:55:66"));
	CHECK(f.contains("wlan host aa:bb:cc:dd:ee:ff"));
	CHECK(f.contains(" or "));
}

TEST_CASE("all_actors_mac_filter - empty actors returns empty string") {
	RunStatus rs;
	CHECK_EQ(all_actors_mac_filter(rs), "");
}

// ---- masked_mac_filter_5 ----

TEST_CASE("masked_mac_filter_5 - single valid MAC produces link[] filter") {
	RunStatus rs;
	rs.actors["sta"] = make_actor("aa:bb:cc:dd:ee:ff");

	const string f = masked_mac_filter_5(rs);
	// First 5 bytes: aa bb cc dd ee -> aabbccddee
	CHECK(f.contains("0xaabbccdd"));
	CHECK(f.contains("0xee"));
	CHECK(f.contains("link[4:4]"));
	CHECK(f.contains("link[10:4]"));
}

TEST_CASE("masked_mac_filter_5 - MAC shorter than 10 hex chars is skipped") {
	RunStatus rs;
	rs.actors["sta"] = make_actor("aa:bb"); // only 4 hex chars after colon removal

	const string f = masked_mac_filter_5(rs);
	CHECK_EQ(f, "");
}

TEST_CASE("masked_mac_filter_5 - two actors joined with or") {
	RunStatus rs;
	rs.actors["sta1"] = make_actor("aa:bb:cc:dd:ee:ff");
	rs.actors["sta2"] = make_actor("11:22:33:44:55:66");

	const string f = masked_mac_filter_5(rs);
	CHECK(f.contains("0xaabbccdd"));
	CHECK(f.contains("0x11223344"));
	CHECK(f.contains(" or "));
}

// ---- times_frame_sizes_from_csv ----

TEST_CASE("times_frame_sizes_from_csv - two valid rows") {
	TempCsv tmp("104|1788004476.874694487|1602\n"
				"105|1788004476.874822189|1650\n");

	auto [times, sizes] = times_pdu_sizes_from_csv(tmp.p);

	CHECK_EQ(times.size(), 2u);
	CHECK_EQ(sizes.size(), 2u);
	CHECK_EQ(sizes[0], doctest::Approx(1602.0));
	CHECK_EQ(sizes[1], doctest::Approx(1650.0));
	CHECK_LT(times[0], times[1]);
}

TEST_CASE("times_frame_sizes_from_csv - invalid timestamp rows are skipped") {
	TempCsv tmp("1|INVALID_TIME|100\n"
				"2|2026-02-21T13:12:46.433775945+0100|200\n");

	auto [times, sizes] = times_pdu_sizes_from_csv(tmp.p);

	CHECK_EQ(sizes.size(), 1u);
	CHECK_EQ(sizes[0], doctest::Approx(200.0));
}

TEST_CASE("times_frame_sizes_from_csv - empty file returns empty vectors") {
	TempCsv tmp("");

	auto [times, sizes] = times_pdu_sizes_from_csv(tmp.p);

	CHECK(times.empty());
	CHECK(sizes.empty());
}

// ---- extract_pcap_to_csv  /  get_pcap_start_time  (require tshark) ----

TEST_CASE("extract_pcap_to_csv - produces csv with frame,time,len columns") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}

	const path pcapng = path(TEST_PCAP_DIR) / "test_tshark_minimal.pcapng";
	REQUIRE(exists(pcapng));

	const path out_dir =
		temp_directory_path() / ("wpa3_pcap_" + to_string(chrono::system_clock::now().time_since_epoch().count()));
	create_directories(out_dir);

	const string actor = "test_actor";
	copy_f(pcapng, out_dir / (actor + "_capture.pcap"));

	const path csv = extract_pcap_to_csv(actor, out_dir);
	REQUIRE(exists(csv));

	ifstream f(csv);
	string line;
	int count = 0;
	while(getline(f, line)) {
		if(line.empty()) continue;
		++count;
		CHECK(line.contains(CSV_SEP));
	}
	CHECK_GE(count, 1);

	remove_all(out_dir);
}

TEST_CASE("get_pcap_start_time - returns nonzero time for known pcap") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}

	const path pcapng = path(TEST_PCAP_DIR) / "test_tshark_minimal.pcapng";
	REQUIRE(exists(pcapng));

	const LogTimePoint tp = get_pcap_start_time(pcapng);
	CHECK_NE(tp.time_since_epoch().count(), 0);

	const time_t t = chrono::system_clock::to_time_t(tp);
	tm utc{};
	gmtime_r(&t, &utc);
	CHECK_EQ(utc.tm_year + 1900, 2026);
	CHECK_EQ(utc.tm_mon + 1, 2);
	CHECK_EQ(utc.tm_mday, 21);
}

// ---- transform_to_relative ----

TEST_CASE("transform_to_relative - converts absolute timestamps to relative") {
	using namespace chrono;

	const auto start = system_clock::now();
	const LogTimePoint start_tp = time_point_cast<nanoseconds>(start);

	vector<LogTimePoint> times;
	times.push_back(start_tp + seconds(1));
	times.push_back(start_tp + seconds(2));
	times.push_back(start_tp + milliseconds(3500));

	observer::transform_to_relative(times, start_tp);

	CHECK_EQ(duration_cast<seconds>(times[0].time_since_epoch()).count(), 1);
	CHECK_EQ(duration_cast<seconds>(times[1].time_since_epoch()).count(), 2);
	CHECK_EQ(duration_cast<milliseconds>(times[2].time_since_epoch()).count(), 3500);

	vector<LogTimePoint> empty_times;
	observer::transform_to_relative(empty_times, start_tp);
	CHECK(empty_times.empty());
}

// ---- pbac_from_pcap_ap ----

TEST_CASE("pbac_from_pcap_ap - beacon with no PBAC bit returns false") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}

	const path pcap = path(TEST_PCAP_DIR) / "beacon_test.pcapng";
	REQUIRE(exists(pcap));

	const described_bool result = pbac_from_pcap_ap(pcap, "24:ec:99:bf:b0:a1");
	REQUIRE_FALSE(result.empty());
	CHECK_EQ(result.last().value, optional(false));
	CHECK_EQ(result.last().description, "client_pcap");
}

// ---- ap_trans_disable_from_beacon_pcap ----

TEST_CASE("ap_trans_disable_from_beacon_pcap - missing pcap returns empty") {
	CHECK_EQ(ap_trans_disable_from_beacon_pcap("/nonexistent/path.pcap"), "");
}

TEST_CASE("ap_trans_disable_from_beacon_pcap - beacon without transition disable element returns empty") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}
	const path pcap = path(TEST_PCAP_DIR) / "beacon_test.pcapng";
	REQUIRE(exists(pcap));
	// beacon_test.pcapng has no Transition Disable element (IE 255 ext 35)
	CHECK_EQ(ap_trans_disable_from_beacon_pcap(pcap, "24:ec:99:bf:b0:a1"), "");
}

TEST_CASE("ap_trans_disable_from_beacon_pcap - time window before frames returns empty") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}
	const path pcap = path(TEST_PCAP_DIR) / "beacon_test.pcapng";
	REQUIRE(exists(pcap));
	// beacon_test.pcapng frame timestamp is ~2026-04-30; window ends before that
	using namespace chrono;
	constexpr TimeWindow past{ LogTimePoint(seconds(1000000000)), LogTimePoint(seconds(1000000001)) };
	CHECK_EQ(ap_trans_disable_from_beacon_pcap(pcap, {}, past), "");
}

// ---- ap_trans_disable_from_eapol_pcap ----

TEST_CASE("ap_trans_disable_from_eapol_pcap - missing pcap returns empty") {
	CHECK_EQ(ap_trans_disable_from_eapol_pcap("/nonexistent/path.pcap", "ssid", "pass"), "");
}

TEST_CASE("ap_trans_disable_from_eapol_pcap - empty password returns empty") {
	const path pcap = path(TEST_PCAP_DIR) / "eapol1.pcapng";
	CHECK_EQ(ap_trans_disable_from_eapol_pcap(pcap, "ssid", ""), "");
}

TEST_CASE("ap_trans_disable_from_eapol_pcap - empty ssid returns empty") {
	const path pcap = path(TEST_PCAP_DIR) / "eapol1.pcapng";
	CHECK_EQ(ap_trans_disable_from_eapol_pcap(pcap, "", "password"), "");
}

TEST_CASE("ap_trans_disable_from_eapol_pcap - eapol1 has only M1, no M3, returns empty") {
	if(!tshark_available()) {
		MESSAGE("tshark not found, skipping");
		return;
	}
	const path pcap = path(TEST_PCAP_DIR) / "eapol1.pcapng";
	REQUIRE(exists(pcap));
	// eapol1.pcapng contains EAPOL Message 1 only - M3 (install=1 && key_ack=1) is absent
	CHECK_EQ(ap_trans_disable_from_eapol_pcap(pcap, "test_ssid", "password123"), "");
}
