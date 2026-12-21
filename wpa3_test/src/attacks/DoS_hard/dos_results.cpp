#include "attacks/DoS_hard/dos_results.h"
#include <cmath>
#include <filesystem>
#include <fstream>
#include <sstream>
#include "default.h"
#include "logger/log.h"
#include "logger/log_util.h"
#include "observer/tshark_wrapper.h"
#include "system/hw_capabilities.h"

namespace wpa3_tester::dos_results {
using namespace std;
using namespace std::filesystem;

TimeWindow result_window(const RunStatus &rs) { //TODO move to TimeWindow new cpp file
	const path combined = rs.combined_log();
	const auto attack_start = get_tag_time(combined, ATTACK_START_tag);
	const auto attack_stop = get_tag_time(combined, ATTACK_STOP_tag);
	const bool has_attack_window = attack_start.time_since_epoch().count() != 0 &&
		attack_stop.time_since_epoch().count() != 0 && attack_stop >= attack_start;
	if(has_attack_window) { return { attack_start, attack_stop }; }
	const auto run_start = get_tag_time(combined, START_tag);
	const auto run_end = get_tag_time(combined, END_tag);
	return { run_start, run_end };
}

// return the number of first-attempt AP Authentication response frames captured in the attacker pcap inside the window
// return -1 when the pcap/AP actor/tshark is unavailable
int count_pcap_auth_responses(const RunStatus &rs, const TimeWindow &window) {
	const path pcap = rs.run_folder() / "observer" / "tshark" / "attacker_capture.pcap";
	if(!exists(pcap)) { return -1; }
	const auto ap_actor = rs.actor("ap");
	if(!ap_actor) { return -1; }
	const string ap_mac = ap_actor->get(SK::mac);
	if(ap_mac.empty()) { return -1; }
	string filter = "wlan.fc.type_subtype == 11 && wlan.sa == " + ap_mac + " && !wlan.fc.retry";
	if(window.has_start()) { filter += " && frame.time_epoch >= " + observer::tshark::epoch_str(window.start_tp); }
	if(window.has_end()) { filter += " && frame.time_epoch <= " + observer::tshark::epoch_str(window.end_tp); }
	const string out = hw_capabilities::run_cmd_output(
		{ "tshark", "-r", pcap.string(), "-Y", filter, "-T", "fields", "-e", "frame.number" });
	int count = 0;
	istringstream stream(out);
	for(string line; getline(stream, line);) {
		if(line.find_first_not_of(" \t\r\n") != string::npos) { ++count; }
	}
	return count;
}

void add_ack_fail_stats(const RunStatus &rs) {
	nlohmann::json result = nlohmann::json::object();
	const path result_path = rs.run_folder() / RESULT_NAME;
	if(exists(result_path)) { result = rs.load_result(); }

	const TimeWindow window = result_window(rs);
	int ack_fail_count = 0;
	int log_auth_events = 0;
	const path ap_log = rs.run_folder() / "logger" / "ap.log";
	if(exists(ap_log)) {
		ifstream f(ap_log);
		for(string line; getline(f, line);) {
			const auto tp = log_time_to_epoch_ns(line);
			if(tp.time_since_epoch().count() == 0 || !window.contains(tp)) { continue; }
			if(line.find("did not acknowledge authentication response") != string::npos) { ++ack_fail_count; }
			if(line.find("start SAE authentication (RX commit") != string::npos ||
				line.find("SAE authentication (RX confirm") != string::npos) {
				++log_auth_events;
			}
		}
	}
	int auth_responses = log_auth_events;
	string source = "ap_log";
	if(const int pcap_responses = count_pcap_auth_responses(rs, window); pcap_responses > 0) {
		auth_responses = pcap_responses;
		source = "attacker_pcap";
	}
	double share = auth_responses > 0 ? static_cast<double>(ack_fail_count) / static_cast<double>(auth_responses) : 0.0;
	share = round(share * 10000.0) / 10000.0;

	result["ack_fail_count"] = ack_fail_count;
	result["ack_fail_auth_responses"] = auth_responses;
	result["ack_fail_share"] = share;
	result["ack_fail_share_source"] = source;
	rs.save_result(result);
}
}
