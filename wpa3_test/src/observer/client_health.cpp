#include "observer/client_health.h"

#include <filesystem>
#include <string>
#include <vector>

#include "config/RunStatus.h"
#include "observer/observers.h"

namespace wpa3_tester::observer::client_health {
using namespace std;
using namespace filesystem;

// Periodically dump everything that can explain why a STA lost its connection.
// This intentionally does not generate traffic (except a single ping per interval),
// so it can be combined with an otherwise idle client.
void start_client_health(RunStatus &rs, const string &actor_name, const int interval_sec,
	const string &target_actor, const string &external_target) {
	const auto actor = rs.get_actor(actor_name);
	const string iface = actor.get(SK::iface);

	string target_ip;
	if(!target_actor.empty()) {
		target_ip = rs.get_actor(target_actor)[SK::ip_addr].value_or("");
	}

	const path obs_folder = get_observer_folder(rs, "client_health");

	string script =
		"while true; do "
		"echo \"=== $(date +%s.%N) ===\"; "
		"echo '--- wpa_cli status ---'; wpa_cli -i " + iface + " status 2>&1; "
		"echo '--- iw link ---'; iw dev " + iface + " link 2>&1; "
		"echo '--- iw station dump ---'; iw dev " + iface + " station dump 2>&1; "
		"echo '--- ip -s link ---'; ip -s link show " + iface + " 2>&1; "
		"echo '--- /proc/net/wireless ---'; cat /proc/net/wireless 2>&1; ";

	if(!target_ip.empty()) {
		script += "echo '--- ping " + target_ip + " ---'; ping -n -c 1 -W 1 " + target_ip + " 2>&1; ";
	}
	if(!external_target.empty()) {
		script += "echo '--- ping " + external_target + " ---'; ping -n -c 1 -W 1 " + external_target + " 2>&1; ";
	}
	script += "sleep " + to_string(interval_sec) + "; done";

	vector<string> cmd;
	add_nets_header(rs, cmd, actor_name);
	cmd.insert(cmd.end(), { "sh", "-c", script });

	rs.process_manager.run(actor_name + "_client_health", cmd, {}, obs_folder);
}
}
