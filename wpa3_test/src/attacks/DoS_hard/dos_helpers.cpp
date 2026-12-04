#include "attacks/DoS_hard/dos_helpers.h"
#include <logger/error_log.h>

#include "ex_program/external_actors/ExternalConn.h"
#include "net_parser/radiotap_defs.h"

#include "logger/log.h"

using namespace std;
using namespace Tins;

namespace wpa3_tester::dos_helpers {
// TODO make alternative external WB
vector<HWAddress<6>> get_connected_stas(RunStatus &rs) {
	const ActorPtr ap = rs.get_actor("ap");
	vector<HWAddress<6>> result;

	const string ap_mac = ap.get(SK::mac);
	const string out = ap->conn->exec("iw dev | awk '/Interface/{iface=$2} /type AP/{print iface}' | "
									  "while read i; do iw dev \"$i\" info | grep -qi '" +
		ap_mac +
		"' && echo \"$i\" && break; done | "
		"xargs -r -I{} iw dev {} station dump 2>/dev/null");

	istringstream ss(out);
	string line;
	while(getline(ss, line)) {
		if(!line.starts_with("Station")) continue;
		istringstream ls(line);
		string token;
		string mac_str;
		ls >> token >> mac_str; // "Station" "<mac>"
		result.emplace_back(mac_str);
	}
	log(LogLevel::INFO, " Found {} connected STAs", result.size());
	return result;
}

bool check_fcs_present(const frame_raw_t &frame) {
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	const auto field_off = radiotap::field_offset(frame, rt_len, radiotap::FLAGS);
	return field_off && (frame[*field_off] & radiotap::F_FCS);
}
}
