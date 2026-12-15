#include "logger/error_log.h"
#include "system/hw_capabilities.h"
#include "system/netlink_helper.h"
#include "attacks/mc_mitm/MonitorSocket.h"
#include "net_parser/dot11/data.h"
using namespace std;
namespace wpa3_tester {
bool check_injection_runtime(const string &iface) {
	hw_capabilities::set_iface_down(iface, nullopt);
	hw_capabilities::set_wifi_type(iface, NL80211_IFTYPE_MONITOR, nullopt);
	if(const auto res = netlink_helper::wait_for_wifi_iftype(iface, nullopt, NL80211_IFTYPE_MONITOR); !res)
		throw req_err("Injection wait_for_wifi_iftype failed");
	hw_capabilities::set_iface_up(iface, nullopt);
	if(const auto res = netlink_helper::wait_for_link_flags(iface, nullopt, true); !res)
		throw req_err("Injection wait_for_link_flags failed");
	try {
		const MonitorSocket sender(iface, nullopt);
		const auto frame = dot11::make_data_frame({}, {}, {}, 0);
		sender.send(frame, Channel{});
		return true;
	} catch(const run_err &) { return false; }
}
}