#include "attacks/components/setup_connections.h"
#include "attacks/mc_mitm/mc_mitm.h"
#include "config/RunStatus.h"
#include "interrupt.h"
#include "observer/dmesg_wrapper.h"
#include "observer/state_log_graph.h"
#include "observer/tshark_wrapper.h"
#include "system/hw_capabilities.h"
using namespace std;
using namespace filesystem;
using namespace chrono;
namespace wpa3_tester::mc_mitm {
void setup_attack(RunStatus &rs) {
	if(const auto tester_dmesg = rs.observer("tester_dmesg")) {
		tester_dmesg->start(rs);
	}
	rs.get_actor("rogue_ap")->set_mac_address(rs.get_actor("ap").get(SK::permanent_mac));
	components::client_ap_setup_t(rs);
}
void start_strict_tsharks(RunStatus &rs, const string &ap_mac, const string &client_mac) {
	const string mac_filter = "(wlan host " + ap_mac + " or wlan host " + client_mac + ")";
	observer::tshark::start_tshark(rs, "rogue_ap", mac_filter);
	observer::tshark::start_tshark(rs, "rogue_client", mac_filter);
}
void run_attack(RunStatus &rs) {
	const auto rogue_client = rs.get_actor("rogue_client");
	const auto rogue_ap = rs.get_actor("rogue_ap");
	const auto client = rs.get_actor("client");
	const auto ap = rs.get_actor("ap");
	const auto ap_ssid = rs.config().at("attack_config").at("ssid").get<string>();
	bool only_to_mitm = false;
	if(rs.config().at("attack_config").contains("only_to_mitm")) {
		only_to_mitm = rs.config().at("attack_config").at("only_to_mitm").get<bool>();
	}
	McMitm attack(rogue_client, rogue_ap, client, ap, rs.run_folder(), only_to_mitm);
	rogue_client->set_iface_up();
	rogue_ap->set_iface_up();
	//needed for check GotMitm if not disconnected -> no EAPOL
	rs.get_observer("sta_ap_iperf3").start(rs);
	const int pre_wait = rs.config().at("attack_config").at("sleep_before_sec");
	interruptible_sleep(seconds(pre_wait));
	rs.process_manager.write_log_all(ATTACK_START_tag);
	attack.run(rs, rs.config().at("attack_config").at("attack_time").get<int>());
	rs.process_manager.write_log_all(ATTACK_STOP_tag);
}
void stats(const RunStatus &rs) {
	vector<unique_ptr<GraphElements>> elements;
	rs.log_events(elements, { DISCONNECT, CONNECT, TESTER_TAGS });
	const string mac_str = rs.get_actor("client").get(SK::mac);
	const path state_log = rs.run_folder() / "observer" / "client_state" / (mac_str + "_state.log");
	const path out_log = rs.run_folder() / "observer" / "client_state" / "rogue_client.png";
	observer::state_log_graph::create_state_log_graph(state_log, out_log);
	vector<unique_ptr<GraphElements>> elements_ap = clone_elements(elements);
	observer::tshark::pcap_events(rs,
		elements_ap,
		{
			{ "rogue_ap", "wlan.fc.type_subtype == 0x0d", "Action", "blue" },
			{ "rogue_ap", "wlan.fc.type_subtype == 0x0004 || wlan.fc.type_subtype == 0x0005", "PROBE", "cyan" },
			{ "rogue_ap", "wlan.fc.type_subtype == 0x000b", "AUTH", "orange" },
			{ "rogue_ap", "wlan.fc.type_subtype == 0x0000 || wlan.fc.type_subtype == 0x0001", "ASSOC", "green" },
			{ "rogue_ap", "wlan_rsna_eapol.keydes.key_info.keyack == 1 && wlan_rsna_eapol.keydes.key_info.keymic == 0", "EAPOL 1", "dark-green" },
			{ "rogue_ap", "wlan_rsna_eapol.keydes.key_info.keyack == 0 && wlan_rsna_eapol.keydes.key_info.keymic == 1 && wlan_rsna_eapol.keydes.key_info.secure == 0", "EAPOL 2", "green" },
			{ "rogue_ap", "wlan_rsna_eapol.keydes.key_info.keyack == 1 && wlan_rsna_eapol.keydes.key_info.keymic == 1", "EAPOL 3", "dark-red" },
			{ "rogue_ap", "wlan_rsna_eapol.keydes.key_info.keyack == 0 && wlan_rsna_eapol.keydes.key_info.keymic == 1 && wlan_rsna_eapol.keydes.key_info.secure == 1", "EAPOL 4", "red" },
			{ "rogue_ap", "eap", "EAP", "magenta" },
		});
	observer::tshark::tshark_graph(rs, "rogue_ap", elements_ap);
	vector<unique_ptr<GraphElements>> elements_client = clone_elements(elements);
	observer::tshark::pcap_events(rs,
		elements_client,
		{
			{ "rogue_client", "wlan.fc.type_subtype == 0x0d", "Action", "blue" },
			{ "rogue_client", "wlan.fc.type_subtype == 0x0004 || wlan.fc.type_subtype == 0x0005", "PROBE", "cyan" },
			{ "rogue_client", "wlan.fc.type_subtype == 0x000b", "AUTH", "orange" },
			{ "rogue_client", "wlan.fc.type_subtype == 0x0000 || wlan.fc.type_subtype == 0x0001", "ASSOC", "green" },
			{ "rogue_client", "wlan_rsna_eapol.keydes.key_info.keyack == 1 && wlan_rsna_eapol.keydes.key_info.keymic == 0", "EAPOL 1", "dark-green" },
			{ "rogue_client", "wlan_rsna_eapol.keydes.key_info.keyack == 0 && wlan_rsna_eapol.keydes.key_info.keymic == 1 && wlan_rsna_eapol.keydes.key_info.secure == 0", "EAPOL 2", "green" },
			{ "rogue_client", "wlan_rsna_eapol.keydes.key_info.keyack == 1 && wlan_rsna_eapol.keydes.key_info.keymic == 1", "EAPOL 3", "dark-red" },
			{ "rogue_client", "wlan_rsna_eapol.keydes.key_info.keyack == 0 && wlan_rsna_eapol.keydes.key_info.keymic == 1 && wlan_rsna_eapol.keydes.key_info.secure == 1", "EAPOL 4", "red" },
			{ "rogue_client", "eap", "EAP", "magenta" },
		});
	observer::tshark::tshark_graph(rs, "rogue_client", elements_client);
	const auto oc = observer::dmesg::grep_log(rs, "over-current");
	if(!oc.empty()) {
		log(LogLevel::ERROR,
			"USB over-current detected ({} events) - timestamps are kernel uptime, not wall-clock:",
			oc.size());
		for(const auto &line: oc) log(LogLevel::ERROR, "  {}", line);
	}
}
}
