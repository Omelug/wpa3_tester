#pragma once
#include <functional>
#include <map>
#include <string>
#include "attacks/DoS_hard/PMK_gobbler/pmk_gobbler.h"
#include "attacks/DoS_hard/SAE_DoS_wrapper/sae_dos_wrapper.h"
#include "attacks/DoS_hard/ath_masker/ath_masker_test.h"
#include "attacks/DoS_hard/cookie_guzzler/cookie_guzzler.h"
#include "attacks/DoS_hard/cookie_guzzler/test_sae_commit_monitor/test_sae_commit_monitor.h"
#include "attacks/DoS_hard/double_decker/double_decker.h"
#include "attacks/DoS_hard/dragondrain/dragondrain.h"
#include "attacks/DoS_hard/no_connect/bad_token/bad_token.h"
#include "attacks/DoS_hard/no_connect/ghost_attack/ghost_attack.h"
#include "attacks/DoS_hard/no_connect/peer_deceiver/peer_deceiver.h"
#include "attacks/DoS_hard/memory_omnivore/memory_omnivore.h"
#include "attacks/DoS_hard/vendor_specific/vendor_specific.h"
#include "attacks/DoS_soft/bl0ck/bl0ck.h"
#include "attacks/DoS_soft/bl0ck/test_monitor_bl0ck/test_sae_commit_monitor.h"
#include "attacks/DoS_soft/channel_switch/channel_switch.h"
#include "attacks/DoS_soft/deauth/deauth.h"
#include "attacks/DoS_soft/expected_vht_beacon/expected_vht_beacon.h"
#include "attacks/DoS_soft/malformed_eapol1/malformed_eapol1.h"
#include "attacks/DoS_soft/sa_query_dos/sa_query_dos.h"
#include "attacks/components/setup_connections.h"
#include "attacks/downgrade/owe_trans.h"
#include "attacks/downgrade/wpa3_downgrade_filler.h"
#include "attacks/enterprise/invalid_curve.h"
#include "attacks/enterprise/invalid_curve_dragonslayer.h"
#include "attacks/enterprise/reflection_attack.h"
#include "attacks/mc_mitm/amsdu/amsdu_attack.h"
#include "attacks/mc_mitm/mc_mitm_attack.h"
#include "attacks/two_iface/active_test.h"
#include "attacks/two_iface/injection_test.h"
#include "config/RunStatus.h"
#include "mc_mitm/ssid_confusion/ssid_confusion_attack.h"
#include "scanner/ap_info.h"
#include "scanner/external_info.h"
#include "scanner/iface_info.h"
#include "scanner/sta_info.h"
namespace wpa3_tester::attack_module_maps {
/* map of attacker_module->attack setup function*/
inline std::map<std::string, std::function<void(RunStatus &)>> setup_map = {
	{ "ap_info", ap_info::setup_attack },
	{ "channel_switch", CSA_attack::setup_chs_attack },
	{ "bl0ck", bl0ck_attack::setup_attack },
	{ "deauth", deauth_attack::setup_attack },
	{ "malformed_eapol1", eapol_logoff::setup_attack },
	{ "sa_query_dos", sa_query_dos::setup_attack },
	{ "expected_vht_beacon", expected_vht_beacon_attack::setup_attack },
	{ "cookie_guzzler", components::client_ap_setup_t },
	{ "pmk_gobbler", components::client_ap_setup_t },
	{ "memory_omnivore", components::client_ap_setup_t },
	{ "vendor_specific", vendor_specific::setup_attack },
	{ "double_decker", components::client_ap_setup_t },
	{ "bad_token", bad_token::setup_attack },
	{ "ghost_attack", ghost_attack::setup_attack },
	{ "peer_deceiver", peer_deceiver::setup_attack },
	{ "reflection_attack", reflection::setup_attack },
	{ "invalid_curve", invalid_curve::setup_attack },
	{ "invalid_curve_dragonslayer", invalid_curve_dragonslayer::setup_attack },
	{ "dragondrain", dragondrain::setup_attack },
	{ "dragondrain", dragondrain::setup_attack },
	{ "mc_mitm", mc_mitm::setup_attack },
	{ "ssid_confusion", ssid_confusion::setup_attack },
	{ "amsdu", amsdu::setup_attack },
	{ "ath_masker_test", ath_masker_test::setup_attack },
	{ "sae_dos_wrapper", sae_dos_wrapper::setup_attack },
	{ "owe_trans", owe_trans::setup_attack },
	{ "wpa3_trans_downgrade", wpa3_trans_downgrade::setup_attack },
	{ "sta_info", sta_info::setup_attack },
};
/* map of attacker_module->attack run function*/
inline std::map<std::string, std::function<void(RunStatus &)>> run_map = {
	// --------------- scans/ sanity checks
	{ "iface_info", iface_info::run_attack },
	{ "ap_info", ap_info::run_attack },
	{ "sta_info", sta_info::run_attack },
	{ "external_info", external_info::run_attack },
	// --------------- actually attacks
	{ "channel_switch", CSA_attack::run_attack },
	{ "bl0ck", bl0ck_attack::run_bl0ck_attack },
	{ "bl0ck_monitor_test", test_monitor_bl0ck::run_attack },
	{ "sae_commit_monitor_test", test_sae_commit_monitor::run_attack },
	{ "deauth", deauth_attack::run_attack },
	{ "malformed_eapol1", eapol_logoff::run_attack },
	{ "sa_query_dos", sa_query_dos::run_attack },
	{ "expected_vht_beacon", expected_vht_beacon_attack::run_attack },
	{ "cookie_guzzler", cookie_guzzler::run_attack },
	{ "pmk_gobbler", pmk_gobbler::run_attack },
	{ "memory_omnivore", memory_omnivore::run_attack },
	{ "vendor_specific", vendor_specific::run_attack },
	{ "double_decker", double_decker::run_attack },
	{ "bad_token", bad_token::run_attack },
	{ "ghost_attack", ghost_attack::run_attack },
	{ "peer_deceiver", peer_deceiver::run_attack },
	{ "reflection_attack", reflection::run_attack },
	{ "invalid_curve", invalid_curve::run_attack },
	{ "invalid_curve_dragonslayer", invalid_curve_dragonslayer::run_attack },
	{ "dragondrain", dragondrain::run_attack },
	{ "mc_mitm", mc_mitm::run_attack },
	{ "ssid_confusion", ssid_confusion::run_attack },
	{ "amsdu", amsdu::run_attack },
	{ "ath_masker_test", ath_masker_test::run_attack },
	{ "sae_dos_wrapper", sae_dos_wrapper::run_attack },
	{ "active_test", active_test::run_attack },
	{ "injection_test", injection_test::run_attack },
	{ "owe_trans", owe_trans::run_attack },
	{ "wpa3_trans_downgrade", wpa3_trans_downgrade::run_attack },
};
/* map of attacker_module->stats run function*/
inline std::map<std::string, std::function<void(const RunStatus &)>> stats_map = {
	{ "channel_switch", CSA_attack::stats_attack },
	{ "deauth", deauth_attack::stats_attack },
	{ "bl0ck", bl0ck_attack::stats_bl0ck_attack },
	{ "bl0ck_monitor_test", test_monitor_bl0ck::stats_attack },
	{ "sae_commit_monitor_test", test_sae_commit_monitor::stats_attack },
	{ "malformed_eapol1", eapol_logoff::stats },
	{ "sa_query_dos", sa_query_dos::stats_attack },
	{ "expected_vht_beacon", expected_vht_beacon_attack::stats_attack },
	{ "cookie_guzzler", cookie_guzzler::stats_attack },
	{ "pmk_gobbler", pmk_gobbler::stats_attack },
	{ "memory_omnivore", memory_omnivore::stats_attack },
	{ "vendor_specific", vendor_specific::stats_attack },
	{ "double_decker", double_decker::stats_attack },
	{ "bad_token", bad_token::stats_attack },
	{ "ghost_attack", ghost_attack::stats_attack },
	{ "peer_deceiver", peer_deceiver::stats_attack },
	//{"reflection_attack", reflection::stats}
	//{"invalid_curve", invalid_curve::run_attack}
	{ "dragondrain", dragondrain::stats_attack },
	{ "mc_mitm", mc_mitm::stats },
	{ "ssid_confusion", ssid_confusion::stats_attack },
	{ "amsdu", amsdu::stats_attack },
	{ "ath_masker_test", ath_masker_test::stats },
	{ "sae_dos_wrapper", sae_dos_wrapper::stats_attack },
	{ "owe_trans", owe_trans::stats_attack },
	{ "wpa3_trans_downgrade", wpa3_trans_downgrade::stats_attack },
	{ "iface_info", iface_info::stats_attack },
	{ "external_info", external_info::stats },
	{ "ap_info", ap_info::stats_attack },
};
}
