#pragma once
#include "config/RunStatus.h"
namespace wpa3_tester::components {
void setup_AP(RunStatus &rs, const std::string &ap_actor_name, bool apply_wifi = true);
// start "ap" plus all secondary "ap_<>" actors (ap_5GHZ, ap_2_4GHZ, ...)
void setup_APs(RunStatus &rs);
void stop_AP(RunStatus &rs, const std::string &actor_name);
void setup_STA(RunStatus &rs, const std::string &actor_name);
void client_ap_setup(RunStatus &rs, bool check_way_eapol);
inline void client_ap_setup_t(RunStatus &rs) { client_ap_setup(rs, true); }
void setup_rogue_ap(RunStatus &rs, const std::optional<std::string> &fake_actor = "ap");
void client_ap_attacker_setup_enterprise(RunStatus &rs);
}
