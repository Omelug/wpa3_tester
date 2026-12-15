#pragma once
#include "config/RunStatus.h"
#include "net_parser/mac_addr.h"
#include "system/wifi_channel.h"

namespace wpa3_tester::eapol_logoff {
frame_raw_t get_malformed_eapol(const MacAddr &ap_mac, const MacAddr &sta_mac);
void speed_observation_start(RunStatus &rs);
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats(const RunStatus &rs);
}
