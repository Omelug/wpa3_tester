#pragma once
#include <tins/radiotap.h>
#include "net_parser/mac_addr.h"
#include "system/wifi_channel.h"

namespace wpa3_tester::eapol_logoff {
Tins::RadioTap get_malformed_eapol(const MacAddr &ap_mac, const MacAddr &sta_mac, const Channel &ap_channel);
void speed_observation_start(RunStatus &rs);
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats(const RunStatus &rs);
}
