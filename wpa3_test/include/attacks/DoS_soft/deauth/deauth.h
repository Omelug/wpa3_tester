#pragma once
#include "config/RunStatus.h"
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/mac_addr.h"
namespace wpa3_tester::deauth_attack {
frame_raw_t make_deauth(const MacAddr &ap_mac, const MacAddr &sta_mac);
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
}
