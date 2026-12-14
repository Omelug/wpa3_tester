#pragma once
#include <tins/tins.h>
#include "config/RunStatus.h"
#include "net_parser/mac_addr.h"

namespace wpa3_tester::deauth_attack {

Tins::RadioTap make_deauth(const MacAddr &ap_mac, const MacAddr &sta_mac);
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);

}
