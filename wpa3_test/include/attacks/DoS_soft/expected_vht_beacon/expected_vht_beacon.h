#pragma once
#include "config/RunStatus.h"
namespace wpa3_tester::expected_vht_beacon_attack {
frame_raw_t build_legacy_beacon(const frame_raw_t &src);
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
}
