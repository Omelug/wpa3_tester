#pragma once
#include "config/RunStatus.h"

namespace wpa3_tester::ghost_attack {
// race-condition inject
// fake AP AssocResp (STATUS_INVALID_AKMP) before the real AP responds -> STA aborts.
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
}
