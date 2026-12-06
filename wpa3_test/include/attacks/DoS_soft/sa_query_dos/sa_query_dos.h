#pragma once
#include "config/RunStatus.h"
namespace wpa3_tester::sa_query_dos {
void setup_attack(RunStatus &rs);
void run_attack(RunStatus &rs);
void stats_attack(const RunStatus &rs);
}
