#pragma once
#include "config/RunStatus.h"
namespace wpa3_tester::program {
// for start and throw error s if called with invalid  actor
// apply_wifi=false defers the AP config apply, so it can be done once for several actors
void start(RunStatus &rs, const std::string &actor_name, bool apply_wifi = true);
}