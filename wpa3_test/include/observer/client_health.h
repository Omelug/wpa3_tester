#pragma once
#include <string>

#include "config/RunStatus.h"

namespace wpa3_tester::observer::client_health {
void start_client_health(RunStatus &rs, const std::string &actor_name, int interval_sec,
	const std::string &target_actor, const std::string &external_target);
}
