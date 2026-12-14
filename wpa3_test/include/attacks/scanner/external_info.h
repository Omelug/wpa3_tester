#pragma once
#include "config/Actor_Config/Actor_Config_external.h"
#include "config/RunStatus.h"
#include "net_parser/mac_addr.h"

namespace wpa3_tester::external_info {
struct ApEntry {
	Actor_Config_external cfg;
	std::set<MacAddr> stations;
};

using ApInfoMap = std::map<MacAddr, ApEntry>;
using StaInfoMap = std::map<MacAddr, Actor_Config_external>;

void run_attack(RunStatus &rs);
void stats(const RunStatus &rs);
}
