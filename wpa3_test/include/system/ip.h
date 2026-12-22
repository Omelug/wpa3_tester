#pragma once
#include "config/RunStatus.h"

namespace wpa3_tester::ip {
void set_ip(RunStatus &rs, const std::string &actor_name);
void set_default_route(RunStatus &rs, const std::string &actor_name, const std::string &gateway);
void dhcp(RunStatus &rs, const std::string &actor_name);
std::string resolve_host(const std::string &hostname);
std::string get_ip(const std::string &iface);
bool ping(const std::string &ip, int timeout_sec = 1);
void setup_nat(const std::string &iface, const std::string &internet_iface,
	const std::optional<std::string> &netns = std::nullopt);
void setup_router_nat(const std::string &test_ip, const std::string &router_ip, const std::string &router_iface,
	const std::string &internet_iface);
}
