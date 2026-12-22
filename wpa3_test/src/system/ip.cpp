#include "system/ip.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <memory>
#include <netdb.h>
#include <sys/socket.h>
#include "ex_program/external_actors/ExternalConn.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "observer/observers.h"
#include "system/hw_capabilities.h"

namespace wpa3_tester::ip {
using namespace std;

void set_ip(RunStatus &rs, const string &actor_name) {
	const auto ip_addr = rs.config().at("actors").at(actor_name).at("ip_addr").get<string>();
	const auto actor = rs.get_actor(actor_name);
	if(actor->conn != nullptr) {
		rs.get_actor(actor_name)->conn->set_ip(actor.get(SK::iface), ip_addr);
	} else {
		vector<string> command = {};
		observer::add_nets_header(rs, command, actor_name);
		command.insert(command.end(), { "ip", "addr", "replace", ip_addr + "/24", "dev", actor.get(SK::iface) });
		hw_capabilities::run_cmd(command);
	}
}

void set_default_route(RunStatus &rs, const string &actor_name, const string &gateway) {
	vector<string> command = {};
	observer::add_nets_header(rs, command, actor_name);
	command.insert(command.end(), { "ip", "route", "replace", "default", "via", gateway });
	hw_capabilities::run_cmd(command);
}

void dhcp(RunStatus &rs, const string &actor_name) {
	const auto iface = rs.get_actor(actor_name).get(SK::iface);
	vector<string> command;
	observer::add_nets_header(rs, command, actor_name);
	command.insert(command.end(), { "dhclient", iface });
	hw_capabilities::run_cmd(command);
}

string resolve_host(const string &hostname) {
	addrinfo hints{}, *raw;
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if(getaddrinfo(hostname.c_str(), nullptr, &hints, &raw) != 0) { throw run_err("Cannot resolve: " + hostname); }
	const unique_ptr<addrinfo, decltype(&freeaddrinfo)> res(raw, freeaddrinfo);
	char ip[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in *>(res->ai_addr)->sin_addr, ip, sizeof(ip));
	return ip;
}

string get_ip(const string &iface) {
	ifaddrs *raw = nullptr;
	if(getifaddrs(&raw) == -1) { throw run_err("Failed to get interface addresses"); }
	const unique_ptr<ifaddrs, decltype(&freeifaddrs)> ifaddr(raw, freeifaddrs);
	for(const ifaddrs *ifa = ifaddr.get(); ifa != nullptr; ifa = ifa->ifa_next) {
		if(!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) { continue; }
		if(string_view(ifa->ifa_name) != iface) { continue; }
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(ifa->ifa_addr)->sin_addr, ip, sizeof(ip));
		return ip;
	}
	throw run_err("No IP address found for interface: " + iface);
}

bool ping(const string &ip, const int timeout_sec) { //TODO move to ip_wrapper
	return hw_capabilities::run_cmd({ "ping", "-c", "1", "-n", "-W", to_string(timeout_sec), ip }, nullopt) == 0;
}

// derive a stable /30 subnet for a netns: 10.200.<N*4>.0/30
static string veth_host_ip(const string &ns) {
	uint8_t n = 0;
	for(const char c: ns) { n = static_cast<uint8_t>((n * 31u + static_cast<unsigned>(c)) % 60u); }
	return "10.200." + to_string(n * 4) + ".1";
}

static string veth_ns_ip(const string &ns) {
	uint8_t n = 0;
	for(char c: ns) { n = static_cast<uint8_t>((n * 31u + static_cast<unsigned>(c)) % 60u); }
	return "10.200." + to_string(n * 4) + ".2";
}

void setup_nat(const string &iface, const string &internet_iface, const optional<string> &netns) {
	hw_capabilities::run_cmd({ "sysctl", "-w", "net.ipv4.ip_forward=1" }, nullopt, RunPrint::NO_PRINT);
	if(hw_capabilities::run_cmd(
		   { "iptables", "-t", "nat", "-C", "POSTROUTING", "-o", internet_iface, "-j", "MASQUERADE" },
		   nullopt,
		   RunPrint::NO_PRINT) != 0) {
		hw_capabilities::run_cmd(
			{ "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", internet_iface, "-j", "MASQUERADE" },
			nullopt,
			RunPrint::NO_PRINT);
	}
	if(!netns) {
		if(hw_capabilities::run_cmd({ "iptables", "-C", "FORWARD", "-i", iface, "-o", internet_iface, "-j", "ACCEPT" },
			   nullopt,
			   RunPrint::NO_PRINT) != 0) {
			hw_capabilities::run_cmd({ "iptables", "-A", "FORWARD", "-i", iface, "-o", internet_iface, "-j", "ACCEPT" },
				nullopt,
				RunPrint::NO_PRINT);
		}
		log(LogLevel::INFO, "NAT: {} -> {}", iface, internet_iface);
		return;
	}
	// AP is in a netns - bridge via veth pair so traffic can reach host internet
	const string &ns = *netns;
	const string vh = "v_" + ns.substr(0, 7) + "_h";
	const string vn = "v_" + ns.substr(0, 7) + "_n";
	const string h_ip = veth_host_ip(ns);
	const string n_ip = veth_ns_ip(ns);
	if(hw_capabilities::run_cmd({ "ip", "link", "show", vh }, nullopt, RunPrint::NO_PRINT) != 0) {
		hw_capabilities::run_cmd(
			{ "ip", "link", "add", vh, "type", "veth", "peer", "name", vn }, nullopt, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "link", "set", vn, "netns", ns }, nullopt, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "addr", "add", h_ip + "/30", "dev", vh }, nullopt, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "link", "set", vh, "up" }, nullopt, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "addr", "add", n_ip + "/30", "dev", vn }, ns, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "link", "set", vn, "up" }, ns, RunPrint::NO_PRINT);
		hw_capabilities::run_cmd({ "ip", "route", "replace", "default", "via", h_ip }, ns, RunPrint::NO_PRINT);
	}
	if(hw_capabilities::run_cmd({ "iptables", "-C", "FORWARD", "-i", vh, "-o", internet_iface, "-j", "ACCEPT" },
		   nullopt,
		   RunPrint::NO_PRINT) != 0) {
		hw_capabilities::run_cmd({ "iptables", "-A", "FORWARD", "-i", vh, "-o", internet_iface, "-j", "ACCEPT" },
			nullopt,
			RunPrint::NO_PRINT);
	}
	log(LogLevel::INFO, "NAT via veth: {} ({} -> {}) -> {}", ns, vn, vh, internet_iface);
}

void setup_router_nat(
	const string &test_ip, const string &router_ip, const string &router_iface, const string &internet_iface) {
	const auto dot = test_ip.rfind('.');
	if(dot == string::npos) { throw run_err("Invalid test IPv4 address: " + test_ip); }
	const string subnet = test_ip.substr(0, dot) + ".0/24";
	hw_capabilities::run_cmd({ "sysctl", "-w", "net.ipv4.ip_forward=1" }, nullopt, RunPrint::NO_PRINT);
	hw_capabilities::run_cmd(
		{ "ip", "route", "replace", subnet, "via", router_ip, "dev", router_iface }, nullopt, RunPrint::NO_PRINT);
	auto ensure_rule = [](const vector<string> &check, const vector<string> &add) {
		if(hw_capabilities::run_cmd(check, nullopt, RunPrint::NO_PRINT) != 0) {
			hw_capabilities::run_cmd(add, nullopt, RunPrint::NO_PRINT);
		}
	};
	ensure_rule(
		{ "iptables", "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-o", internet_iface, "-j", "MASQUERADE" },
		{ "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", internet_iface, "-j", "MASQUERADE" });
	ensure_rule({ "iptables", "-C", "FORWARD", "-i", router_iface, "-o", internet_iface, "-s", subnet, "-j", "ACCEPT" },
		{ "iptables", "-A", "FORWARD", "-i", router_iface, "-o", internet_iface, "-s", subnet, "-j", "ACCEPT" });
	ensure_rule({ "iptables",
					"-C",
					"FORWARD",
					"-i",
					internet_iface,
					"-o",
					router_iface,
					"-d",
					subnet,
					"-m",
					"conntrack",
					"--ctstate",
					"RELATED,ESTABLISHED",
					"-j",
					"ACCEPT" },
		{ "iptables",
			"-A",
			"FORWARD",
			"-i",
			internet_iface,
			"-o",
			router_iface,
			"-d",
			subnet,
			"-m",
			"conntrack",
			"--ctstate",
			"RELATED,ESTABLISHED",
			"-j",
			"ACCEPT" });
	log(LogLevel::INFO, "NAT: {} via {} ({}) -> {}", subnet, router_ip, router_iface, internet_iface);
}
}
