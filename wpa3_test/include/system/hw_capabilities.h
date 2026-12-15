#pragma once
#include <functional>
#include <linux/nl80211.h>
#include <netlink/netlink.h>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>
#include "../net_parser/dot11/dot11_defs.h"
#include "attacks/mc_mitm/MonitorSocket.h"
#include "config/RunStatus.h"
#include "injection_result.h"
#include "logger/log.h"
#include "net_parser/mac_addr.h"
namespace wpa3_tester {
class MonitorSocket;
// Reference frame addresses + DS flags used to build injection test frames
struct Dot11Ref {
	MacAddr addr1, addr2, addr3{};
	bool from_ds = false, to_ds = false;
};
struct ProbeCapture {
	std::vector<std::vector<uint8_t>> rx_probes;
	std::vector<std::vector<uint8_t>> tx_acks;
};
enum class InterfaceType {
	Unknown,
	Loopback,
	Wifi,
	Ethernet,
	DockerBridge,
	VirtualVeth,
	VPN,
	WifiVirtualMon,
	WifiVirtualAP,
	WifiVirtualHwsim
};
struct InterfaceInfo {
	std::string name;
	std::string radio; // phyX
	InterfaceType type;
};
#include "system/wifi_channel.h"
inline std::string iface_to_string(const InterfaceType type) {
	switch(type) {
	case InterfaceType::Loopback: return "loopback";
	case InterfaceType::Wifi: return "wifi";
	case InterfaceType::Ethernet: return "ethernet";
	case InterfaceType::DockerBridge: return "docker/bridge";
	case InterfaceType::VirtualVeth: return "veth";
	case InterfaceType::VPN: return "vpn";
	case InterfaceType::WifiVirtualMon: return "wifi-virtual-mon";
	default: return "unknown";
	}
}
struct NlCaps {
	bool ap = false;
	bool sta = false;
	bool monitor = false;
	bool active_monitor = false;
	bool injection = false;
	bool band24 = false;
	bool band5 = false;
	bool band6 = false;
	bool wpa2_psk = false; // heuristic
	bool wpa3_sae = false;
	bool owe = false;
	bool _80211n = false;  // 802.11n  (HT)
	bool _80211ac = false; // 802.11ac (VHT)
	bool _80211ax = false; // 802.11ax
	bool netns_change = false;
	bool beacon_prot = false; // NL80211_EXT_FEATURE_BEACON_PROTECTION
	bool pbac = false;		  // NL80211_EXT_FEATURE_PROTECTED_TWT
	bool csa = false;		  // NL80211_CMD_CHANNEL_SWITCH supported
	bool ocv = false;		  // NL80211_EXT_FEATURE_OPERATING_CHANNEL_VALIDATION
	bool mfp = false;		  // BIP cipher suite (hardware IGTK/BIGTK support)
	int no_ir_24ghz = 0; // channels skipped due to NO_IR
	int no_ir_5ghz = 0;
	int no_ir_6ghz = 0;
};
struct CryptoCaps {
	bool has_psk = false;
	bool has_sae = false;
	bool has_ccmp = false;
	bool has_gcmp = false;
};
constexpr uint32_t NL80211_FEATURE_SAE_MASK = 1u << 5; // NL80211_FEATURE_FLAGS bit for SAE, not in kernel headers
// Injection test sequence numbers - distinct per test for wireshark/pcap tracing
namespace it_seq {
	constexpr uint16_t DELIVERY  = 30;
	constexpr uint16_t SEQ_PRES  = 31; // seq_num preservation test
	constexpr uint16_t FRAG_PRES = 32; // frag_num preservation test
	constexpr uint16_t QOS       = 33; // QoS TID, A-MSDU, MF, order, retrans
	constexpr uint16_t NOACK     = 34;
	constexpr uint16_t TXACK     = 42;
}
class hw_capabilities {
public:
	static bool find_solution(const std::vector<std::string> &ruleKeys, size_t ruleIdx, const ActorMap &rules,
		const std::vector<ActorPtr> &options, std::unordered_set<size_t> &usedOptions, ActorMap &currentAssignment,
		const std::vector<std::string> &disabled_tests_hash_filler = {});
private:
	static void find_all_solutions(const std::vector<std::string> &ruleKeys, size_t ruleIdx, const ActorMap &rules,
		const std::vector<ActorPtr> &options, std::unordered_set<size_t> &usedOptions, ActorMap &current,
		std::vector<ActorMap> &results);
	static void check_band_caps(nlattr *attrs[], NlCaps *caps);
public:
	static int nl80211_cb(nl_msg *msg, void *arg);
	static std::vector<ActorMap> check_all_req_options(const ActorMap &rules, const std::vector<ActorPtr> &options);
	static std::string get_heuristic_err_msg(const ActorMap &rules, const std::vector<ActorPtr> &options);
	// run helpers
	static void run_in(const std::string &cmd, const std::filesystem::path &cwd);
	static int run_cmd(const std::vector<std::string> &argv, const std::optional<std::string> &netns = std::nullopt,
		RunPrint print = RunPrint::PRINT);
	static std::string run_cmd_output(
		const std::vector<std::string> &argv, const std::optional<std::string> &netns = std::nullopt);
	static void pkill_wait(const std::string &pattern);
	// git helpers
	static bool git_available();
	static void git_clone_or_pull(const std::string &url, const std::filesystem::path &dest);
	// Fill Actor_config caps for given iface (mac, driver, nl80211 capabilities)
	static void get_nl80211_caps(ActorPtr &cfg);
	static std::vector<InterfaceInfo> list_interfaces(
		std::optional<InterfaceType> filter = std::nullopt, const std::optional<std::string> &netns = std::nullopt);
	// check availability
	static std::string read_sysfs(const std::string &iface, const std::string &file);
	static std::string get_driver_name(
		const std::string &iface, const std::optional<std::string> &netns = std::nullopt);
	static std::optional<std::string> get_driver_hash(const std::string &driver_name);
	static std::optional<std::string> get_module_hash(const std::string &driver_name);
	static std::string get_phy(const std::string &iface, const std::optional<std::string> &netns);
	//format
	static void create_netns(const std::string &ns_name);
	static bool move_to_netns(const std::string &iface, const std::string &netns);
	static MacAddr rand_mac();
	// working with interfaces
	static std::string get_iface(const std::string &ip_address, const std::optional<std::string> &netns);
	static MacAddr get_mac_address(const std::string &iface, const std::optional<std::string> &netns);
	static std::string detect_mac_layer(const std::string& interface);
	static std::string get_permanent_mac(const std::string &iface, const std::optional<std::string> &netns);
	static void set_mac_address(
		const std::string &iface, const MacAddr &new_mac, const std::optional<std::string> &netns);
	static void set_channel(const std::string &iface, const Channel &ch, const std::optional<std::string> &netns);
	static void set_iface_down(const std::string &iface, const std::optional<std::string> &netns);
	static void set_iface_up(const std::string &iface, const std::optional<std::string> &netns);
	static void set_wifi_type(std::string_view iface, nl80211_iftype type, const std::optional<std::string> &netns,
		const std::vector<std::string> &monitor_flags = {});
	// ----- injection utilities -----
	// inject frame, capture frames containing the unique label, count=0 = no limit.
	static std::vector<frame_raw_t> inject_and_capture(const MonitorSocket &sout, MonitorSocket &sin,
		const frame_raw_t &frame_base, const Channel &ch, int count = 0, int retries = 1,
		uint16_t tx_flags = radiotap::TX_DEFAULT);
	static void flush_socket(MonitorSocket &s);
	static ProbeCapture capture_probe_response_ack(
		const MonitorSocket &sout, MonitorSocket &sin, const frame_raw_t &probe_req,
		const Channel &ch, int retries = 1);
	// ----- injection tests ------
	// https://github.com/vanhoefm/libwifi/blob/4dab22e3e1c457fb241f4502ce9acd835b1ee27a/injectiontest.py
	static InjectionTestResult test_injection_more_fragments(const MonitorSocket &sout, MonitorSocket &sin,
		const Dot11Ref &ref, const std::string &strtype, const Channel &ch);
	static InjectionTestResult test_packet_injection(const MonitorSocket &sout, MonitorSocket &sin,
		const frame_raw_t &frame, const std::function<bool(const frame_raw_t &)> &test_func,
		const std::string &name, const std::string &msgfail, const Channel &ch,
		uint16_t tx_flags = radiotap::TX_DEFAULT);
	static InjectionTestResult test_injection_fields(const MonitorSocket &sout, MonitorSocket &sin, const Dot11Ref &ref, const std::string &strtype, const Channel &ch);
	static InjectionTestResult test_injection_order(const MonitorSocket &sout, MonitorSocket &sin, const Dot11Ref &ref,
		const std::string &strtype, const Channel &ch, int retries = 1);
	static InjectionTestResult test_injection_retrans(const MonitorSocket &sout, MonitorSocket &sin,
		const MacAddr &addr1, const MacAddr &addr2, const Channel &ch);
	// test that driver respects RadioTap NOACK flag (no retransmissions)
	static InjectionTestResult test_injection_noack(
		const MonitorSocket &sout, MonitorSocket &sin, const Channel &ch);
	// test if transmitter generate ACK
	static InjectionTestResult test_injection_txack(const MonitorSocket &sout, MonitorSocket &sin,
		const MacAddr &dest_mac, const MacAddr &own_mac, const Channel &ch);
	// run the full injection test suite; returns structured results for printing.
	// peermac: fallback peer used for retrans test when no nearby AP is found.
	// testack: run retrans+txack tests (only meaningful with two distinct interfaces).
	static InjectionSuiteResult run_injection_tests(ActorPtr actor_tx, ActorPtr actor_rx,
		const MacAddr &peermac = MacAddr("00:11:22:33:44:55"), bool testack = true,
		RunStatus *rs = nullptr);
	// TX power control
	static int get_tx_power(const std::string &iface, const std::optional<std::string> &netns = std::nullopt);
	static void set_tx_power(
		const std::string &iface, int power_dbm, const std::optional<std::string> &netns = std::nullopt);
};
}
