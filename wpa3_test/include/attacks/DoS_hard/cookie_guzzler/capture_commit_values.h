#pragma once
#include <optional>
#include <pcap/pcap.h>
#include <string>
#include "attacks/DoS_hard/cookie_guzzler/cookie_guzzler.h"
#include "config/RunStatus.h"

namespace wpa3_tester::cookie_guzzler {
std::optional<sae_helper::SAEPair> capture_sae_commit(
	const MacAddr &ap_mac, int timeout_sec, pcap_t *handle, const std::string &iface);
void start_wpa_supplicant(
	RunStatus &rs, const std::string &iface, const std::string &conf_path, const std::string &pid_file);
}