#pragma once
#include <filesystem>
#include "config/Actor_Config/Actor_Config_external.h"
#include "scan/active/scan_AP.h"

namespace wpa3_tester::scan {
void station_scan(
	ScanAP &scan_ap, const std::string &interface, int timeout_sec, const std::filesystem::path &stations_pcap);

// fill from raw beacon/probe-response frame (radiotap + dot11)
// mac, ssid, channel, signal, band, MFP/OCV/beacon_prot, w80211n/ac/ax, ht_mode, AP role flags
void fill_actor_caps_from_beacon(const frame_raw_t &frame, Actor_Config_external &cfg);

// passive beacon/probe-response scan
Actor_Config_external scan_ap_actor(const std::string &iface, const std::string &bssid, int timeout_sec);

// fill from raw Association Request frame (radiotap + dot11)
// mac, signal, band, MFP/OCV/beacon_prot, w80211n/ac/ax, ht_mode, STA role flags
void fill_actor_caps_from_assoc_req(const frame_raw_t &frame, Actor_Config_external &cfg);

// passive scan - wait for the first STA to send an Association Request
// returns on first success or timeout
Actor_Config_external scan_sta_actor(const std::string &iface, const std::string &bssid, int timeout_sec);
}