#pragma once
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "MonitorSocket.h"
#include "net_parser/dot11/dot11_defs.h"
#include "client_state.h"
#include "config/Actor_Config/ActorPtr.h"
#include "config/RunStatus.h"
#include "logger/log.h"
#include "mc_mitm_hooks.h"
namespace wpa3_tester {
// return type for handle_* functions:
// STOP = frame consumed, CONTINUE = pass to next handler
enum FrameProcess { CONTINUE = 0, STOP = 1 };
class McMitm {
	friend class McMitmHooks;
protected:
	std::vector<frame_raw_t> csa_frames;
	uint64_t csa_ap_tsf0 = 0;
	std::chrono::steady_clock::time_point csa_capture_time;
	frame_raw_t beacon_raw_; // raw bytes from RSN_scan (with RadioTap)
public:
	ActorPtr rogue_sta, rogue_ap, sta, ap;
	bool only_to_mitm = false;
	bool stop_mitm = false;
	bool strip_pmkid_in_assoc = false;
	// AP <-> rogue_sta <-> rogue AP <-> client
	McMitm(ActorPtr rogue_sta, ActorPtr rogue_ap, const ActorPtr &sta, ActorPtr ap,
		const std::optional<std::filesystem::path> &run_folder = std::nullopt, bool only_to_mitm = false);
	virtual ~McMitm();
	// hooks for changing behaviour for different attacks
	std::unique_ptr<McMitmHooks> hooks; // nullptr -> defualt behavior
	void set_hooks(std::unique_ptr<McMitmHooks> h) { hooks = std::move(h); }
	//void send_csa_beacon(const std::optional<MacAddr> &target = std::nullopt, int beacon_interval_ms = 100) const;
	virtual void setup_real_AP_RSN_frames(int beacon_timeout_sec);
	virtual void run(RunStatus &rs, int timeout_sec);
	void stop();
	// ---- state ----
	NetworkConfig netconfig;
	frame_raw_t beacon; // raw 802.11 beacon (no RadioTap)
	frame_raw_t probe_resp;
	using DisasEntry = std::pair<std::chrono::steady_clock::time_point, MacAddr>;
	std::vector<DisasEntry> disas_queue;
	// move to private and add exists_client ?
	ClientState client_state;
	std::unique_ptr<MonitorSocket> sock_real;
	std::unique_ptr<MonitorSocket> sock_rogue;
	using time_point = std::chrono::steady_clock::time_point;
	virtual void send_to_real(const frame_raw_t &raw) const;
	virtual void send_to_rogue(const frame_raw_t &raw) const;
	//TODO protected + fixture
	// for handle function: STOP = frame consumed, CONTINUE = pass to next handler
	virtual FrameProcess handle_probe(MacAddr addr2, const frame_raw_t &raw);
	virtual FrameProcess handle_open_auth(const MacAddr &addr2, const frame_raw_t &raw);
	void send_synth_assoc_resp(const MacAddr &sta_mac) const;
	virtual FrameProcess handle_assoc_request(const MacAddr &addr2, const frame_raw_t &raw);
	FrameProcess handle_eapol_rogue(MacAddr addr1, MacAddr addr2, const frame_raw_t &raw);
	FrameProcess handle_auth_from_client_real(MacAddr addr1, const frame_raw_t &raw);
	FrameProcess handle_eapol_real(MacAddr addr1, MacAddr addr2, const frame_raw_t &raw) const;
	void handle_from_ap_real(const MacAddr &addr1, const frame_raw_t &raw);
	void handle_disconnect_real(const frame_raw_t &raw);
	void handle_disconnect_rogue(const frame_raw_t &raw);
	void power_mgmt_response_real(MacAddr addr2, const frame_raw_t &raw) const;
	void power_mgmt_response_rogue(MacAddr addr2, const frame_raw_t &raw) const;
	virtual void handle_rx_real_chan(const frame_raw_t &raw);
	virtual void handle_rx_rogue_chan(const frame_raw_t &raw);
	static void display_traffic(const frame_raw_t &raw, const std::string &prefix, const std::string &suffix = "");
};
}
