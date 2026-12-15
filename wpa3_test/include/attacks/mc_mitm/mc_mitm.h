#pragma once
#include <memory>
#include <string>
// TODO: remove libtins dependency
#include <tins/tins.h>
#include "MonitorSocket.h"
#include "net_parser/dot11/dot11_defs.h"
#include "client_state.h"
#include "config/Actor_Config/ActorPtr.h"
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
	frame_raw_t beacon_raw_; // raw bytes from RSN_scan, before Tins conversion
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
	std::unique_ptr<Tins::Dot11Beacon> beacon;
	frame_raw_t probe_resp;
	using DisasEntry = std::pair<std::chrono::steady_clock::time_point, MacAddr>;
	std::vector<DisasEntry> disas_queue;
	// move to private and add exists_client ?
	ClientState client_state;
	std::unique_ptr<MonitorSocket> sock_real;
	std::unique_ptr<MonitorSocket> sock_rogue;
	using time_point = std::chrono::steady_clock::time_point;
	virtual void send_to_real(Tins::PDU &pdu) const;  // serializes then calls raw overload
	virtual void send_to_real(const frame_raw_t &raw) const;
	virtual void send_to_rogue(Tins::PDU &pdu) const; // serializes then calls raw overload
	virtual void send_to_rogue(const frame_raw_t &raw) const;
	//TODO protected + fixture
	// for handle function: STOP = frame consumed, CONTINUE = pass to next handler
	// PProcess handle_beacon_rogue(MacAddr addr2, const Tins::Dot11 & dot11);
	virtual FrameProcess handle_probe(MacAddr addr2, const Tins::PDU *pdu, const Tins::Dot11 &dot11);
	virtual FrameProcess handle_open_auth(const MacAddr &addr2, Tins::Dot11 &dot11);
	void send_synth_assoc_resp(const MacAddr &sta_mac) const;
	FrameProcess handle_assoc_request(const MacAddr &addr2, Tins::Dot11 &dot11, const frame_raw_t &raw);
	FrameProcess handle_eapol_rogue(MacAddr addr1, MacAddr addr2, Tins::PDU &pdu, const frame_raw_t &raw);
	FrameProcess handle_auth_from_client_real(MacAddr addr1, const Tins::Dot11 &dot11);
	FrameProcess handle_eapol_real(MacAddr addr1, MacAddr addr2, Tins::PDU &pdu, const frame_raw_t &raw) const;
	void handle_from_ap_real(const Tins::Dot11 &dot11, const MacAddr &addr1, const frame_raw_t &raw);
	void handle_disconnect_real(const Tins::Dot11 &dot11);
	void handle_disconnect_rogue(const Tins::Dot11 &dot11);
	void power_mgmt_response_real(MacAddr addr2, const Tins::Dot11 &dot11) const;
	void power_mgmt_response_rogue(MacAddr addr2, const frame_raw_t &raw) const;
	virtual void handle_rx_real_chan(const frame_raw_t &raw);
	virtual void handle_rx_rogue_chan(const frame_raw_t &raw);
	// print helpers
	static std::string frame_to_str(const Tins::Dot11 &frame);
private:
	static void print_rx(
		LogLevel level, const std::string &prefix, const Tins::Dot11 &frame, const std::string &suffix = "");
public:
	static void display_traffic(const frame_raw_t &raw, const std::string &prefix, const std::string &suffix = "");
	static void display_traffic(const Tins::PDU &pdu, const std::string &prefix, const std::string &suffix = "");
};
// clears APSD/U-APSD bits for disabling sleep mode on Tins Beacon/ProbeResp/AssocResp frames
// ponytail: template stays until these callers are ported to raw
template<typename MgmtFrame>
void patch_apsd(MgmtFrame &frame) {
	frame.capabilities().apsd(false);
	for(auto &opt : frame.options()) {
		const size_t len = opt.data_size();
		if(opt.option() == Tins::Dot11::QOS_CAPABILITY && len >= 1) {
			const_cast<uint8_t *>(opt.data_ptr())[0] &= static_cast<uint8_t>(~dot11::QOS_INFO_UAPSD_AC_MASK);
		} else if(opt.option() == Tins::Dot11::VENDOR_SPECIFIC && len >= dot11::WME_MIN_LEN) {
			const uint8_t *d = opt.data_ptr();
			if(std::equal(dot11::WME_OUI_TYPE.begin(), dot11::WME_OUI_TYPE.end(), d) &&
				d[4] == dot11::WME_SUBTYPE_PARAM) {
				const_cast<uint8_t *>(d)[dot11::WME_QOS_INFO_OFF] &=
					static_cast<uint8_t>(~(dot11::QOS_INFO_UAPSD_AC_MASK | 0x80u));
			}
		}
	}
}
}
