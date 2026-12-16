#pragma once
#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "attacks/components/sniffer_helper.h"
#include "attacks/mc_mitm/MonitorSocket.h"
#include "net_parser/eap_defs.h"
#include "net_parser/mac_addr.h"
#include "system/wifi_channel.h"
namespace wpa3_tester::eap_helper {
struct EAP_Info {
	uint8_t code = 0;
	std::optional<std::string> identity;
	std::optional<std::string> method;
	uint8_t type_code = 0;
};
std::string extract_identity(std::span<const uint8_t> payload);
EAP_Info parse_eap_frame(std::span<const uint8_t> payload);
struct EapPwdFrame {
	uint8_t eap_id{};
	eap::PwdOpcode opcode{};
	std::vector<uint8_t> pwd_data;
};
struct EAP_Att {
	MonitorSocket &sock;
	const Channel &channel;
	const MacAddr &att_mac;
	const MacAddr &ap_mac;
	std::string_view ssid;
	std::string_view identity;
	std::chrono::milliseconds timeout;
	void decrease_timeout(const std::chrono::time_point<std::chrono::steady_clock> start_time) {
		const auto elapsed =
			std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_time);
		timeout = elapsed >= timeout ? std::chrono::milliseconds{ 0 } : timeout - elapsed;
	}
};
// ---------- parse helpers ---------- //FIXME change to  net_parser
std::optional<EapPwdFrame> parse_eap_pwd(const frame_raw_t &eapol);
bool is_identity_request(const frame_raw_t &eapol, uint8_t &out_eap_id);
bool is_eap_success(const frame_raw_t &eapol);
// ---------- build helpers ----------
frame_raw_t build_identity_response(uint8_t eap_id, std::string_view identity);
frame_raw_t build_pwd_id_response(const EapPwdFrame &request, std::string_view peer_identity);
frame_raw_t reflect_commit(const EapPwdFrame &request);
frame_raw_t reflect_confirm(const EapPwdFrame &request);
// ---------  EAP-pwd connect ---------
// handle and send another phase packet
// return if parsing should continue
bool send_eap_normal_EAP(EAP_Att &eap_att);
bool send_eap_normal_EAP_pwd_ID(EAP_Att &eap_att);
// connected (only EAP, not fully connected)
bool eap_pwd_wait_for_success(EAP_Att &eap_att);
// ---------- 802.11 helpers ----------
bool do_auth(EAP_Att &eap_att);
bool do_assoc(EAP_Att &eap_att);
void send_eapol(const EAP_Att &eap_att, const frame_raw_t &eapol);
std::vector<uint8_t> extract_eapol(const frame_raw_t &p, const MacAddr &our_mac);
inline auto get_frame(std::optional<EapPwdFrame> &frame, eap::PwdOpcode opcode) {
	return [&frame, opcode](const frame_raw_t &v) -> bool {
		const auto f = parse_eap_pwd(v);
		if(f && f->opcode == opcode) {
			frame = f;
			return true;
		}
		return false;
	};
}
// definition must be in the header
// auto pred is not know -> function is template
std::optional<frame_raw_t> wait_eapol(EAP_Att &eap_att, auto pred) {
	const auto start_time = std::chrono::steady_clock::now();
	std::optional<frame_raw_t> result = std::nullopt;
	(void)components::poll_sniffer<bool>(
		eap_att.sock.get_pcap_handle(), eap_att.timeout, [&](const frame_raw_t &p) -> std::optional<bool> {
			auto eapol = extract_eapol(p, eap_att.att_mac);
			if(eapol.empty()) return std::nullopt;
			if(is_eap_success(eapol)) {
				result = frame_raw_t{}; //have to be empty vector
				return true;
			}
			if(!pred(eapol)) return std::nullopt;
			result = std::move(eapol);
			return true;
		});
	eap_att.decrease_timeout(start_time);
	return result;
}
inline std::optional<frame_raw_t> wait_eapol(EAP_Att &eap_att, bool) {
	return wait_eapol(eap_att, [](const frame_raw_t &) { return true; });
}
}