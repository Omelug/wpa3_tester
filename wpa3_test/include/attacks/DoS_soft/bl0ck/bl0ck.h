#pragma once
#include <linux/if_packet.h>
#include <string>
#include "config/RunStatus.h"
namespace wpa3_tester::bl0ck_attack {
struct Bl0ckResult {
	int disconnect_count = 0;
	std::optional<bool> ap_disconnected;
	std::vector<double> reconnect_times_ms;
};
// Send a burst of bl0ck frames (BAR or BA)
Tins::RadioTap get_bl0ck_frame(const Tins::HWAddress<6> &ap_hw, const Tins::HWAddress<6> &sta_hw, int subtype);
// Send BAR or BA frames for the specified duration
void block(const Tins::HWAddress<6> &sta_mac, const Tins::HWAddress<6> &ap_mac, const std::string &iface,
	int frame_in_batch, const std::string &attack_type, int duration_sec, bool is_random, int ms_interval);
void setup_attack(RunStatus &rs);
void run_bl0ck_attack(RunStatus &rs);
void stats_bl0ck_attack(const RunStatus &rs);
void generate_report(const RunStatus &rs, const Bl0ckResult &result,
	const std::filesystem::path &client_graph
);
void speed_observation_start(RunStatus &rs);
Tins::RadioTap get_BAR_frame(
	const Tins::HWAddress<6> &ap_mac, const Tins::HWAddress<6> &sta_mac, uint8_t fn = 4, uint16_t sn = 1175);
// fn=4: non-zero FN in BA/BAR is spec-invalid, triggers the AP bug (values from paper https://github.com/efchatz/Bl0ck)
Tins::RadioTap get_BA_frame(const Tins::HWAddress<6> &ap_mac, const Tins::HWAddress<6> &sta_mac, uint16_t fn = 4, uint16_t sn = 1175);
Tins::RadioTap get_BARS_frame(
	const Tins::HWAddress<6> &ap_hw, const Tins::HWAddress<6> &sta_hw, const std::string &iface, int timeout_sec = 30);
struct RawSocket {
	int fd = -1;
	sockaddr_ll addr{};
	~RawSocket() { if(fd >= 0) ::close(fd); }
	RawSocket() = default;
	RawSocket(const int fd, const sockaddr_ll &addr) : fd(fd), addr(addr) {}
	RawSocket(const RawSocket &) = delete;
	RawSocket &operator=(const RawSocket &) = delete;
	RawSocket(RawSocket &&o) noexcept : fd(o.fd), addr(o.addr) { o.fd = -1; }
	RawSocket &operator=(RawSocket &&o) noexcept {
		if(this != &o) { if(fd >= 0) ::close(fd); fd = o.fd; addr = o.addr; o.fd = -1; }
		return *this;
	}
};
[[nodiscard]] RawSocket get_unblocking_socket(const std::string &iface);
}