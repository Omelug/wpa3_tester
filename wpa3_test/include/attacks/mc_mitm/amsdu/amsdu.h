#pragma once
#include <chrono>
#include <string>
#include <vector>
#include "attacks/mc_mitm/mc_mitm.h"
#include "config/RunStatus.h"

namespace wpa3_tester::amsdu {
class AmsduAttack: public McMitm {
public:
	// IPv6 address of malicious DNS server embedded in ICMPv6 RDNSS option
	// e.g. "::ffff:192.168.1.100" for attacker's IPv4 mapped to IPv6
	std::string attacker_dns_v6 = "::1";
	// delay (ms) between GotMitm and the injection/trigger
	// gives capture observers (tshark) time to start
	// -> the flipped frame / injected frame and the client's reaction can be captured
	int hook_delay_ms = 0;
	using McMitm::McMitm;
	void run(RunStatus &rs, int timeout_sec) override;
	void handle_rx_real_chan(const frame_raw_t &raw) override;
	void handle_rx_rogue_chan(const frame_raw_t &raw) override;
	// called by hooks after GotMitm
	void schedule_hooks();
	void send_dns_query();
protected:
	virtual void prepare() {}

	virtual void perform_attack_hook() = 0;
	[[nodiscard]] virtual bool should_schedule_dns_probe() const = 0;
	// build the IPv6 RA A-MSDU subframe (LLC/SNAP IPv6 + IPv6 + ICMPv6 RA + RDNSS).
	[[nodiscard]] std::vector<uint8_t> build_ra_subframe(const MacAddr &sa) const;
	void process_pending_hooks();
private:
	void fire_hooks();
	bool hooks_pending_ = false;
	std::chrono::steady_clock::time_point hooks_deadline_{};
	bool dns_pending_ = false;
	bool dns_sent_ = false;
	std::chrono::steady_clock::time_point dns_deadline_{};
	[[nodiscard]] bool is_client_data_frame(const frame_raw_t &raw) const;
};
}
