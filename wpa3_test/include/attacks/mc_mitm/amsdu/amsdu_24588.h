#pragma once
#include "attacks/mc_mitm/amsdu/amsdu.h"

namespace wpa3_tester::amsdu {
class AmsduAttack24588: public AmsduAttack {
public:
	// CVE-2020-24588: destination IPv4 address (the client's ip_addr).
	// When set, trigger packets are sent after GotMitm and their inner frame size is computed automatically.
	std::string victim_ip;
	int trigger_count = 3;
	using AmsduAttack::AmsduAttack;
	void handle_rx_real_chan(const frame_raw_t &raw) override;
	void send_trigger_24588();
protected:
	void prepare() override;
	void perform_attack_hook() override;
	[[nodiscard]] bool should_schedule_dns_probe() const override;
private:
	bool cve24588_flipped_ = false;
	size_t trigger_inner_size_ = 0;
	[[nodiscard]] bool is_trigger_frame(const frame_raw_t &raw) const;
	static void flip_amsdu_bit(frame_raw_t &raw);
	[[nodiscard]] size_t compute_trigger_inner_size() const;
};
}
