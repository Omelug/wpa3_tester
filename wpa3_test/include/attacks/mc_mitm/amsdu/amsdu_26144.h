#pragma once
#include "attacks/mc_mitm/amsdu/amsdu.h"

namespace wpa3_tester::amsdu {
class AmsduAttack26144: public AmsduAttack {
public:
	using AmsduAttack::AmsduAttack;
	void inject_amsdu_26144();
protected:
	void perform_attack_hook() override;
	[[nodiscard]] bool should_schedule_dns_probe() const override;
private:
	bool cve26144_injected_ = false;
	// Build complete A-MSDU frame payload with malformed EAPOL prefix so it
	// still parses after Linux 4.9+/FreeBSD strips the first 8-byte RFC1042
	// header, followed by the IPv6 RA subframe (FragAttacks eapol-amsdu-bad).
	[[nodiscard]] std::vector<uint8_t> build_amsdu_payload() const;
};
}
