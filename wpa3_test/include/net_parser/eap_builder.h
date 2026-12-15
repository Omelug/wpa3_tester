#pragma once
#include <cstdint>
#include <span>
#include <vector>
#include "net_parser/eap_defs.h"

namespace wpa3_tester::eap {

// Parameters for an EAPOL-Key PDU.
// IEEE 802.11-2024, Section 12.7.2, Figure 12-35 (EAPOL-Key PDU format)
// Fields left empty/default are encoded as zero on the wire.
struct EapolKeyFields {
	uint8_t protocol_version = EAPOL_VERSION;
	uint8_t descriptor_type = EAPOL_KEY_DESC_RSN;
	uint8_t key_info_hi = 0;
	uint8_t key_info_lo = 0;
	uint16_t key_length = 0;
	uint64_t replay_counter = 0;
	uint64_t reserved = 0;
	std::span<const uint8_t> nonce{};
	std::span<const uint8_t> iv{};
	std::span<const uint8_t> rsc{};
	std::span<const uint8_t> key_mic{};
	std::span<const uint8_t> key_data{};
};

// Build a complete EAPOL-Key PDU (version, type, body length and key data
// length are filled automatically).
// IEEE 802.11-2024, Section 12.7.2, Figure 12-35; IEEE 802.1X-2020, Section 11.3
std::vector<uint8_t> make_eapol_key(const EapolKeyFields &fields);

}
