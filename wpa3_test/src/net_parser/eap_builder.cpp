#include "net_parser/eap_builder.h"
#include <algorithm>
#include <cassert>
#include <cstring>
#include "net_parser/byte_order.h"

namespace wpa3_tester::eap {
static void copy_fixed(const std::span<uint8_t> dst, const std::span<const uint8_t> src) {
	assert(src.empty() || src.size() == dst.size());
	std::ranges::copy_n(src.begin(), std::min(src.size(), dst.size()), dst.begin());
}

std::vector<uint8_t> make_eapol_key(const EapolKeyFields &fields) {
	// EAPOL header: Protocol Version(1) + Packet Type(1) + Body Length(2)
	// IEEE 802.1X-2020, Section 11.3; IEEE 802.11-2024, Section 12.7.2
	const size_t eapol_size = sizeof(EapolKeyFixed) + fields.key_data.size();
	assert(eapol_size >= sizeof(EapolHeader));
	assert(eapol_size - sizeof(EapolHeader) <= UINT16_MAX);
	EapolKeyFixed fixed{};
	fixed.eapol.protocol_version = fields.protocol_version;
	fixed.eapol.type = EAPOL_KEY;
	fixed.eapol.body_length = byte_order::to_be(static_cast<uint16_t>(eapol_size - sizeof(EapolHeader)));
	// EAPOL-Key fixed fields
	// IEEE 802.11-2024, Section 12.7.2, Figure 12-35
	// Key Information layout: Figure 12-36
	fixed.descriptor_type = fields.descriptor_type;
	fixed.key_information.high = fields.key_info_hi;
	fixed.key_information.low = fields.key_info_lo;
	fixed.key_length = byte_order::to_be(fields.key_length);
	fixed.replay_counter = byte_order::to_be(fields.replay_counter);
	copy_fixed(fixed.nonce, fields.nonce);
	copy_fixed(fixed.iv, fields.iv);
	copy_fixed(fixed.rsc, fields.rsc);
	fixed.reserved = byte_order::to_be(fields.reserved);
	copy_fixed(fixed.key_mic, fields.key_mic);
	fixed.key_data_length = byte_order::to_be(static_cast<uint16_t>(fields.key_data.size()));
	std::vector<uint8_t> eapol(eapol_size, 0);
	memcpy(eapol.data(), &fixed, sizeof(fixed));
	// Key Data follows the fixed fields
	std::ranges::copy(fields.key_data, eapol.begin() + static_cast<ptrdiff_t>(sizeof(EapolKeyFixed)));
	return eapol;
}
}
