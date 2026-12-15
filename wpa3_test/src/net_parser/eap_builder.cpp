#include "net_parser/eap_builder.h"
#include <algorithm>
#include <cassert>
#include "net_parser/byte_order.h"

namespace wpa3_tester::eap {

namespace {

void copy_fixed(const std::span<uint8_t> dst, const size_t off, const size_t len,
                const std::span<const uint8_t> src) {
	assert(src.empty() || src.size() == len);
	const size_t n = std::min(src.size(), len);
	for(size_t i = 0; i < n; ++i) dst[off + i] = src[i];
}

}

std::vector<uint8_t> make_eapol_key(const EapolKeyFields &fields) {
	// EAPOL header: Protocol Version(1) + Packet Type(1) + Body Length(2)
	// IEEE 802.1X-2020, Section 11.3; IEEE 802.11-2024, Section 12.7.2
	std::vector<uint8_t> eapol(EAPOL_KEY_OFF_KD + fields.key_data.size(), 0);
	assert(eapol.size() >= EAPOL_HDR_SIZE);
	assert(eapol.size() - EAPOL_HDR_SIZE <= UINT16_MAX);

	eapol[0] = fields.protocol_version;
	eapol[EAPOL_TYPE_OFF] = EAPOL_KEY;
	byte_order::store_be<uint16_t>(eapol, EAPOL_LEN_OFF,
		static_cast<uint16_t>(eapol.size() - EAPOL_HDR_SIZE));

	// EAPOL-Key fixed fields
	// IEEE 802.11-2024, Section 12.7.2, Figure 12-35
	// Key Information layout: Figure 12-36
	eapol[EAPOL_KEY_OFF_DESC] = fields.descriptor_type;
	eapol[EAPOL_KEY_OFF_KI_HI] = fields.key_info_hi;
	eapol[EAPOL_KEY_OFF_KI_LO] = fields.key_info_lo;
	byte_order::store_be<uint16_t>(eapol, EAPOL_KEY_OFF_KEY_LEN, fields.key_length);
	byte_order::store_be<uint64_t>(eapol, EAPOL_KEY_OFF_REPLAY, fields.replay_counter);
	copy_fixed(eapol, EAPOL_KEY_OFF_NONCE, EAPOL_KEY_NONCE_SIZE, fields.nonce);
	copy_fixed(eapol, EAPOL_KEY_OFF_IV, EAPOL_KEY_IV_SIZE, fields.iv);
	copy_fixed(eapol, EAPOL_KEY_OFF_RSC, EAPOL_KEY_RSC_SIZE, fields.rsc);
	byte_order::store_be<uint64_t>(eapol, EAPOL_KEY_OFF_RESERVED, fields.reserved);
	copy_fixed(eapol, EAPOL_KEY_OFF_MIC, EAPOL_KEY_MIC_SIZE, fields.key_mic);
	byte_order::store_be<uint16_t>(eapol, EAPOL_KEY_OFF_KD_LEN,
		static_cast<uint16_t>(fields.key_data.size()));

	// Key Data follows the fixed fields
	std::ranges::copy(fields.key_data, eapol.begin() + EAPOL_KEY_OFF_KD);
	return eapol;
}

}
