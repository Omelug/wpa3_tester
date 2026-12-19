#include "net_parser/eap_parser.h"
#include "net_parser/byte_order.h"

namespace wpa3_tester::eap {

std::optional<EapolKeyView> parse_eapol_key(const std::span<const uint8_t> eapol) {
	if(eapol.size() < EAPOL_HDR_SIZE) { return std::nullopt; }
	if(eapol[EAPOL_TYPE_OFF] != EAPOL_KEY) { return std::nullopt; }
	if(eapol.size() < EAPOL_KEY_OFF_KD) { return std::nullopt; }
	return EapolKeyView{
		.body_length = byte_order::load_be<uint16_t>(eapol.data() + EAPOL_LEN_OFF),
		.key_length = byte_order::load_be<uint16_t>(eapol.data() + EAPOL_KEY_OFF_KEY_LEN),
		.key_data_length = byte_order::load_be<uint16_t>(eapol.data() + EAPOL_KEY_OFF_KD_LEN),
		.key_data_available = eapol.size() - EAPOL_KEY_OFF_KD,
	};
}

}
