#include "net_parser/eap_parser.h"
#include <cstddef>
#include "net_parser/byte_order.h"

namespace wpa3_tester::eap {

std::optional<EapolKeyView> parse_eapol_key(const std::span<const uint8_t> eapol) {
	if(eapol.size() < sizeof(EapolHeader)) { return std::nullopt; }
	if(eapol[offsetof(EapolHeader, type)] != EAPOL_KEY) { return std::nullopt; }
	if(eapol.size() < sizeof(EapolKeyFixed)) { return std::nullopt; }
	const uint8_t key_info_high = eapol[offsetof(EapolKeyFixed, key_information)];
	return EapolKeyView{
		.body_length = byte_order::load_be<uint16_t>(eapol.data() + offsetof(EapolHeader, body_length)),
		.key_length = byte_order::load_be<uint16_t>(eapol.data() + offsetof(EapolKeyFixed, key_length)),
		.key_data_length = byte_order::load_be<uint16_t>(eapol.data() + offsetof(EapolKeyFixed, key_data_length)),
		.key_data_available = eapol.size() - sizeof(EapolKeyFixed),
		.encrypted_key_data = (key_info_high & KI_HI_ENCRYPTED) != 0,
		.key_data = eapol.subspan(sizeof(EapolKeyFixed)),
	};
}

std::optional<EapPwdView> parse_eap_pwd(const std::span<const uint8_t> eapol) {
	if(eapol.size() < sizeof(EapPwdPduHeader)) { return std::nullopt; }
	if(eapol[offsetof(EapolHeader, type)] != EAPOL_EAP) { return std::nullopt; }
	const size_t body_len = byte_order::load_be<uint16_t>(eapol.data() + offsetof(EapolHeader, body_length));
	// EAPOL Length excludes the 4-byte EAPOL header.
	if(body_len < sizeof(EapPwdPduHeader) - sizeof(EapolHeader)) { return std::nullopt; }
	if(eapol.size() < sizeof(EapolHeader) + body_len) { return std::nullopt; }
	const auto frame = eapol.first(sizeof(EapolHeader) + body_len);
	constexpr size_t eap_off = offsetof(EapPwdPduHeader, eap);
	const auto code = static_cast<EapCode>(frame[eap_off + offsetof(EapHeader, code)]);
	if(code != CODE_REQUEST && code != CODE_RESPONSE) { return std::nullopt; }
	if(frame[offsetof(EapPwdPduHeader, type)] != TYPE_PWD) { return std::nullopt; }
	const size_t eap_len = byte_order::load_be<uint16_t>(frame.data() + eap_off + offsetof(EapHeader, length));
	if(eap_len < sizeof(EapPwdPduHeader) || eap_len > body_len) { return std::nullopt; }
	const auto pdu = frame.first(sizeof(EapolHeader) + eap_len);
	const uint8_t exch = pdu[offsetof(EapPwdPduHeader, exch)];
	const bool length_included = (exch & (1u << PWD_L_BIT)) != 0;
	const size_t data_off = length_included ? sizeof(EapPwdPduHeader) + sizeof(uint16_t) : sizeof(EapPwdPduHeader);
	if(pdu.size() < data_off) { return std::nullopt; }
	return EapPwdView{
		.code = code,
		.identifier = pdu[eap_off + offsetof(EapHeader, identifier)],
		.opcode = static_cast<uint8_t>(exch & PWD_OPCODE_MASK),
		.length_included = length_included,
		.pwd_payload = pdu.subspan(data_off),
	};
}

}
