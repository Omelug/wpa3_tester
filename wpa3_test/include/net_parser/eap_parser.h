#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include "net_parser/eap_defs.h"

namespace wpa3_tester::eap {

// Parsed EAPOL-Key fields needed to validate frame lengths.
struct EapolKeyView {
	uint16_t body_length; // EAPOL Length field (excludes the 4-byte header)
	uint16_t key_length;
	uint16_t key_data_length;		   // claimed Key Data Length
	size_t key_data_available;		   // bytes actually present after the fixed fields
	bool encrypted_key_data;		   // Key Data is ciphertext and must not be parsed as IEs
	std::span<const uint8_t> key_data; // actual bytes present after the fixed fields
};

// Parse an EAPOL-Key PDU starting at the EAPOL header.
// Returns nullopt if the buffer is too short, is not EAPOL-Key, or lacks the fixed fields.
std::optional<EapolKeyView> parse_eapol_key(std::span<const uint8_t> eapol);

// Parsed EAP-PWD Request/Response view (RFC 5931, Section 3.1).
struct EapPwdView {
	EapCode code;
	uint8_t identifier;
	uint8_t opcode;
	bool length_included;				  // L-bit in PWD-Exch byte
	std::span<const uint8_t> pwd_payload; // excludes optional 2-byte length prefix
};

// Parse an EAPOL-EAP EAP-PWD Request/Response PDU starting at the EAPOL header.
// Returns nullopt if malformed, not EAPOL-EAP, not Request/Response, or not EAP-PWD.
std::optional<EapPwdView> parse_eap_pwd(std::span<const uint8_t> eapol);

}
