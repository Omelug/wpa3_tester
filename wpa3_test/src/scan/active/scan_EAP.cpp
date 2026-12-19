#include <chrono>
#include <map>
#include <set>
#include <sys/poll.h>
#include "attacks/components/sniffer_helper.h"
#include "attacks/enterprise/eap_helper.h"
#include "logger/log.h"
#include "net_parser/dot11/dot11_defs.h"
#include "net_parser/llc_snap_defs.h"
#include "net_parser/mac_addr.h"
#include "net_parser/radiotap_defs.h"

namespace wpa3_tester::scan {
using namespace std;
using namespace chrono;
using namespace eap;
using namespace eap_helper;
enum class AuthStatus { UNKNOWN, IN_PROGRESS, SUCCESS, FAILED };

struct EAP_Session {
	set<string> identities;
	set<string> methods;
	AuthStatus status = AuthStatus::UNKNOWN;
	uint8_t last_type_code = 0;
	steady_clock::time_point last_seen;
};

static optional<monostate> handle_eap_frame(
	const frame_raw_t &frame, const MacAddr &ap_mac, map<MacAddr, EAP_Session> &sessions) {
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len) { return nullopt; }
	if(frame.size() < rt_len + sizeof(dot11::MgmtHdr)) { return nullopt; }
	const auto *hdr = reinterpret_cast<const dot11::MgmtHdr *>(frame.data() + rt_len);
	if(hdr->type() != dot11::TYPE_DATA) { return nullopt; }
	const uint8_t sub = hdr->subtype();
	if(sub == dot11::DATA_NULL || sub == dot11::CF_ACK || sub == dot11::CF_POLL || sub == dot11::CF_ACK_POLL ||
		sub == dot11::QOS_NULL) {
		return nullopt;
	}
	const bool qos = hdr->subtype() >= dot11::QOS_DATA;
	const bool four_addr = hdr->is_set(dot11::FC1_TO_DS) && hdr->is_set(dot11::FC1_FROM_DS);
	const size_t hdr_size = sizeof(dot11::MgmtHdr) + (four_addr ? MacAddr::len : 0) + (qos ? 2 : 0);
	// RFC 3748 Sec.4: minimum EAP frame = EapHeader bytes (Success/Failure)
	if(frame.size() < rt_len + hdr_size + sizeof(llc_snap::Header) + sizeof(EapolHeader) + sizeof(EapHeader)) {
		return nullopt;
	}
	const auto *llc = reinterpret_cast<const llc_snap::Header *>(frame.data() + rt_len + hdr_size);
	if(llc->llc.dsap != llc_snap::LLC_DSAP_SNAP || llc->llc.ssap != llc_snap::LLC_SSAP_SNAP ||
		llc->llc.control != llc_snap::LLC_CTRL_UI) {
		return nullopt;
	}
	if(byte_order::from_be<uint16_t>(llc->snap.ethertype) != ETHERTYPE_EAPOL) { return nullopt; }
	const uint8_t *eapol = frame.data() + rt_len + hdr_size + sizeof(llc_snap::Header);
	if(eapol[offsetof(EapolHeader, type)] != EAPOL_EAP) { return nullopt; }
	const uint8_t *eap_start = eapol + sizeof(EapolHeader);
	const size_t available = frame.size() - (rt_len + hdr_size + sizeof(llc_snap::Header) + sizeof(EapolHeader));
	// cap at EAPOL body-length field to exclude FCS appended by some adapters
	constexpr size_t len_off = offsetof(EapolHeader, body_length);
	const uint16_t eapol_body_len = (static_cast<uint16_t>(eapol[len_off]) << 8) | eapol[len_off + 1];
	const size_t eap_len = min(static_cast<size_t>(eapol_body_len), available);
	const MacAddr mac1(hdr->addr1), mac2(hdr->addr2);
	const MacAddr client_mac = mac1 == ap_mac ? mac2 : mac1;
	const auto [code, identity, method, type_code] = parse_eap_frame({ eap_start, eap_len });
	auto &session = sessions[client_mac];
	session.last_seen = steady_clock::now();
	session.last_type_code = type_code;
	if(identity && session.identities.insert(*identity).second) {
		log(LogLevel::INFO, "[*] New Identity for {}: {}", client_mac, *identity);
	}
	if(method && session.methods.insert(*method).second) {
		log(LogLevel::INFO, "[+] New Method for {}: {}", client_mac, *method);
	}
	switch(code) {
	case CODE_REQUEST:
	case CODE_RESPONSE:
		if(session.status == AuthStatus::UNKNOWN) { session.status = AuthStatus::IN_PROGRESS; }
		break;
	case CODE_SUCCESS:
		if(session.status != AuthStatus::SUCCESS) {
			session.status = AuthStatus::SUCCESS;
			log(LogLevel::INFO, "[OK] Auth SUCCESS: Client {} is now CONNECTED.", client_mac);
		}
		break;
	case CODE_FAILURE:
		if(session.status != AuthStatus::FAILED) {
			session.status = AuthStatus::FAILED;
			log(LogLevel::INFO, "[!] Auth FAILURE: Client {} was REJECTED.", client_mac);
		}
		break;
	default: throw run_err("Unknown EAP code: " + std::to_string(code));
	}
	return nullopt; // until timeout
}

void active_eap_identity_scan(const string &iface, const string &target_ap_mac, const int timeout_sec) {
	map<MacAddr, EAP_Session> sessions;
	const MacAddr ap_mac(target_ap_mac);
	components::poll_sniffer<monostate>(
		nullptr,
		seconds(timeout_sec),
		[&](const frame_raw_t &frame) -> optional<monostate> { return handle_eap_frame(frame, ap_mac, sessions); },
		iface,
		"");
}
}
