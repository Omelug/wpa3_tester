#include <tins/tins.h>
#include "net_parser/dot11/dot11_defs.h"
#include "attacks/mc_mitm/mc_mitm.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "logger/log.h"
#include "net_parser/eap_defs.h"
#include "net_parser/radiotap_defs.h"
namespace wpa3_tester {
using namespace std;
void McMitm::display_traffic(const frame_raw_t &raw, const string &prefix, const string &suffix) {
	const uint16_t rt_len = radiotap::get_rt_len(raw);
	const size_t hdr =
		(rt_len >= radiotap::RT_HDR_SIZE && raw.size() >= rt_len && raw[0] == radiotap::VERSION) ? rt_len : 0;
	if(hdr + sizeof(dot11::MgmtHdr) > raw.size()) return;
	const auto *h = reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + hdr);
	const uint8_t type = h->type();
	const uint8_t sub  = h->subtype();
	if(h->type() == dot11::TYPE_CTRL) return;
	const bool is_null = type == dot11::TYPE_DATA && (sub == dot11::DATA_NULL || sub == dot11::QOS_NULL);
	static constexpr uint8_t snap_eapol[] = { eap::ETHERTYPE_EAPOL_HI, eap::ETHERTYPE_EAPOL_LO };
	const bool eapol = std::ranges::search(raw, snap_eapol).begin() != raw.end();
	const EapolMsg eapol_msg = eapol ? get_eapol_msg_num(raw) : EapolMsg::Unknown;
	const auto level = eapol || (type == dot11::TYPE_DATA && !is_null) ? LogLevel::INFO : LogLevel::DEBUG;
	string eap;
	if(eapol) {
		const auto it = eapol_msg_labels.find(eapol_msg);
		eap = " [" + (it != eapol_msg_labels.end() ? string(it->second) : "EAPOL") + "]";
	}
	const uint16_t seq = h->seq_ctl >> dot11::SEQCTL_SEQ_SHIFT;
	const auto name = dot11::to_string(type, sub);
	const string frame_str = name[0] != '<' ? string(name) + "(seq=" + to_string(seq) + ")"
											: "Frame(type=" + to_string(type) + ",sub=" + to_string(sub) + ")";
	log(level, prefix + ": " + h->addr2.to_string() + " -> " + h->addr1.to_string() + ": " + frame_str + eap + suffix);
}
void McMitm::display_traffic(const Tins::PDU &pdu, const string &prefix, const string &suffix) {
	display_traffic(const_cast<Tins::PDU &>(pdu).serialize(), prefix, suffix);
}
}
