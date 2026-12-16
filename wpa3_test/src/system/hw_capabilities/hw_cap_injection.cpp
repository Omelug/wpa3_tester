#include <algorithm>
#include <chrono>
#include <random>
#include <vector>
#include "attacks/components/sniffer_helper.h"
#include "attacks/mc_mitm/MonitorSocket.h"
#include "interrupt.h"
#include "net_parser/channel_defs.h"
#include "net_parser/dot11/data.h"
#include "net_parser/radiotap_defs.h"
#include "system/hw_capabilities.h"
#include "system/injection_result.h"
#include "system/utils.h"
namespace wpa3_tester {
using namespace std;
using namespace chrono;
using radiotap::TX_DEFAULT;
using radiotap::TX_NOACK;
using radiotap::TX_NOSEQ;
using radiotap::TX_ORDER;
// label to identification in result
static vector<uint8_t> make_label() {
	static mt19937 rng{ random_device{}() };
	uniform_int_distribution<uint32_t> dist;
	vector<uint8_t> label = { 'A', 'A', 'A', 'A' };
	// two random uint32 big-endian (matches Python struct.pack(">II", ...))
	for(const uint32_t v: { dist(rng), dist(rng) })
		for(int i = 3; i >= 0; i--) label.push_back((v >> (i * 8)) & 0xFF);
	return label;
}
vector<frame_raw_t> hw_capabilities::inject_and_capture(const MonitorSocket &sout, MonitorSocket &sin,
	const frame_raw_t &frame_base, const Channel &ch, const int count, const int retries, const uint16_t tx_flags) {
	const auto label = make_label();
	frame_raw_t frame = frame_base;
	frame.insert(frame.end(), label.begin(), label.end());
	const bool has_mf = frame.size() >= 2 && frame[1] & static_cast<uint8_t>(dot11::FC1_MORE_FRAG);
	vector<frame_raw_t> captured;
	int attempt = 0;
	while(true) {
		sout.send(frame, ch, tx_flags);
		if(sout.mf_workaround && has_mf) {
			const auto fc = dot11::FrameControl::from_raw(frame.data(), frame.size());
			const bool is_qos = fc && fc->is_qos() && fc->type() == dot11::TYPE_DATA;
			if(is_qos && frame.size() >= dot11::QOS_DATA_HDR_SIZE) {
				const uint16_t orig_qos = static_cast<uint16_t>(frame[24]) | (static_cast<uint16_t>(frame[25]) << 8);
				sout.send(dot11::make_qos_data_frame({}, {}, {}, 0, orig_qos & dot11::QOS_TID_MASK), ch);
			} else {
				sout.send(dot11::make_data_frame({}, {}, {}, 0), ch);
			}
		}
		sin.recv_loop(steady_clock::now() + seconds(1), [&](auto r) -> bool {
			if(ranges::search(r.raw, label).empty()) return false;
			captured.push_back(std::move(r.raw));
			return count > 0 && static_cast<int>(captured.size()) >= count;
		});
		if(!captured.empty() || attempt >= retries) break;
		attempt++;
	}
	return captured;
}
void hw_capabilities::flush_socket(MonitorSocket &s) {
	while(s.recv());
}
ProbeCapture hw_capabilities::capture_probe_response_ack(
	const MonitorSocket &sout, MonitorSocket &sin, const frame_raw_t &probe_req,
	const Channel &ch, const int retries) {
	if(probe_req.size() < sizeof(dot11::MgmtHdr)) return {};
	const auto &phdr = *reinterpret_cast<const dot11::MgmtHdr *>(probe_req.data());
	const MacAddr dst = phdr.addr1; // RA (AP)
	const MacAddr src = phdr.addr2; // TA (us)
	ProbeCapture result;
	int attempt = 0;
	while(true) { //TODO al least Ctrl+C should g_interrupted
		ProbeCapture cur;
		flush_socket(sin);
		sout.send(probe_req, ch);
		sin.recv_loop(steady_clock::now() + seconds(1), [&](auto r) -> bool {
			const uint16_t rt_len = radiotap::get_rt_len(r.raw);
			if(!rt_len) return false;
			if(components::radiotap_bad_fcs(r.raw, rt_len)) return false;
			const auto fc = dot11::FrameControl::from_raw(r.raw.data() + rt_len, r.raw.size() - rt_len);
			if(!fc) return false;
			if(fc->type() == dot11::TYPE_MGMT && fc->subtype() == dot11::MGMT_PROBE_RESP) {
				if(r.raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return false;
				const auto &fhdr = *reinterpret_cast<const dot11::MgmtHdr *>(r.raw.data() + rt_len);
				if(fhdr.addr1 == src && fhdr.addr2 == dst) cur.rx_probes.push_back(r.raw);
			} else if(fc->type() == dot11::TYPE_CTRL && fc->subtype() == dot11::CTRL_ACK) {
				// ACK: FC(2)+Dur(2)+RA(6)
				if(r.raw.size() < rt_len + 4 + MacAddr::len) return false;
				MacAddr ra;
				memcpy(ra.bytes.data(), r.raw.data() + rt_len + 4, MacAddr::len);
				if(ra == dst) cur.tx_acks.push_back(r.raw);
			}
			return false;
		});
		result = std::move(cur);
		if((!result.rx_probes.empty() && !result.tx_acks.empty()) || attempt >= retries) break;
		attempt++;
	}
	return result;
}
InjectionTestResult hw_capabilities::test_injection_more_fragments(
	const MonitorSocket &sout, MonitorSocket &sin, const Dot11Ref &ref, const string &strtype, const Channel &ch) {
	const auto p = dot11::make_qos_data_frame(ref.addr1, ref.addr2, ref.addr3,
		it_seq::QOS, 2, ref.to_ds, ref.from_ds, true);
	const auto captured = inject_and_capture(sout, sin, p, ch, 1);
	return { "injection_more_fragments_" + strtype, captured.empty() ? FAIL : PASSED };
}
InjectionTestResult hw_capabilities::test_packet_injection(const MonitorSocket &sout, MonitorSocket &sin,
	const frame_raw_t &frame, const function<bool(const frame_raw_t &)> &test_func,
	const string &name, const string &msgfail, const Channel &ch, const uint16_t tx_flags) {
	const auto frames = inject_and_capture(sout, sin, frame, ch, 1, 1, tx_flags);
	if(frames.empty()) return { name, NOCAPTURE, "no capture" };
	if(!ranges::all_of(frames, test_func)) return { name, FAIL, msgfail };
	return { name, PASSED };
}
InjectionTestResult hw_capabilities::test_injection_fields(
	const MonitorSocket &sout, MonitorSocket &sin, const Dot11Ref &ref, const string &strtype, const Channel &ch) {
	it_test_result result = PASSED;
	string failed;
	auto run = [&](const frame_raw_t &frame,
				   const function<bool(const frame_raw_t &)> &fn,
				   const string &name, const string &msg,
				   const uint16_t tx_flags = TX_DEFAULT) {
		const auto r = test_packet_injection(sout, sin, frame, fn, name, msg, ch, tx_flags);
		if(r.result() != PASSED) {
			if(result == PASSED) result = r.result();
			failed += name + " ";
		}
	};
	// delivery
	run(dot11::make_data_frame(ref.addr1, ref.addr2, ref.addr3, it_seq::DELIVERY, 0, ref.to_ds, ref.from_ds),
		[](const frame_raw_t &) { return true; }, "eapol", "not captured");
	// seq num preserved
	run(dot11::make_data_frame(ref.addr1, ref.addr2, ref.addr3, it_seq::SEQ_PRES, 0, ref.to_ds, ref.from_ds),
		[](const frame_raw_t &raw) {
			const uint16_t rt_len = radiotap::get_rt_len(raw);
			if(!rt_len || raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return false;
			const auto &hdr = *reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
			return (hdr.seq_ctl >> dot11::SEQCTL_SEQ_SHIFT) == it_seq::SEQ_PRES;
		}, "seq_num", "sequence number overwritten", TX_DEFAULT | TX_NOSEQ);
	// frag num preserved
	run(dot11::make_data_frame(ref.addr1, ref.addr2, ref.addr3, it_seq::FRAG_PRES, 1, ref.to_ds, ref.from_ds),
		[](const frame_raw_t &raw) {
			const uint16_t rt_len = radiotap::get_rt_len(raw);
			if(!rt_len || raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return false;
			const auto &hdr = *reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
			return (hdr.seq_ctl & dot11::SEQCTL_FRAG_MASK) == 1;
		}, "frag_num", "fragment number overwritten", TX_DEFAULT | TX_NOSEQ);
	// QoS TID preserved
	run(dot11::make_qos_data_frame(ref.addr1, ref.addr2, ref.addr3, it_seq::QOS, 2, ref.to_ds, ref.from_ds),
		[](const frame_raw_t &raw) {
			const uint16_t rt_len = radiotap::get_rt_len(raw);
			if(!rt_len || raw.size() < rt_len + dot11::QOS_DATA_HDR_SIZE) return false;
			return (raw[rt_len + sizeof(dot11::MgmtHdr)] & dot11::QOS_TID_MASK) == 2;
		}, "qos_tid", "QoS TID overwritten");
	// A-MSDU bit + TID preserved
	run(dot11::make_qos_data_frame(ref.addr1, ref.addr2, ref.addr3,
			it_seq::QOS, 2 | dot11::QOS_AMSDU_PRESENT, ref.to_ds, ref.from_ds),
		[](const frame_raw_t &raw) {
			const uint16_t rt_len = radiotap::get_rt_len(raw);
			if(!rt_len || raw.size() < rt_len + dot11::QOS_DATA_HDR_SIZE) return false;
			const uint8_t q = raw[rt_len + sizeof(dot11::MgmtHdr)];
			return (q & dot11::QOS_TID_MASK) == 2 && (q & dot11::QOS_AMSDU_PRESENT);
		}, "a-msdu", "A-MSDU not properly injected");
	return { "injection_fields_" + strtype, result, failed };
}
InjectionTestResult hw_capabilities::test_injection_order(const MonitorSocket &sout, MonitorSocket &sin,
	const Dot11Ref &ref, const string &strtype, const Channel &ch, const int retries) {
	// new label per retry round - ignore frames from a previous round
	auto make_qos = [&](const uint8_t tid, const vector<uint8_t> &lbl) -> frame_raw_t {
		auto f = dot11::make_qos_data_frame(ref.addr1, ref.addr2, ref.addr3,
			it_seq::QOS, tid, ref.to_ds, ref.from_ds);
		f.insert(f.end(), lbl.begin(), lbl.end());
		return f;
	};
	vector<int> tids;
	interruptible_sleep(milliseconds(4000)); //FIXME don't pass without this, bad setup? driver issues?
	for(int i = 0; i <= retries; i++) {
		constexpr int FRAME_NUMBER = 4;
		const auto label = make_label();
		const auto p2 = make_qos(2, label), p6 = make_qos(6, label);
		for(int j = 0; j < FRAME_NUMBER; j++) sout.send(p2, ch);
		sout.send(p6, ch);
		tids.clear();
		sin.recv_loop(steady_clock::now() + milliseconds(2500), [&](auto r) -> bool {
			if(ranges::search(r.raw, label).empty()) return false;
			const uint16_t rt_len = radiotap::get_rt_len(r.raw);
			if(!rt_len || r.raw.size() < rt_len + dot11::QOS_DATA_HDR_SIZE) return false;
			const auto fc = dot11::FrameControl::from_raw(r.raw.data() + rt_len, r.raw.size() - rt_len);
			if(!fc || fc->type() != dot11::TYPE_DATA || !fc->is_qos() || fc->is_set(dot11::FC1_RETRY)) return false;
			tids.push_back(r.raw[rt_len + sizeof(dot11::MgmtHdr)] & dot11::QOS_TID_MASK);
			return false;
		});
		if(ranges::contains(tids, 2) && ranges::contains(tids, 6)) break;
	}
	const string tid_str = join(tids, ",");
	auto test_name = "injection_order_" + strtype;
	if(!ranges::contains(tids, 2) || !ranges::contains(tids, 6)) {
		return { test_name, NOCAPTURE, "tids=[" + tid_str + "]" };
	}
	auto sorted_tids = tids;
	ranges::sort(sorted_tids);
	if(tids != sorted_tids) return { test_name, FAIL, "reordered tids=[" + tid_str + "]" };
	return { test_name, PASSED, "tids=[" + tid_str + "]" };
}
InjectionTestResult hw_capabilities::test_injection_retrans(const MonitorSocket &sout, MonitorSocket &sin,
	const MacAddr &addr1, const MacAddr &addr2, const Channel &ch) {
	auto make_frame = [&](const MacAddr &a1, const MacAddr &a2) -> frame_raw_t {
		return dot11::make_data_frame(a1, a2, {}, it_seq::QOS, 0, true);
	};
	auto count = [&](const MacAddr &a1, const MacAddr &a2) -> int {
		const auto p = make_frame(a1, a2);
		// TX_ORDER only (no NOACK) - driver retransmits when ACK doesn't arrive
		return static_cast<int>(inject_and_capture(sout, sin, p, ch, 0, 1, TX_ORDER).size());
	};
	const int n_dummy   = count(MacAddr("00:11:00:00:02:01"), MacAddr("00:11:00:00:02:01"));
	const int n_spoofed = count(addr1, MacAddr("00:22:00:00:00:01"));
	const int n_real    = count(addr1, addr2);
	it_test_result result = PASSED;
	string detail;
	if(n_dummy == 0 || n_spoofed == 0 || n_real == 0) {
		result = FAIL;
		detail += "no_capture ";
	}
	if(n_dummy == 1) {
		result = SUSPICIOUS;
		detail += "no_retrans(suspicious) ";
	}
	if(n_real > 2) {
		result = SUSPICIOUS;
		detail += "real_retrans_high(suspicious) ";
	}
	detail += "dummy=" + to_string(n_dummy) + " spoofed=" + to_string(n_spoofed) + " real=" + to_string(n_real);
	return { "injection_fields_retrans", result, detail };
}
InjectionTestResult hw_capabilities::test_injection_noack(
	const MonitorSocket &sout, MonitorSocket &sin, const Channel &ch) {
	// send unicast to a non-existent MAC -> no ACK
	// NOACK driver should send once (without NOACK it retransmits 4-7x)
	const auto p = dot11::make_data_frame(
		MacAddr("00:11:00:00:02:01"), MacAddr("00:22:00:00:02:01"), {}, it_seq::NOACK, 0, true);
	const auto frames = inject_and_capture(sout, sin, p, ch, 0, 0);
	if(frames.empty()) return { "injection_noack", NOCAPTURE, "no capture" };
	if(frames.size() > 1)
		return { "injection_noack", FAIL, "retransmitted " + to_string(frames.size()) + "x (NOACK ignored by driver)" };
	return { "injection_noack", PASSED };
}
InjectionTestResult hw_capabilities::test_injection_txack(const MonitorSocket &sout, MonitorSocket &sin,
	const MacAddr &dest_mac, const MacAddr &own_mac, const Channel &ch) {
	const auto probe = dot11::make_probe_request(dest_mac, own_mac, it_seq::TXACK,
		{}, span<const uint8_t>(dot11::PROBE_REQ_RATES));
	const auto [rx_probes, tx_acks] = capture_probe_response_ack(sout, sin, probe, ch, 1);
	if(tx_acks.empty()) return { "test_injection_txack", FAIL, "no ACK generated" };
	if(rx_probes.empty()) return { "test_injection_txack", NOCAPTURE, "no probe response" };
	return { "test_injection_txack", PASSED };
}
}
