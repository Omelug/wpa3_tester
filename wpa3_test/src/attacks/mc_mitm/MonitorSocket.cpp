#include "attacks/mc_mitm/MonitorSocket.h"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <pcap/pcap.h>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <thread>
#include "attacks/mc_mitm/wifi_util.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "net_parser/radiotap_defs.h"
#include "system/netlink_guards.h"
using namespace std;

namespace {
constexpr int TX_SOCKET_SEND_BUFFER_BYTES = 1024 * 1024;
constexpr int MAX_INJECT_RETRIES = 100;
constexpr int TX_RETRY_WAIT_MS = 2;
constexpr nfds_t POLL_FD_COUNT = 1;
}

namespace wpa3_tester {
MonitorSocket::MonitorSocket(const string &iface, const optional<string> &netns) {
	netlink_helper::NetNSContext ns_guard(netns);
	char errbuf[PCAP_ERRBUF_SIZE];
	handle_ = pcap_open_live(iface.c_str(), 65535, 1, 1, errbuf);
	if(!handle_) { throw run_err("pcap_open_live failed: " + string(errbuf)); }
	if(pcap_setnonblock(handle_, 1, errbuf) == -1) { throw run_err("pcap_setnonblock failed: " + string(errbuf)); }
	// give the AF_PACKET TX socket more buffer size
	// -> bursts do not immediately hit EAGAIN on the non-blocking monitor inject socket
	if(const int fd = pcap_get_selectable_fd(handle_); fd >= 0) {
		constexpr int sndbuf = TX_SOCKET_SEND_BUFFER_BYTES;
		if(setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) != 0) {
			log(LogLevel::WARNING, "MonitorSocket: SO_SNDBUF={} failed: {}", sndbuf, strerror(errno));
		}
	}
}

MonitorSocket::MonitorSocket(ssh_channel rx_ch):
	rx_ch_(rx_ch) {}

MonitorSocket::MonitorSocket(ssh_channel tx_ch, tag_tx_t):
	tx_ch_(tx_ch) {}

MonitorSocket::~MonitorSocket() {
	if(handle_) {
		pcap_close(handle_);
		handle_ = nullptr;
	}
	if(rx_ch_) {
		ssh_channel_send_eof(rx_ch_);
		ssh_channel_close(rx_ch_);
		ssh_channel_free(rx_ch_);
	}
	if(tx_ch_) {
		ssh_channel_send_eof(tx_ch_);
		ssh_channel_close(tx_ch_);
		ssh_channel_free(tx_ch_);
	}
}

MonitorSocket::MonitorSocket(MonitorSocket &&o) noexcept:
	handle_(exchange(o.handle_, nullptr)),
	rx_ch_(exchange(o.rx_ch_, nullptr)),
	tx_ch_(exchange(o.tx_ch_, nullptr)),
	rx_buf_(std::move(o.rx_buf_)),
	rx_head_(o.rx_head_),
	pcap_hdr_done_(o.pcap_hdr_done_),
	mf_workaround(o.mf_workaround) {}

static void write_to_inject_channel(const ssh_channel ch, const frame_raw_t &bytes) {
	const uint16_t len_be = htons(static_cast<uint16_t>(bytes.size()));
	ssh_channel_write(ch, &len_be, 2);
	ssh_channel_write(ch, bytes.data(), static_cast<uint32_t>(bytes.size()));
}

frame_raw_t MonitorSocket::build_inject_frame(const frame_raw_t &frame_raw, const Channel &, const uint16_t tx_flags) {
	if(frame_raw.empty() || frame_raw.size() < radiotap::RT_HDR_SIZE) { return {}; }
	// guard against malformed it_len when frame is a radiotap capture
	const uint16_t init_rt_len = radiotap::get_rt_len(frame_raw);
	if(frame_raw[0] == radiotap::VERSION && init_rt_len >= radiotap::RT_HDR_SIZE && init_rt_len >= frame_raw.size()) {
		log(LogLevel::WARNING,
			"build_inject_frame: malformed RadioTap rt_len={} >= frame size={}, dropping",
			init_rt_len,
			frame_raw.size());
		return {};
	}
	// ensure frame has a radiotap header (prepend minimal if raw 802.11)
	const auto with_rt = ensure_radiotap(frame_raw);
	const uint16_t rt_len = radiotap::get_rt_len(with_rt);
	if(!rt_len || rt_len >= with_rt.size()) { return {}; }
	// strip RX RT metadata, inject with fresh TX RT (NOACK|ORDER)
	const auto hdr = radiotap::make_tx_inject_hdr(tx_flags);
	frame_raw_t out(radiotap::TX_HDR_LEN + with_rt.size() - rt_len); // FIXME simplify with radiotap_defs.h ?
	memcpy(out.data(), hdr.data(), radiotap::TX_HDR_LEN);
	memcpy(out.data() + radiotap::TX_HDR_LEN, with_rt.data() + rt_len, with_rt.size() - rt_len);
	return out;
}

void MonitorSocket::send(const frame_raw_t &raw, const Channel &ch, const uint16_t tx_flags) const {
	if(rx_ch_) { throw run_err("MonitorSocket::send called on remote-capture-only socket"); }
	const auto out = build_inject_frame(raw, ch, tx_flags);
	if(out.empty()) { return; }
	if(tx_ch_) {
		write_to_inject_channel(tx_ch_, out);
		return;
	}
	// The pcap socket is non-blocking, so a full monitor TX queue returns
	// EAGAIN. Short transient bursts must not abort the whole MitM test.
	const int fd = pcap_get_selectable_fd(handle_);
	for(int attempt = 0; attempt < MAX_INJECT_RETRIES; ++attempt) {
		const int written = pcap_inject(handle_, out.data(), out.size());
		if(written >= 0) { return; }
		const int err = errno;
		const bool transient = err == EAGAIN || err == ENOBUFS || err == EBUSY;
		if(!transient) { throw run_err("pcap_inject failed: " + string(pcap_geterr(handle_))); }
		if(attempt + 1 == MAX_INJECT_RETRIES) {
			log(LogLevel::WARNING,
				"pcap_inject: TX queue full, dropping {} byte frame after {} retries",
				out.size(),
				MAX_INJECT_RETRIES);
			return;
		}
		if(fd >= 0) {
			pollfd pfd{ fd, POLLOUT, 0 };
			poll(&pfd, POLL_FD_COUNT, TX_RETRY_WAIT_MS);
		} else {
			this_thread::sleep_for(chrono::milliseconds(TX_RETRY_WAIT_MS));
		}
	}
}

MonitorSocket::RecvResult MonitorSocket::parse_frame(const frame_raw_t &frame) {
	const uint16_t rt_len = radiotap::get_rt_len(frame);
	if(!rt_len || frame.size() <= rt_len) { return {}; }
	// strip 4-byte FCS if the radiotap FLAGS field says it's appended
	const auto flags_off = radiotap::field_offset(frame, rt_len, radiotap::FLAGS);
	const size_t strip = (flags_off && (frame[*flags_off] & radiotap::F_FCS)) ? 4 : 0;
	if(frame.size() <= strip) { return {}; }
	return { frame_raw_t(frame.begin(), frame.end() - static_cast<ptrdiff_t>(strip)) };
}

MonitorSocket::RecvResult MonitorSocket::recv() {
	if(rx_ch_) {
		fill_rx_buf();
		return parse_remote_recv();
	}
	pcap_pkthdr *header;
	const u_char *frame;
	const int ret = pcap_next_ex(handle_, &header, &frame);
	if(ret <= 0) { return {}; }
	return parse_frame(frame_raw_t(frame, frame + header->caplen));
}

void MonitorSocket::recv_loop(
	const chrono::steady_clock::time_point deadline, const function<bool(RecvResult)> &on_frame) {
	if(rx_ch_) {
		while(true) {
			const int rem = static_cast<int>(
				chrono::duration_cast<chrono::milliseconds>(deadline - chrono::steady_clock::now()).count());
			if(rem <= 0) { break; }
			const int avail = ssh_channel_poll_timeout(rx_ch_, min(rem, 50), 0);
			if(avail == SSH_ERROR) { break; }
			fill_rx_buf();
			while(auto r = parse_remote_recv()) {
				if(on_frame(std::move(r))) { return; }
			}
		}
		return;
	}
	const int fd = pcap_get_selectable_fd(handle_);
	pollfd pfd{ fd, POLLIN, 0 };
	while(true) {
		const int rem = static_cast<int>(
			chrono::duration_cast<chrono::milliseconds>(deadline - chrono::steady_clock::now()).count());
		if(rem <= 0 || poll(&pfd, 1, rem) <= 0) { break; }
		if(auto r = recv(); r && on_frame(std::move(r))) { break; }
	}
}

void MonitorSocket::set_filter(const string &bpf) const {
	if(!handle_) { throw run_err("set_filter: not supported on remote socket"); }
	const int dlt = pcap_datalink(handle_);
	if(dlt != DLT_IEEE802_11_RADIO) { throw run_err("set_filter: no DLT_IEEE802_11_RADIO (got dlt = {})", dlt); }
	if(!bpf.empty()) {
		bpf_program prog{};
		if(pcap_compile(handle_, &prog, bpf.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
			throw invalid_argument(
				"set_filter: pcap_compile failed (dlt=" + to_string(dlt) + "): " + pcap_geterr(handle_));
		}
		if(prog.bf_len <= 1) {
			log(LogLevel::WARNING, "set_filter: '{}' compiled to {} instruction(s) - DLT mismatch?", bpf, prog.bf_len);
		}
		if(pcap_setfilter(handle_, &prog) != 0) {
			pcap_freecode(&prog);
			throw invalid_argument("set_filter: pcap_setfilter failed: " + string(pcap_geterr(handle_)));
		}
		pcap_freecode(&prog);
	}
}

uint32_t MonitorSocket::log_drops(const char *tag) const {
	if(!handle_) { return 0; }
	pcap_stat ps{};
	if(pcap_stats(handle_, &ps) != 0) { return 0; }
	if(ps.ps_drop > last_drops_) {
		log(LogLevel::WARNING, "{}: pcap kernel_drops={} iface_drops={}", tag, ps.ps_drop, ps.ps_ifdrop);
	}
	last_drops_ = ps.ps_drop;
	return ps.ps_drop;
}

void MonitorSocket::fill_rx_buf() {
	char tmp[4096];
	int n;
	while((n = ssh_channel_read_nonblocking(rx_ch_, tmp, sizeof(tmp), 0)) > 0) {
		rx_buf_.insert(rx_buf_.end(), tmp, tmp + n);
	}
}

MonitorSocket::RecvResult MonitorSocket::parse_remote_recv() {
	// pcap file format: global header followed by packet records
	// pcap_pkthdr uses struct timeval (16B on 64-bit), so its sizeof != wire format; use explicit constants
	constexpr size_t PCAP_PKT_HDR = 16;	  // wire: ts_sec(4)+ts_usec(4)+caplen(4)+len(4)
	constexpr size_t PCAP_CAPLEN_OFF = 8; // offset of caplen within wire packet record
	const uint8_t *buf = rx_buf_.data() + rx_head_;
	size_t avail = rx_buf_.size() - rx_head_;
	if(!pcap_hdr_done_) {
		constexpr size_t PCAP_GLOBAL_HDR = sizeof(pcap_file_header);
		if(avail < PCAP_GLOBAL_HDR) { return {}; }
		rx_head_ += PCAP_GLOBAL_HDR;
		buf += PCAP_GLOBAL_HDR;
		avail -= PCAP_GLOBAL_HDR;
		pcap_hdr_done_ = true;
	}
	if(avail < PCAP_PKT_HDR) { return {}; }
	uint32_t caplen;
	memcpy(&caplen, buf + PCAP_CAPLEN_OFF, sizeof(caplen)); // both sides LE (OpenWrt + x86)
	if(avail < PCAP_PKT_HDR + caplen) { return {}; }
	auto r = parse_frame(frame_raw_t(buf + PCAP_PKT_HDR, buf + PCAP_PKT_HDR + caplen));
	rx_head_ += 16 + caplen; //FIXME hardcoded
	// compact once head grows large - one memcpy beats per-packet erase
	if(rx_head_ > 65536) { //FIXME 65536 is limit, chcek all other places where it is
		rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<ptrdiff_t>(rx_head_));
		rx_head_ = 0;
	}
	return r;
}
}
