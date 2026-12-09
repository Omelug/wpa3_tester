#pragma once
#include <cerrno>
#include <pcap/pcap.h>
#include <sys/poll.h>
#include <tins/pdu.h>
#include "interrupt.h"
#include "system/hw_capabilities.h"
#include "logger/error_log.h"
#include "logger/log.h"
enum class StopReason { Timeout, HandlerDone, Interrupted };
namespace wpa3_tester::components {
// return if the RadioTap Flags field (when present) has the BAD_FCS bit set
bool radiotap_bad_fcs(const frame_raw_t &p, uint16_t rt_len);
// parse EAP/EAPOL type from raw 802.11 frame bytes.
// return empty if not EAP
std::string eap_description_raw(const frame_raw_t &raw);
template<typename T, typename Handler>
std::variant<T, StopReason> poll_sniffer(pcap_t *handle, const std::optional<std::chrono::milliseconds> timeout,
	Handler &&on_frame, const std::string &iface = "", const std::string &filter = "") {
	char errbuf[PCAP_ERRBUF_SIZE];
	std::unique_ptr<pcap_t, void(*)(pcap_t*)> owned(nullptr, pcap_close);
	if(handle == nullptr) {
		owned.reset(pcap_open_live(iface.c_str(), 2000, 1, 100, errbuf));
		if(!owned) throw run_err("pcap_open_live failed: " + std::string(errbuf));
		handle = owned.get();
		if(!filter.empty()) {
			bpf_program fp{};
			if(pcap_compile(handle, &fp, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
				log(LogLevel::WARNING, "BPF compile failed ({}): {}", filter, pcap_geterr(handle));
			} else {
				pcap_setfilter(handle, &fp);
			}
			pcap_freecode(&fp);
		}
	}
	pcap_setnonblock(handle, 1, errbuf);
	const int pcap_fd = pcap_get_selectable_fd(handle);
	if(pcap_fd == -1) throw run_err("pcap fd not selectable");
	pollfd pfds[2] = {
		{ .fd = pcap_fd, .events = POLLIN, .revents = 0 },
		{ .fd = g_interrupt_pipe.read_fd, .events = POLLIN, .revents = 0 },
	};
	const auto deadline = timeout ? std::optional{ std::chrono::steady_clock::now() + timeout.value() } : std::nullopt;
	while(!g_interrupted) {
		int remaining_ms = -1;
		if(deadline) {
			remaining_ms = static_cast<int>(
				std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - std::chrono::steady_clock::now())
					.count());
			if(remaining_ms <= 0) return StopReason::Timeout;
		}
		const int ret = poll(pfds, 2, remaining_ms);
		if(ret < 0) {
			if(errno == EINTR) continue;
			throw run_err("poll error: " + std::to_string(errno));
		}
		if(pfds[1].revents & POLLIN) return StopReason::Interrupted;
		if(ret == 0) return StopReason::Timeout;
		pcap_pkthdr *hdr;
		const uint8_t *frame;
		while(pcap_next_ex(handle, &hdr, &frame) == 1) {
			if(auto result = on_frame(frame_raw_t(frame, frame + hdr->caplen))) return std::move(*result);
		}
	}
	return StopReason::Interrupted;
}
template<typename T, typename Handler>
std::variant<T, StopReason> poll_sniffer_pdu(Handler &&on_frame, const std::string &interface,
	const std::string &filter = "", const std::optional<std::chrono::milliseconds> timeout = std::nullopt) {
	Tins::SnifferConfiguration sniff_config;
	sniff_config.set_timeout(100); //TODO hardcoded
	sniff_config.set_immediate_mode(true);
	sniff_config.set_filter(filter);
	log(LogLevel::INFO, "Scanning with {}", filter);
	Tins::Sniffer sniffer(interface, sniff_config);
	const int pcap_fd = pcap_get_selectable_fd(sniffer.get_pcap_handle());
	if(pcap_fd == -1) throw run_err("pcap fd not selectable");
	pollfd pfds[2] = {
		{ .fd = pcap_fd, .events = POLLIN, .revents = 0 },
		{ .fd = g_interrupt_pipe.read_fd, .events = POLLIN, .revents = 0 },
	};
	const auto deadline = timeout ? std::optional{ std::chrono::steady_clock::now() + timeout.value() } : std::nullopt;
	while(true) {
		int remaining_ms = -1;
		if(deadline) {
			remaining_ms = static_cast<int>(
				std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - std::chrono::steady_clock::now())
					.count());
			if(remaining_ms <= 0) return StopReason::Timeout;
		}
		const int ret = poll(pfds, 2, remaining_ms);
		if(ret < 0) {
			if(errno == EINTR) continue;
			throw run_err("poll error: " + std::to_string(errno));
		}
		if(pfds[1].revents & POLLIN) return StopReason::Interrupted;
		if(ret == 0 || !(pfds[0].revents & POLLIN)) continue;
		if(const std::unique_ptr<Tins::PDU> pdu{ sniffer.next_packet() }) {
			if(auto result = on_frame(*pdu)) return std::move(*result);
		}
	}
}
}