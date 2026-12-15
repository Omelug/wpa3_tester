#pragma once
#include <chrono>
#include <cstdint>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <thread>
#include <vector>
#include "config/RunStatus.h"
#include "interrupt.h"
#include "logger/log.h"
namespace wpa3_tester::dos_helpers {
// Raw AF_PACKET burst: frame_gen returns optional<frame_raw_t>, nullopt = skip this burst
template<typename FrameGen>
void timed_burst(const int fd, const sockaddr_ll &addr, const int attack_time_sec, const size_t burst_size,
	const size_t frames_per_second_limit, FrameGen &&frame_gen,
	const std::chrono::microseconds inter_frame = std::chrono::microseconds(0)) {
	long long counter = 0;
	long long next_log = 0;
	const auto end_time = std::chrono::steady_clock::now() + std::chrono::seconds(attack_time_sec);
	while(std::chrono::steady_clock::now() < end_time) {
		if(g_interrupted) throw interrupted_err("timed_burst loop");
		const auto burst_start = std::chrono::steady_clock::now();
		const auto bytes = frame_gen();
		if(!bytes) continue;
		for(size_t i = 0; i < burst_size; ++i) {
			sendto(fd, bytes->data(), bytes->size(), MSG_DONTWAIT,
				reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
			if(inter_frame.count() > 0) interruptible_sleep(inter_frame);
		}
		const auto target = std::chrono::microseconds(burst_size * 1'000'000 / frames_per_second_limit);
		if(const auto elapsed = std::chrono::steady_clock::now() - burst_start; elapsed < target)
			std::this_thread::sleep_for(target - elapsed);
		counter += static_cast<long long>(burst_size);
		if(counter >= next_log) {
			log(LogLevel::DEBUG, "Packets sent: {}", counter);
			next_log += 10 * static_cast<long long>(burst_size);
		}
	}
	log(LogLevel::INFO, "Done. Total packets sent: {}", counter);
}
std::vector<MacAddr> get_connected_stas(RunStatus &rs);
bool check_fcs_present(const frame_raw_t &frame);
}