#include "attacks/two_iface/active_test.h"
#include <atomic>
#include <chrono>
#include <nlohmann/json.hpp>
#include <thread>
#include "attacks/components/sniffer_helper.h"
#include "attacks/mc_mitm/MonitorSocket.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "attacks/two_iface/TwoIfaceActive.h"
#include "config/Actor_Config/actor_keys.h"
#include "config/RunStatus.h"
#include "config/global_config.h"
#include "interrupt.h"
#include "net_parser/dot11/data.h"
#include "net_parser/mac_addr.h"
#include "net_parser/radiotap_defs.h"
#include "system/hw_capabilities.h"

namespace wpa3_tester::active_test {
using namespace std;
using namespace filesystem;
using namespace chrono;
using nlohmann::json;

void run_attack(RunStatus &rs) {
	const auto &att_cfg = rs.config().at("attack_config");
	const int burst             = att_cfg.at("burst").get<int>();
	const int frame_interval_ms = att_cfg.at("frame_interval_ms").get<int>();
	const int sleep_before_ms   = att_cfg.at("sleep_before_ms").get<int>();
	const int sleep_after_ms    = att_cfg.at("sleep_after_ms").get<int>();
	const int ack_threshold_pct = att_cfg.at("ack_threshold_pct").get<int>();
	const bool use_spoofed      = att_cfg.value("use_spoofed", false);
	auto &actor_tx = rs.get_actor("transceiver");
	auto &actor_rx = rs.get_actor("receiver");
	if(use_spoofed) {
		const MacAddr spoof_tx("02:aa:aa:aa:aa:01");
		const MacAddr spoof_rx("02:aa:aa:aa:aa:02");
		const auto ch_num = get_global_config().at("global_variables").at("default_channel_2_4").get<uint8_t>();
		const Channel ch{ch_num, WifiBand::BAND_2_4, nullopt};
		actor_tx->set_mac_address(spoof_tx);
		actor_tx->set_iface_up();
		actor_tx->set_channel(ch);
		actor_rx->set_mac_address(spoof_rx);
		actor_rx->set_iface_up();
		actor_rx->set_channel(ch);
	}
	const MacAddr tx_mac(actor_tx.get(SK::mac));
	const MacAddr rx_mac(actor_rx.get(SK::mac));
	const Channel ch = actor_tx->get_channel();

	MonitorSocket sock(actor_tx.get(SK::iface), actor_tx[SK::netns]);
	sock.set_filter("wlan addr1 " + tx_mac.to_string());

	atomic ack_count{0};
	const auto sniff_timeout = milliseconds(sleep_before_ms + burst * frame_interval_ms + sleep_after_ms + 200);
	thread sniffer_thread([&] {
		components::poll_sniffer<monostate>(sock.get_pcap_handle(), sniff_timeout,
			[&](const frame_raw_t &raw) -> optional<monostate> {
				const uint16_t rt_len = radiotap::get_rt_len(raw);
				if(!rt_len || raw.size() < rt_len + sizeof(dot11::MgmtHdr)) return nullopt;
				const auto &hdr = *reinterpret_cast<const dot11::MgmtHdr *>(raw.data() + rt_len);
				if(hdr.type() == dot11::TYPE_CTRL && hdr.subtype() == dot11::CTRL_ACK) ++ack_count;
				return nullopt;
			});
	});

	const frame_raw_t null_frame = dot11::make_null_data(rx_mac, tx_mac);
	interruptible_sleep(milliseconds(sleep_before_ms));
	for(int i = 0; i < burst; ++i) {
		sock.send(null_frame, ch);
		interruptible_sleep(milliseconds(frame_interval_ms));
	}
	interruptible_sleep(milliseconds(sleep_after_ms));
	sniffer_thread.join();

	const int acked     = ack_count.load();
	const int not_acked = burst - acked;
	const json result = {{"acked", acked}, {"not_acked", not_acked}, {"use_spoofed", use_spoofed},
		{"success", acked >= burst * ack_threshold_pct / 100},};
	rs.save_result(result);
	TwoIfaceActive::backfill_cache(rs.get_actor("transceiver"), rs.get_actor("receiver"), result);
}
}
