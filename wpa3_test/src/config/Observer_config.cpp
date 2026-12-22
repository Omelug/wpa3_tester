#include "config/Observer_config.h"
#include "config/RunStatus.h"
#include "logger/error_log.h"
#include "observer/client_health.h"
#include "observer/dmesg_wrapper.h"
#include "observer/iperf_wrapper.h"
#include "observer/mausezahn_wrapper.h"
#include "observer/ping_wrapper.h"
#include "observer/resource_checker.h"
#include "observer/station_counter.h"
#include "observer/tcpdump_wrapper.h"
#include "observer/trace_cmd_wrapper.h"
#include "observer/tshark_wrapper.h"
#include "observer/wpa_cli_poller.h"
#include "system/ip.h"
using namespace std;

namespace wpa3_tester::observer {
void Observer_config::start(RunStatus &rs) const {
	const auto program = observer_config.at("program").get<string>();
	const nlohmann::json program_config =
		observer_config.contains("program_config") ? observer_config.at("program_config") : nlohmann::json::object();
	if(program == "dmesg") {
		const string level = program_config.value("level", "");
		const string actor_name = observer_config.value("actor", "");
		dmesg::start_dmesg(rs, observer_name, level, actor_name);
		return;
	}
	// ---- observers needs actor_name
	const auto actor_name = observer_config.at("actor").get<string>();
	if(program == "tshark") {
		const string filter = program_config.value("filter", "");
		tshark::start_tshark(rs, actor_name, filter);
		return;
	}
	if(program == "tcpdump") {
		const string filter = program_config.value("filter", "");
		start_tcpdump(rs, actor_name, filter);
		return;
	}
	if(program == "mausezahn") {
		const auto target_actor = program_config.at("target_actor").get<string>();
		start_mausezahn(rs, actor_name + "_mz_gen", actor_name, target_actor);
		return;
	}
	if(program == "ping") {
		const auto target_actor = program_config.value("target_actor", "");
		const auto external_target = program_config.value("external_target", "");
		if(target_actor.empty() && external_target.empty()) {
			throw config_err("ping observer {} requires target_actor or external_target", observer_name);
		}
		ping::start_ping(rs, observer_name, actor_name, target_actor, external_target);
		return;
	}
	if(program == "iperf3") {
		const auto target_actor = program_config.at("target_actor").get<string>();
		const auto bitrate = program_config.value("bitrate", "10M");
		if(rs.get_actor(target_actor)[SK::ip_addr]) { ip::set_ip(rs, target_actor); }
		start_iperf3_server(rs, target_actor + "_iperf3_server", target_actor);
		start_iperf3(rs, actor_name + "_iperf3_gen", actor_name, target_actor, bitrate);
		return;
	}
	if(program == "resource_checker") {
		const auto interval = program_config.at("interval").get<int>();
		resource_checker::start_resource_monitoring(rs, actor_name, interval);
		return;
	}
	if(program == "station_counter") {
		const auto interval = program_config.at("interval").get<int>();
		station_counter::start_station_monitoring(rs, actor_name, interval);
		return;
	}
	if(program == "trace_cmd") {
		const auto events = program_config.at("events").get<std::vector<std::string>>();
		const auto kprobes = program_config.value("kprobes", std::vector<std::string>{});
		trace_cmd::start_trace_cmd(rs, actor_name, events, kprobes);
		return;
	}
	if(program == "wpa_cli") {
		const auto interval = program_config.value("interval", 1);
		wpa_cli_poller::start_wpa_cli_polling(rs, actor_name, interval);
		return;
	}
	if(program == "client_health") {
		const auto interval = program_config.value("interval", 1);
		const auto target_actor = program_config.value("target_actor", "");
		const auto external_target = program_config.value("external_target", "");
		client_health::start_client_health(rs, actor_name, interval, target_actor, external_target);
		return;
	}
	throw run_err("Invalid observer program: " + program);
}

string Observer_config::to_str() const { return "Observer: " + observer_name; }
}
