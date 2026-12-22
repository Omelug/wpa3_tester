#pragma once
#include <filesystem>
#include <optional>
#include <string>
#include "config/RunStatus.h"
#include "logger/log.h"
#include "observer/graph/graph_elements.h"
#include "overview/described.h"

namespace wpa3_tester::observer::ping {
void start_ping(RunStatus &rs, const std::string &actor_name, const std::string &src_name, const std::string &dst_name,
	const std::string &external_target = "");
// PNG graph with RTT values parsed from the ping log
void ping_graph(const std::filesystem::path &log_path, const std::string &actor_tag, const std::string &output_png);
// return "down" if >=5 consecutive pings were lost
// return "unstable" if any ping was lost
// empty if all pings had replies (or the log is missing)
described_str ping_log_has_loss_plain(const std::filesystem::path &log_path, const TimeWindow &window = {});
// result of the client -> AP ping observer
described_str ping_was_down(RunStatus &rs, const std::filesystem::path &test_folder);
// parse RTT replies into graph points
// (relative seconds, ms)
std::optional<GraphXYPoints> ping_log_to_xy(
	const std::filesystem::path &log_path, const std::string &label, const std::string &color = "blue");
}
