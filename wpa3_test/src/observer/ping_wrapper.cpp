#include "observer/ping_wrapper.h"
#include <cmath>
#include <cstdio>
#include <fstream>
#include <map>
#include <regex>
#include <string>
#include <vector>
#include "config/RunStatus.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "observer/observers.h"
#include "visual/result_helper.h"

namespace wpa3_tester::observer::ping {
using namespace std;
using namespace filesystem;
constexpr int LOSS_STREAK_THRESHOLD = 5;
constexpr int PING_INTERVAL_SEC = 1;

struct PingParseResult {
	bool has_samples = false;
	int max_loss_streak = 0;
	bool any_loss = false;
	int replies = 0;
	int losses = 0;
};

int extract_seq(const string &line) {
	static const regex seq_re(R"(icmp_seq=([0-9]+))");
	smatch m;
	if(!regex_search(line, m, seq_re)) { return -1; }
	try {
		return stoi(m[1].str());
	} catch(...) { return -1; }
}

bool is_reply_line(const string &line) {
	return line.find("bytes from") != string::npos && line.find("time=") != string::npos;
}

double extract_rtt_ms(const string &line) {
	static const regex rtt_re(R"(time=([0-9]+(?:\.[0-9]+)?)\s*ms)");
	smatch m;
	if(!regex_search(line, m, rtt_re)) { return -1.0; }
	try {
		return stod(m[1].str());
	} catch(...) { return -1.0; }
}

bool is_loss_line(const string &line) {
	return line.find("no answer yet") != string::npos || line.find("Destination Host Unreachable") != string::npos ||
		line.find("Host Unreachable") != string::npos || line.find("Request timeout") != string::npos;
}

PingParseResult parse_ping_log(const path &log_path, const TimeWindow &window) {
	PingParseResult result;
	if(!exists(log_path)) { return result; }
	ifstream f(log_path);
	if(!f.is_open()) { return result; }
	// seq -> true if a reply was received, false if only a timeout/unreachable was seen.
	// A late reply overrides a previous "no answer yet" for the same sequence number.
	map<int, bool> seq_ok;
	string line;
	while(get_line_in_window(f, line, window)) {
		if(line.find("[cmd]") != string::npos) { continue; }
		if(line.find("[write_log_all]") != string::npos) { continue; }
		const int seq = extract_seq(line);
		if(seq < 0) { continue; }
		result.has_samples = true;
		if(is_reply_line(line)) {
			seq_ok[seq] = true;
		} /*else if(is_loss_line(line)) {
			if(!seq_ok.contains(seq)) { seq_ok[seq] = false; }
		} */
		else {
			// Unknown icmp_seq line; make sure the sequence exists, but don't mark it lost.
			if(!seq_ok.contains(seq)) { seq_ok[seq] = false; }
		}
	}
	if(seq_ok.empty()) {
		result.has_samples = false;
		return result;
	}
	// Include sequence numbers missing between the first and last observed one: with
	// ping -i 1 those are lost replies as well.
	int min_seq = seq_ok.begin()->first;
	int max_seq = seq_ok.rbegin()->first;
	int streak = 0;
	for(int seq = min_seq; seq <= max_seq; ++seq) {
		if(seq_ok.contains(seq) && seq_ok.at(seq)) {
			++result.replies;
			streak = 0;
		} else {
			++result.losses;
			result.any_loss = true;
			++streak;
			result.max_loss_streak = max(result.max_loss_streak, streak);
		}
	}
	return result;
}

described_str status_from_parse(const PingParseResult &parsed) {
	described_str r;
	if(parsed.max_loss_streak >= LOSS_STREAK_THRESHOLD) {
		r += { "down", "ping down (>=" + to_string(LOSS_STREAK_THRESHOLD) + "s outage)" };
	} else if(parsed.any_loss) {
		r += { "unstable", "ping unstable (<" + to_string(LOSS_STREAK_THRESHOLD) + "s outage)" };
	}
	return r;
}

struct RttPoint {
	LogTimePoint time;
	double rtt_ms = 0.0;
};

vector<RttPoint> parse_rtt_points(const path &log_path) {
	vector<RttPoint> points;
	if(!exists(log_path)) { return points; }
	ifstream f(log_path);
	if(!f.is_open()) { return points; }
	static const regex embedded_epoch_re(R"(\[([0-9]+\.[0-9]+)\] 64 bytes)");
	string line;
	while(getline(f, line)) {
		if(!is_reply_line(line)) { continue; }
		const double rtt = extract_rtt_ms(line);
		if(rtt < 0.0) { continue; }
		LogTimePoint tp = log_time_to_epoch_ns(line);
		if(tp.time_since_epoch().count() == 0) {
			smatch m;
			if(regex_search(line, m, embedded_epoch_re)) {
				try {
					const double sec = stod(m[1].str());
					tp = LogTimePoint{ chrono::duration_cast<chrono::nanoseconds>(chrono::duration<double>(sec)) };
				} catch(...) { continue; }
			} else {
				continue;
			}
		}
		points.push_back({ tp, rtt });
	}
	return points;
}

void render_ping_graph(const vector<RttPoint> &points, const string &label, const path &output_path) {
	if(points.empty()) { return; }
	const LogTimePoint start = points.front().time;
	FILE *gp = popen("gnuplot", "w");
	if(!gp) { throw run_err("Could not open pipe to gnuplot. Is it installed?"); }
	const string ext = output_path.extension().string();
	if(ext == ".png") {
		fprintf(gp, "set terminal pngcairo size 800,600\n");
	} else if(ext == ".svg") {
		fprintf(gp, "set terminal svg size 800,600\n");
	} else {
		fprintf(gp, "set terminal pdf\n");
	}
	fprintf(gp, "set output '%s'\n", output_path.c_str());
	fprintf(gp, "set title 'Ping RTT: %s'\n", label.c_str());
	fprintf(gp, "set xlabel 'Time [s]'\n");
	fprintf(gp, "set ylabel 'RTT [ms]'\n");
	fprintf(gp, "set yrange [0:*]\n");
	fprintf(gp, "set grid\n");
	fprintf(gp, "set key outside\n");
	fprintf(gp, "plot '-' with linespoints lw 2 pt 7 ps 0.5 lc rgb 'blue' title 'RTT (ms)'\n");
	for(const auto &p: points) {
		const double t = chrono::duration<double>(p.time - start).count();
		fprintf(gp, "%f %f\n", t, p.rtt_ms);
	}
	fprintf(gp, "e\n");
	pclose(gp);
}

void start_ping(RunStatus &rs, const string &actor_name, const string &src_name, const string &dst_name,
	const string &external_target) {
	string dst_ip = external_target;
	if(dst_ip.empty()) {
		if(dst_name.empty()) { throw config_err("ping observer requires target_actor or external_target"); }
		dst_ip = rs.config().at("actors").at(dst_name).at("ip_addr");
	}
	vector<string> command;
	add_nets_header(rs, command, src_name);
	command.insert(command.end(),
		{ "stdbuf", "-oL", "ping", "-D", "-O", "-n", "-i", to_string(PING_INTERVAL_SEC), "-W", "2", dst_ip });
	const path obs = get_observer_folder(rs, "ping");
	rs.process_manager.run(actor_name, command, obs, obs);
}

void ping_graph(const path &log_path, const string &actor_tag, const string &output_png) {
	if(!exists(log_path)) { throw config_err("ping log file not found: " + log_path.string()); }
	const auto points = parse_rtt_points(log_path);
	if(points.empty()) {
		log(LogLevel::WARNING, "No ping RTT samples parsed for: {}", actor_tag);
		return;
	}
	const path full_output_path = log_path.parent_path() / output_png;
	try {
		render_ping_graph(points, actor_tag, full_output_path);
		log(LogLevel::INFO, "Graph saved via {}", full_output_path.string());
	} catch(const exception &e) { log(LogLevel::ERROR, "Rendering failed: {}", e.what()); }
}

described_str ping_log_has_loss_plain(const path &log_path, const TimeWindow &window) {
	if(!exists(log_path)) { return {}; }
	const auto parsed = parse_ping_log(log_path, window);
	if(!parsed.has_samples) { return {}; }
	return status_from_parse(parsed);
}

described_str ping_was_down(RunStatus &rs, const path &test_folder) {
	const path log_path = test_folder / "observer" / "ping" / "client_ping.log";
	if(!exists(log_path)) { return {}; }
	const auto window = visual::helper::get_run_window(rs, rs.get_actor("client"));
	const auto parsed = parse_ping_log(log_path, window);
	described_str r;
	if(!parsed.has_samples) {
		r += { "client_error", "client: no ping samples" };
		return r;
	}
	const auto status = status_from_parse(parsed);
	if(status.empty()) {
		r += { "client_ok", "client: ping ok" };
	} else {
		r += { "client_" + status.last().value, "client: " + status.last().description };
	}
	return r;
}

optional<GraphXYPoints> ping_log_to_xy(const path &log_path, const string &label, const string &color) {
	const auto points = parse_rtt_points(log_path);
	if(points.empty()) { return nullopt; }
	const LogTimePoint start = points.front().time;
	vector<LogTimePoint> x_times;
	vector<double> y_values;
	x_times.reserve(points.size());
	y_values.reserve(points.size());
	for(const auto &p: points) {
		x_times.emplace_back(chrono::duration_cast<chrono::nanoseconds>(p.time - start));
		y_values.push_back(p.rtt_ms);
	}
	return GraphXYPoints(x_times, y_values, label, color, YAxis::Y1);
}
}
