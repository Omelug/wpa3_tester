#include "observer/iperf_wrapper.h"
#include <cassert>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include "ex_program/external_actors/ExternalConn.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "observer/observers.h"
#include "overview/described.h"
#include "system/hw_capabilities.h"
#include "visual/result_helper.h"

namespace wpa3_tester::observer {
using namespace std;
using namespace filesystem;
constexpr string program_name = "iperf3";

IperfData parse_iperf_log(const path &log_path, const string &actor_tag) {
	IperfData data;
	ifstream ifs(log_path);
	if(!ifs.is_open()) { return data; }
	// --bidir writes one TX-C and one RX-C line per interval
	// Keep the two directions separate so the graph can draw two curves.
	map<double, double> tx_kbps;
	map<double, double> rx_kbps;
	string line;
	while(getline(ifs, line)) {
		if(line.find("[" + actor_tag + "]") == string::npos) { continue; }
		if(line.find("[cmd]") != string::npos) { continue; }
		if(line.find("- - - - - - - - - - -") != string::npos) { break; }
		if(line.find("sender") != string::npos || line.find("receiver") != string::npos) { continue; }
		const bool is_tx = line.find("[TX") != string::npos;
		const bool is_rx = line.find("[RX") != string::npos;
		if(!is_tx && !is_rx) { continue; }
		auto pos_rate = line.find("Mbits/sec");
		const bool is_mbits = pos_rate != string::npos;
		if(!is_mbits) {
			pos_rate = line.find("Kbits/sec");
			if(pos_rate == string::npos) { continue; }
		}
		size_t end = pos_rate;
		while(end > 0 && isspace(static_cast<unsigned char>(line[end - 1]))) { --end; }
		size_t start = end;
		while(start > 0 && (isdigit(static_cast<unsigned char>(line[start - 1])) || line[start - 1] == '.')) {
			--start;
		}
		double bw = 0.0;
		try {
			bw = stod(line.substr(start, end - start));
		} catch(...) { //FIXME log errro
			log(LogLevel::ERROR, "iperf parsing error");
			continue;
		}
		if(is_mbits) { bw *= 1000.0; }
		const auto bracket = line.rfind(']');
		if(bracket == string::npos) { continue; }
		char *iv_end = nullptr;
		const float iv_start = strtof(line.c_str() + bracket + 1, &iv_end);
		if(iv_end == line.c_str() + bracket + 1 || iv_start < 0) { continue; }
		if(is_tx) {
			tx_kbps[static_cast<double>(iv_start)] += bw;
		} else {
			rx_kbps[static_cast<double>(iv_start)] += bw;
		}
	}
	map<double, pair<double, double>> merged;
	for(const auto &[iv, v]: tx_kbps) { merged[iv].first = v; }
	for(const auto &[iv, v]: rx_kbps) { merged[iv].second = v; }
	data.intervals.reserve(merged.size());
	data.tx_bandwidths.reserve(merged.size());
	data.rx_bandwidths.reserve(merged.size());
	for(const auto &[iv, values]: merged) {
		data.intervals.push_back(iv);
		data.tx_bandwidths.push_back(values.first);
		data.rx_bandwidths.push_back(values.second);
	}
	return data;
}

static void render_graph(const IperfData &data, const string &label, const path &output_path) {
	if(data.intervals.empty() || (data.tx_bandwidths.empty() && data.rx_bandwidths.empty())) { return; }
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
	fprintf(gp, "set title 'Iperf Throughput: %s'\n", label.c_str());
	fprintf(gp, "set xlabel 'Time [s]'\n");
	fprintf(gp, "set ylabel 'Throughput [Kbit/s]'\n");
	fprintf(gp, "set yrange [0:*]\n");
	fprintf(gp, "set grid\n");
	fprintf(gp, "set key outside\n");
	fprintf(gp,
		"plot '-' with lines lw 2 lc rgb 'blue' title 'TX (client -> AP)', "
		"'-' with lines lw 2 lc rgb 'red' title 'RX (AP -> client)'\n");
	for(size_t i = 0; i < data.tx_bandwidths.size(); ++i) {
		fprintf(gp, "%f %f\n", data.intervals[i], data.tx_bandwidths[i]);
	}
	fprintf(gp, "e\n");
	for(size_t i = 0; i < data.rx_bandwidths.size(); ++i) {
		fprintf(gp, "%f %f\n", data.intervals[i], data.rx_bandwidths[i]);
	}
	fprintf(gp, "e\n");
	pclose(gp);
}

void iperf3_graph(const path &log_path, const string &actor_tag, const string &output_png) {
	if(!exists(log_path)) { throw config_err("iperf3 log file not found: " + log_path.string()); }
	const IperfData data = parse_iperf_log(log_path, actor_tag);
	if(data.tx_bandwidths.empty() && data.rx_bandwidths.empty()) {
		log(LogLevel::WARNING, "No samples parsed for: {}", actor_tag);
		return;
	}
	const path full_output_path = log_path.parent_path() / output_png;
	try {
		render_graph(data, actor_tag, full_output_path);
		log(LogLevel::INFO, "Graph saved via {}", full_output_path.string());
	} catch(const exception &e) { log(LogLevel::ERROR, "Rendering failed: {}", e.what()); }
}

optional<GraphXYPoints> iperf_log_to_xy(const path &log_path, const string &label, const string &color) {
	if(!exists(log_path)) { return nullopt; }
	ifstream f(log_path);
	string line;
	vector<LogTimePoint> x_times;
	vector<double> y_vals;
	while(getline(f, line)) {
		if(line.find("- - - -") != string::npos) { break; }
		if(line.find("sender") != string::npos || line.find("receiver") != string::npos) { continue; }
		if(line.find("sec") == string::npos) { continue; }
		const auto bracket = line.find(']');
		if(bracket == string::npos) { continue; }
		char *iv_start_end = nullptr;
		float iv_start = strtof(line.c_str() + bracket + 1, &iv_start_end);
		if(iv_start_end == line.c_str() + bracket + 1) { continue; }
		auto extract_bw = [&](const size_t unit_pos) -> double {
			size_t end = unit_pos;
			while(end > 0 && isspace(static_cast<unsigned char>(line[end - 1]))) { --end; }
			size_t start = end;
			while(start > 0 && (isdigit(static_cast<unsigned char>(line[start - 1])) || line[start - 1] == '.')) {
				--start;
			}
			if(start == end) { return -1.0; }
			try {
				return stod(line.substr(start, end - start));
			} catch(...) { return -1.0; }
		};
		double bw_mbits;
		if(const auto pos = line.rfind("Mbits/sec"); pos != string::npos) {
			bw_mbits = extract_bw(pos);
		} else if(const auto unit_pos = line.rfind("Kbits/sec"); unit_pos != string::npos) {
			const double v = extract_bw(unit_pos);
			bw_mbits = v < 0 ? v : v / 1000.0;
		} else {
			continue;
		}
		if(bw_mbits < 0) { continue; }
		const auto dur = chrono::duration_cast<chrono::nanoseconds>(chrono::duration<double>(iv_start));
		x_times.emplace_back(dur);
		y_vals.push_back(bw_mbits);
	}
	if(x_times.empty()) { return nullopt; }
	return GraphXYPoints(x_times, y_vals, label, color, YAxis::Y2, 0.0, 15.0);
}

static void kill_iperf3_port(const RunStatus &rs, const string &actor_name) {
	vector<string> kill_cmd;
	add_nets_header(rs, kill_cmd, actor_name);
	kill_cmd.insert(kill_cmd.end(), { "fuser", "-k", "5201/tcp" });
	string cmd;
	for(const auto &p: kill_cmd) { cmd += p + " "; }
	system((cmd + "2>/dev/null").c_str());
}

void start_iperf3(
	RunStatus &rs, const string &actor_name, const string &src_name, const string &dst_name, const string &bitrate) {
	kill_iperf3_port(rs, src_name);
	rs.process_manager.stop(actor_name);
	const string src_ip = rs.config().at("actors").at(src_name).at("ip_addr").get<string>();
	const string dst_ip = rs.config().at("actors").at(dst_name).at("ip_addr").get<string>();
	optional<string> netns;
	const auto &src_config = rs.config().at("actors").at(src_name);
	if(src_config.contains("netns") && src_config.at("netns").is_string()) {
		netns = src_config.at("netns").get<string>();
	}
	const string iface = rs.get_actor(src_name).get(SK::iface);
	log(LogLevel::INFO, "Starting iperf3 baseline: {} {} ({}) -> {} ({})", src_name, iface, src_ip, dst_name, dst_ip);
	const vector<pair<string, vector<string>>> diags = {
		{ "iface addresses", { "ip", "-4", "addr", "show", "dev", iface } },
		{ "route to server", { "ip", "route", "get", dst_ip } },
		{ "neighbor", { "ip", "neigh", "show", "to", dst_ip } },
	};
	auto diag_log = [&](const LogLevel lvl) {
		for(const auto &[label, cmd]: diags) {
			const string out = hw_capabilities::run_cmd_output(cmd, netns);
			log(lvl, "iperf3 diagnostic {} ({}): {}", label, src_name, out.empty() ? "<no output>" : out);
		}
	};
	diag_log(LogLevel::INFO);
	vector<string> probe = {};
	add_nets_header(rs, probe, src_name);
	probe.insert(probe.end(),
		{ program_name, "-B", src_ip, "-c", dst_ip, "--bidir", "-b", bitrate, "-t", "1", "--connect-timeout", "1000" });
	constexpr int probe_attempts = 10;
	int probe_status = -1;
	for(int attempt = 1; attempt <= probe_attempts; ++attempt) {
		const RunPrint print = (attempt == 1) ? RunPrint::PRINT : RunPrint::NO_PRINT;
		probe_status = hw_capabilities::run_cmd(probe, nullopt, print);
		if(probe_status == 0) {
			log(LogLevel::INFO, "iperf3 connectivity to {} verified", dst_ip);
			break;
		}
		log(LogLevel::WARNING,
			"iperf3 connectivity attempt {}/{} to {} failed (exit {})",
			attempt,
			probe_attempts,
			dst_ip,
			probe_status);
		if(attempt < probe_attempts) { this_thread::sleep_for(chrono::seconds(1)); }
	}
	if(probe_status != 0) {
		diag_log(LogLevel::ERROR);
		throw run_err("iperf3 connectivity probe failed from {} to {} after {} attempts (last exit {})",
			src_ip,
			dst_ip,
			probe_attempts,
			probe_status);
	}
	vector<string> command = {};
	add_nets_header(rs, command, src_name);
	command.insert(command.end(),
		{
			"stdbuf",
			"-oL",
			"-eL", // disable buffering for immediate output
			program_name,
			"-B",
			src_ip,
			"-c",
			dst_ip,
			//"-u", //UDP, but TCP is needed for tests
			"--bidir",
			"-b",
			bitrate,
			"-t",
			"0" // infinity
		});
	const path obs = get_observer_folder(rs, program_name);
	rs.process_manager.run(actor_name, command, obs, obs);
}

struct RemoteIperfServerCleanup {
	shared_ptr<ExternalConn> conn;
	path remote_log;
	path local_log;
	mutex mtx;
	bool finished = false;

	RemoteIperfServerCleanup(shared_ptr<ExternalConn> conn, path remote_log, path local_log):
		conn(std::move(conn)),
		remote_log(std::move(remote_log)),
		local_log(std::move(local_log)) {}

	void run() {
		lock_guard lock(mtx);
		if(finished) { return; }
		finished = true;
		if(!conn) { return; }
		try {
			conn->exec("killall iperf3 2>/dev/null");
		} catch(const exception &e) { log(LogLevel::WARNING, "iperf3 server cleanup failed: {}", e.what()); }
		try {
			conn->download_file(remote_log, local_log);
			set_public_perms(local_log);
		} catch(const exception &e) { log(LogLevel::WARNING, "iperf3 server log download failed: {}", e.what()); }
	}
};

void start_iperf3_server(RunStatus &rs, const string &actor_name, const string &server_name) {
	// multiple iperf3 observers can share the same target actor
	// server accepts multiple clients, so start (and clean up) it only once
	if(rs.process_manager.process_exists(actor_name)) {
		log(LogLevel::DEBUG, "iperf3 server {} is already running, skipping duplicate start", actor_name);
		return;
	}
	const auto server_actor = rs.get_actor(server_name);
	if(server_actor->is_external_WB()) {
		// process_manager is local-only; start iperf3 daemon on remote via
		// existing SSH conn
		server_actor->conn->exec("killall iperf3 2>/dev/null; rm -f /tmp/iperf3_ap_server.log; "
								 "iperf3 -s -p 5201 -D --timestamps --logfile "
								 "/tmp/iperf3_ap_server.log 2>&1");
		log(LogLevel::DEBUG, "iperf3 server daemon started on {} via SSH", server_name);
		const path remote_log = "/tmp/iperf3_ap_server.log";
		const path log_file = get_observer_folder(rs, program_name) / (actor_name + ".log");
		auto conn = server_actor->conn;
		auto cleanup = make_shared<RemoteIperfServerCleanup>(conn, remote_log, log_file);
		// clean up while SSH is still alive when the actor is disconnected early
		conn->on_disconnect([cleanup] { cleanup->run(); });
		rs.process_manager.run_dummy(actor_name);
		rs.process_manager.after_stop(actor_name, [cleanup] { cleanup->run(); });
		return;
	}
	kill_iperf3_port(rs, server_name);
	rs.process_manager.stop(actor_name);
	vector<string> command = {};
	add_nets_header(rs, command, server_name);
	command.insert(command.end(),
		{
			"stdbuf",
			"-oL",
			"-eL",
			program_name,
			"-s",
			"-p",
			"5201",
		});
	const path obs = get_observer_folder(rs, program_name);
	rs.process_manager.run(actor_name, command, obs, obs);
	rs.process_manager.after_stop(actor_name, [obs] { set_public_perms(obs); });
}

static constexpr int ZERO_STREAK_THRESHOLD = 5; // stable/down iperf

described_str iperf_was_down(const RunStatus &rs, const path &test_folder) {
	const path dir = test_folder / "observer" / "iperf3";
	const path ap = dir / "ap_iperf3_server.log";
	const path cl = dir / "client_iperf3_gen.log";
	if(!exists(ap) && !exists(cl)) { return {}; }
	const auto ap_r = iperf_log_has_zero_plain(ap, visual::helper::get_run_window(rs, rs.get_actor("ap")));
	auto cl_r = iperf_log_has_zero_plain(cl, visual::helper::get_run_window(rs, rs.get_actor("client")));
	if(cl_r.empty() && exists(cl)) {
		ifstream f(cl);
		string line;
		bool has_data = false, has_error = false;
		while(getline(f, line)) {
			if(line.find("- - - -") != string::npos) { break; }
			if(line.find("bits/sec") != string::npos) { has_data = true; }
			if(line.find("iperf3: error") != string::npos || line.find("unable to connect") != string::npos ||
				line.find("Connection refused") != string::npos) {
				has_error = true;
			}
		}
		if(has_error) {
			cl_r += { "down", "iperf3 error (no connectivity)" };
		} else if(!has_data) {
			cl_r += { "error", "no iperf samples" };
		}
	}
	// label each side with its status
	auto tag = [](const described_str &r, const string &side) -> pair<string, string> {
		if(r.empty()) { return { "ok", side + ": ok" }; }
		return { r.last().value, side + ": " + r.last().description };
	};
	const auto [cl_v, cl_d] = tag(cl_r, "client");
	const auto [ap_v, ap_d] = tag(ap_r, "ap");
	described_str result;
	if(cl_v == ap_v) {
		result += { cl_v, cl_d + "; " + ap_d };
	} else {
		result += { "client_" + cl_v + "_and_ap_" + ap_v, cl_d + "; " + ap_d };
	}
	return result;
}

described_str iperf_log_has_zero_plain(const path &log_path, const TimeWindow &window) {
	if(!exists(log_path)) { return {}; }
	ifstream f(log_path);
	string line;
	int streak = 0, max_streak = 0;
	bool any_zero = false;
	constexpr float NO_INTERVAL = -999.0f; // sentinel: no interval seen yet (commit checks < -900)
	// iperf3's reporting interval is 1 s. A test stopped mid-interval can emit a
	// truncated final interval (e.g. 1.00-1.02 sec) with 0.00 Bytes; it is not
	// an outage and must not be counted as an unstable sample.
	constexpr float MIN_INTERVAL_SEC = 0.9f;
	float last_iv = NO_INTERVAL;
	bool cur_iv_has_data = false;
	bool cur_iv_has_zero = false;
	// commit the accumulated zero-status of the previous interval and reset
	// --bidir has a TX-C and an RX-C line for the same interval: an interval is
	// zero if ANY direction reports 0.00 Bytes
	auto commit = [&] {
		if(last_iv < -900.0f) { return; }
		if(cur_iv_has_data && cur_iv_has_zero) {
			++streak;
			max_streak = max(max_streak, streak);
			any_zero = true;
		} else {
			streak = 0;
		}
		cur_iv_has_data = false;
		cur_iv_has_zero = false;
	};
	while(get_line_in_window(f, line, window)) {
		if(line.find("- - - -") != string::npos) {
			// end of this test's interval table (summary follows)
			// commit and reset -> later test session in the same log is parsed too
			commit();
			last_iv = NO_INTERVAL;
			continue;
		}
		if(line.find("sender") != string::npos || line.find("receiver") != string::npos) { continue; }
		if(line.find("bits/sec") == string::npos) { continue; }
		// Use rfind(']') to skip timestamp/process-name prefix and find the
		// stream role bracket
		const auto bracket = line.rfind(']');
		if(bracket == string::npos) { continue; }
		char *iv_end = nullptr;
		const float iv = strtof(line.c_str() + bracket + 1, &iv_end);
		if(iv_end == line.c_str() + bracket + 1 || iv < 0) { continue; }
		const char *iv_stop_ptr = iv_end;
		while(*iv_stop_ptr == ' ' || *iv_stop_ptr == '-') { ++iv_stop_ptr; }
		char *iv_stop_end = nullptr;
		const float iv_stop = strtof(iv_stop_ptr, &iv_stop_end);
		if(iv_stop_end == iv_stop_ptr || iv_stop <= iv || iv_stop - iv < MIN_INTERVAL_SEC) { continue; }
		if(iv != last_iv) {
			commit();
			last_iv = iv;
		}
		cur_iv_has_data = true;
		if(line.find("0.00 Bytes") != string::npos) { cur_iv_has_zero = true; }
	}
	commit();
	described_str r;
	if(max_streak >= ZERO_STREAK_THRESHOLD) {
		r += { "down", "iperf3 down (>=" + to_string(ZERO_STREAK_THRESHOLD) + "s)" };
	} else if(any_zero) {
		r += { "unstable", "iperf3 unstable (<" + to_string(ZERO_STREAK_THRESHOLD) + "s outage)" };
	}
	return r;
}
}
