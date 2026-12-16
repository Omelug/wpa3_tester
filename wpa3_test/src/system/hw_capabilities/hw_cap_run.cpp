#include <cstdlib>
#include <poll.h>
#include <random>
#include <reproc++/drain.hpp>
#include <reproc++/reproc.hpp>
#include <sstream>
#include <string>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>
#include "config/RunStatus.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "system/hw_capabilities.h"
#include "system/utils.h"
namespace wpa3_tester{
using namespace std;
using namespace filesystem;
void hw_capabilities::run_in(const string &cmd, const path &cwd = current_path()){
	const string full_cmd = "cd " + cwd.string() + " && " + cmd + " 2>&1"; // stdout + stderr
	FILE *f = popen(full_cmd.c_str(), "r");
	if(!f) throw run_err("popen failed: " + cmd);
	string out;
	char buf[256];
	while(fgets(buf, sizeof(buf), f)) out += buf;
	const int ret = pclose(f);
	if(ret != 0)
		throw run_err("Command failed (exit " + to_string(WEXITSTATUS(ret)) + "): " + cmd + "\n" + out);
}
vector<string> wrap_with_netns(const vector<string> &argv, const optional<string> &netns){ //TODO use on more places where exec is used
	if(!netns.has_value()){
		return argv;
	}
	vector<string> full_argv;
	// pre-allocate space for "ip" "netns" "exec" "[name]" + the original command size
	full_argv.reserve(argv.size() + 4);
	full_argv.insert(full_argv.end(), {"ip", "netns", "exec", *netns});
	full_argv.insert(full_argv.end(), argv.begin(), argv.end());
	return full_argv;
}
int hw_capabilities::run_cmd(const vector<string> &argv, const optional<string> &netns, const RunPrint print){
	if(argv.empty()) return -1;
	const auto full_argv = wrap_with_netns(argv, netns);
	vector<char *> args;
	args.reserve(full_argv.size() + 1);
	for(auto &s: full_argv){ args.push_back(const_cast<char *>(s.c_str())); }
	args.push_back(nullptr);
	reproc::process proc;
	reproc::options options;
	if(print == RunPrint::PRINT){
		options.redirect.parent = true;
		options.redirect.out.type = reproc::redirect::parent;
		options.redirect.err.type = reproc::redirect::parent;
	} else {
		options.redirect.out.type = reproc::redirect::pipe;
		options.redirect.err.type = reproc::redirect::pipe;
	}
	if(const error_code ec = proc.start(full_argv, options)){
		if(print != RunPrint::NO_PRINT)
			log(LogLevel::ERROR, "Failed to start {} {}", full_argv[0], ec.message());
		return -1;
	}
	string captured;
	if(print != RunPrint::PRINT){
		reproc::sink::string sink(captured);
		if(const error_code drain_ec = reproc::drain(proc, sink, reproc::sink::null); drain_ec){
			if(print != RunPrint::NO_PRINT)
				log(LogLevel::ERROR, "Drain failed: {}", drain_ec.message());
			return -1;
		}
	}
	auto [status, wait_ec] = proc.wait(reproc::infinite);
	if(wait_ec){
		if(print != RunPrint::NO_PRINT)
			log(LogLevel::ERROR, "Wait failed: {}", wait_ec.message());
		return -1;
	}
	if(status != 0){
		if(print != RunPrint::NO_PRINT){
			log(LogLevel::ERROR, "Command failed ({}): {}", status, join(full_argv, " "));
			if(!captured.empty())
				log(LogLevel::ERROR, "Output: {}", captured);
		}
		return -1;
	}
	return status;
}
string hw_capabilities::run_cmd_output(const vector<string> &argv, const optional<string> &netns){
	if(argv.empty()) return {};
	const auto full_argv = wrap_with_netns(argv, netns);
	reproc::process proc;
	reproc::options options;
	options.redirect.out.type = reproc::redirect::pipe;
	options.redirect.err.type = reproc::redirect::pipe;
	//FIXME ignored errors - allow in debug
	error_code ec = proc.start(full_argv, options);
	if(ec) return {};
	string output_str;
	reproc::sink::string sink_obj(output_str);
	ec = reproc::drain(proc, sink_obj, reproc::sink::null);
	if(ec) {
		log(LogLevel::ERROR, "Wait error {}", ec.message());
		return {};
	}
	auto [status, wait_ec] = proc.wait(reproc::infinite);
	if(wait_ec) {
		log(LogLevel::ERROR, "Wait error {}", wait_ec.message());
		return {};
	}
	return output_str;
}
void hw_capabilities::pkill_wait(const string &pattern) {
	const string out = run_cmd_output({"pgrep", "-f", pattern});
	vector<pid_t> pids;
	istringstream ss(out);
	string line;
	while (getline(ss, line)) {
		if (line.find_first_not_of(" \t\r\n") == string::npos) continue;
		pids.push_back(stoi(line));
	}
	if (pids.empty()) return;
	run_cmd({"pkill", "-f", pattern}, nullopt, RunPrint::NO_PRINT);
	for (const pid_t pid: pids) {
		const int fd = static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
		if (fd < 0) continue;  // processes already ended
		pollfd pfd{fd, POLLIN, 0};
		poll(&pfd, 1, -1);
		close(fd);
	}
}
// ---------------- git helpers
bool hw_capabilities::git_available(){
	return run_cmd({"git", "--version"}, nullopt, RunPrint::NO_PRINT) == 0;
}
void hw_capabilities::git_clone_or_pull(const string &url, const path &dest){
	if(!git_available()) throw req_err("git is not available");
	if(!exists(dest)){
		// create parent directories if needed
		const path parent = dest.parent_path();
		if(!parent.empty() && !exists(parent)){
			create_directories(parent);
		}
		log(LogLevel::INFO, "Cloning {} to {}...", url, dest.string());
		run_cmd({"git", "clone", url, dest.string()});
	} else{
		log(LogLevel::INFO, "Updating {}...", dest.string());
		run_cmd({"git", "-C", dest.string(), "pull"});
	}
}
}