#pragma once
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <regex>
#include <reproc++/reproc.hpp>
#include <string>
#include <vector>

namespace wpa3_tester {
class ProcessManager {
	struct WaitListener {
		std::optional<std::regex> pattern; // nullopt == not active wait_for
		std::atomic<bool> matched{ false };
		std::string matched_line;
	};

	struct ProcessLogs {
		std::ofstream log;
		std::string history;
		bool history_enabled = false;
		WaitListener wait;
		std::map<std::string, std::string> buffers;
	};

	struct ManagedProcess {
		std::shared_ptr<reproc::process> proc;
		pid_t pgid{ -1 };
		pid_t start_pid{ -1 };
		std::thread drain_thread;
		std::atomic<bool> shutting_down{ false };
		std::atomic<bool> naturally_exited{ false };
		ProcessLogs logs;
		std::function<void()> before_stop_callback;
		std::function<void()> after_stop_callback;
	};

	std::map<std::string, std::shared_ptr<ManagedProcess>> processes;
	std::ofstream combined_log;
	// for processes and process_logs security
	mutable std::mutex logger_mtx;
	// waiting for pattern matching
	std::mutex wait_mutex;
	std::condition_variable wait_cv;
public:
	std::filesystem::path log_base_dir;
	// log for whole test
	static void write_log_line(std::ofstream &os, const std::string &line);
	void write_log_all(const std::string &line);
	size_t processes_size() const;
	bool process_exists(const std::string &process_name) const;
	int get_pid(const std::string &process_name);
private:
	static void recreate_log_folder(const std::filesystem::path &log_base_dir);
	void start_drain_for(const std::string &process_name, const std::shared_ptr<ManagedProcess> &mp);
public:
	ProcessManager() = default;
	~ProcessManager();

	void handle_chunk(const std::string &process_name, const std::string &label, const std::string &data);

	ProcessManager(const ProcessManager &) = delete;
	ProcessManager &operator=(const ProcessManager &) = delete;

	void init_logging(const std::filesystem::path &run_folder);

	void run_dummy(const std::string &process_name);
	// what can actors
	void run(const std::string &process_name, const std::vector<std::string> &cmd,
		const std::filesystem::path &working_dir = {}, const std::filesystem::path &logging_dir = {});

	void allow_history(const std::string &actor_name);
	//TODO leave here for future optimalization, i
	void ignore_history(const std::string &actor_name);
	void discard_history(const std::string &actor_name);

	//return  true if found
	bool wait_for(const std::string &actor_name, const std::string &pattern,
		std::chrono::milliseconds timeout = std::chrono::minutes(60), // 60 minutes (practically infinity) //TODO hardcoded
		bool throw_err = true, std::string *matched_line = nullptr);
	void stop(const std::string &process_name) noexcept;
	void before_stop(const std::string &process_name, const std::function<void()> &callback);
	void after_stop(const std::string &process_name, const std::function<void()> &callback);

	void stop_all();
};
}