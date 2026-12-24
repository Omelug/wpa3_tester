#include "config/RunStatus.h"
#include <cxxabi.h>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_set>
#include <yaml-cpp/yaml.h>
#include "attacks/attacks.h"
#include "config/Observer_config.h"
#include "config/global_config.h"
#include "default.h"
#include "ex_program/external_actors/openwrt/OpenWrtConn.h"
#include "interrupt.h"
#include "logger/error_log.h"
#include "logger/log_util.h"
#include "observer/tshark_wrapper.h"
#include "setup/config_parser.h"
#include "system/hw_capabilities.h"
#include "system/utils.h"

namespace wpa3_tester {
using namespace std;
using namespace filesystem;

RunStatus::RunStatus(const path &config_path, string testName, const string &sub_folder) {
	_config_path = config_path;
	if(!exists(config_path)) { throw config_err("Config not found: {}", config_path); }
	if(testName.empty()) {
		// load name from YAML if not name set
		const YAML::Node node = YAML::LoadFile(config_path);
		if(!node["name"] || !node["name"].IsScalar()) {
			throw config_err("Config missing required string field 'name': {}", config_path);
		}
		testName = node["name"].as<string>();
	}
	// add subfolder from test default
	string actual_sub_folder = ".";
	if(sub_folder.empty()) { actual_sub_folder = relative_from("attack_config", config_path); }
	_run_folder = BASE_FOLDER() / actual_sub_folder / testName;
	set_public_perms(_run_folder);
	log(LogLevel::INFO, "Used config {}", config_path);
	_config = config_validation(_config_path, _run_folder);
	parse_run_config(_config, _run_config);
	_run_config.merge_from(get_global_run_config());
}

void RunStatus::clean() {
	process_manager.stop_all();
	// disable every AP radio while the shared whitebox SSH session is still open
	// covers Ctrl+C / exception paths where the normal run_test() teardown does not execute
	disable_external_aps();
	actors.clear();
	observers.clear();
}

void RunStatus::execute() {
	globalRunStatus = this;
	if(prepare_run_folder()) { return; }
	create_public_dirs(_run_folder);
	set_log_file(tester_log());

	struct LogGuard {
		~LogGuard() { close_log_file(); }
	} log_guard;

	if(getenv("WPA3_DEBUG_THROW")) {
		do_run();
	} else {
		try {
			do_run();
		} catch(const exception &e) { write_error_log(e); }
	}
}

void RunStatus::get_or_create_connection(const ActorPtr &actor) {
	if(actor->conn && actor->conn->is_connected()) { return; }
	shared_ptr<ExternalConn> conn;
	if(actor.get(SK::external_OS) == "openwrt") {
		conn = make_shared<OpenWrtConn>();
	} else {
		throw not_implemented_err("Not known external_OS: " + actor.get(SK::external_OS));
	}
	if(!conn->connect(actor)) { throw config_err("Failed to connect to external actor"); }
	actor->conn = conn;
}

bool RunStatus::prepare_run_folder() {
	if(!exists(_run_folder)) { return false; }
	if(access(_run_folder.string().c_str(), W_OK) != 0) {
		log(LogLevel::WARNING,
			"Run folder not writable (created by different user?), removing: {}",
			absolute(_run_folder));
		error_code ec;
		remove_all(_run_folder, ec);
		if(ec) { throw run_err("Run folder not writable and cannot remove: {}:{}", _run_folder, ec.message()); }
		return false;
	}
	if(should_skip_folder(_run_folder)) {
		if(_run_config.get_rewrite() == RewriteMode::errors) {
			log(LogLevel::WARNING, "Skipping already successfully run test : {}", absolute(_run_folder));
		} else {
			log(LogLevel::DEBUG, "Skipping: {}", absolute(_run_folder));
		}
		return true;
	}
	if(_run_config.get_delete_old()) {
		log(LogLevel::DEBUG, "Deleting old run folder: {}", absolute(_run_folder));
		remove_all(_run_folder);
	}
	return false;
}

bool RunStatus::should_skip_folder(const path &p) const {
	if(_run_config.get_rewrite() == RewriteMode::none && (exists(p / ERROR_FILE) || exists(p / DONE_FILE))) {
		return true;
	}
	if(_run_config.get_rewrite() == RewriteMode::errors && !(exists(p / ERROR_FILE) || !exists(p / DONE_FILE))) {
		return true;
	}
	return false;
}

vector<string> RunStatus::do_not_rewrite_actor_filler(const path &run_folder) const {
	vector<string> result;
	const path parent = run_folder.parent_path();
	if(!is_directory(parent)) { return result; }
	error_code ec;
	for(const auto &entry: directory_iterator(parent, ec)) {
		if(!entry.is_directory() || entry.path() == run_folder) { continue; }
		const path &p = entry.path();
		if(!exists(p / TEST_CONFIG_NAME)) { continue; }
		if(access(p.string().c_str(), W_OK) != 0) { continue; }
		if(!should_skip_folder(p)) { continue; }
		const string name = p.filename().string();
		const auto sep = name.rfind('_');
		if(sep != string::npos) { result.push_back(name.substr(sep + 1)); }
	}
	return result;
}

void RunStatus::do_run() {
	disable_ifaces_NetworkManager(actors);
	if(run_config().get_only_stats()) {
		config_path(absolute(run_folder() / TEST_CONFIG_NAME));
		config(config_validation(config_path(), _run_folder));
		load_actor_interface_mapping();
		stats_test();
		return;
	}
	{
		const auto target = run_config().get_target_kernel();
		const auto boot_profile = kernel_boot_profile();
		const string active_profile = boot_profile.empty() ? "current" : boot_profile;
		if(active_profile != target) {
			throw config_err("Test requires kernel profile '{}' but running profile is '{}' ({}). Switch with: make "
							 "kernel-switch KERNEL_PROFILE={} PI=<addr>",
				target,
				active_profile,
				kernel_version(),
				target);
		}
		log(LogLevel::INFO, "Kernel profile verified: {}", target);
	}
	_rssi_checked = false;
	vector<string> disabled_tests_hash_filler = {};
	if(_config_path.string().ends_with(ACTOR_FILLER_SUFFIX)) { // actor_filler
		disabled_tests_hash_filler = do_not_rewrite_actor_filler(_run_folder);
	}
	while(config_requirement(disabled_tests_hash_filler)) {
		log(LogLevel::WARNING, "Config needs to be reloaded for new actors software info");
	} //include req validation
	requirement_prebuild(_config);
	auto interrupted = [&] {
		if(!g_interrupted) { return false; }
		log(LogLevel::WARNING, "Test stopped by Ctrl+C");
		clean();
		return true;
	};
	// if failed, at least this will be available for debug
	save_yaml(_config, _run_folder / TEST_CONFIG_NAME);
	setup_test();
	if(interrupted()) { return; }
	if(_config_path.string().ends_with(ACTOR_FILLER_SUFFIX)) {
		change_filler_hash(actors); //only needed for actor_filler
	}
	save_yaml(_config, _run_folder / TEST_CONFIG_NAME);
	run_test();
	if(interrupted()) { return; }
	stats_test();
	if(interrupted()) { return; }
	write_done();
}

void RunStatus::write_error_log(const exception &e) {
	if(g_interrupted) { log(LogLevel::WARNING, "{}:{}: Test stopped by Ctrl+C", __FILE__, __LINE__); }
	const path error_file = run_folder() / ERROR_FILE;
	ofstream err_log(error_file, ios::out | ios::app);
	if(!err_log.is_open()) {
		log(LogLevel::ERROR, "Failed to open error log file: {}", error_file);
		log(LogLevel::INFO, "Cleaning up resources before exit...");
		clean();
		return;
	}
	int status = 0;
	const unique_ptr<char, void (*)(void *)> demangled(
		abi::__cxa_demangle(typeid(e).name(), nullptr, nullptr, &status), free);
	err_log << "=== Error occurred at " << current_timestamp() << " ===" << "\n"
			<< "Exception type: " << ((status == 0 && demangled) ? demangled.get() : typeid(e).name()) << "\n"
			<< "Message: " << e.what() << "\n";
	if(const auto *te = dynamic_cast<const tester_error *>(&e)) {
		const auto &loc = te->where();
		err_log << "Location: " << loc.file_name() << ":" << loc.line() << " in " << loc.function_name() << "\n"
				<< "Stacktrace:\n"
				<< std::to_string(te->trace()) << "\n";
		log(LogLevel::ERROR, "{}:{}: {}", loc.file_name(), loc.line(), e.what());
		log(LogLevel::DEBUG, "Stacktrace:\n{}", std::to_string(te->trace()));
	} else {
		const auto &trace = throw_trace_for(&e);
		err_log << "Stacktrace:\n" << std::to_string(trace) << "\n";
		log(LogLevel::ERROR, "{}", e.what());
		log(LogLevel::DEBUG, "Stacktrace:\n{}", std::to_string(trace));
	}
	err_log << "\n";
	err_log.close();
	set_public_perms(error_file);
	log(LogLevel::ERROR, "Error written to {}", error_file);
	log(LogLevel::INFO, "Cleaning up resources before exit...");
	clean();
}

void RunStatus::run_test() {
	process_manager.write_log_all(START_tag);
	const auto module_name = config().at("attacker_module");
	if(const auto run_it = attack_module_maps::run_map.find(module_name); run_it != attack_module_maps::run_map.end()) {
		run_it->second(*this);
	} else {
		log(LogLevel::DEBUG, "run function not set for {}", module_name.get<string>());
	}
	teardown_test();
	process_manager.write_log_all(END_tag);
	process_manager.stop_all();
}

void RunStatus::stats_test() const {
	const auto module_name = config().at("attacker_module");
	if(const auto run_it = attack_module_maps::stats_map.find(module_name);
		run_it != attack_module_maps::stats_map.end()) {
		run_it->second(*this);
	} else {
		log(LogLevel::DEBUG, "stats function not set for {}", module_name.get<string>());
	}
}

void RunStatus::teardown_test() {
	disable_external_aps();
	for(const auto &val: actors | views::values) { val->disconnect(); }
}

void RunStatus::disable_external_aps() {
	// whitebox may own several AP actors (ap + ap_5GHZ/ap_2_4GHZ) sharing ExternalConn
	// disable all its AP radios once, while SSH is alive
	unordered_set<ExternalConn *> seen;
	for(const auto &[name, actor]: actors) {
		if(!actor->conn || !actor->conn->is_connected()) { continue; }
		if(!seen.insert(actor->conn.get()).second) { continue; }
		try {
			actor->conn->disable_all_aps();
		} catch(const exception &e) {
			log(LogLevel::WARNING, "disable_all_aps failed for actor {}: {}", name, e.what());
		}
	}
}

static string csv_quote(const string &s) {
	string out;
	out.reserve(s.size() + 2);
	out += '"';
	for(const char c: s) {
		if(c == '"') { out += '"'; }
		out += c;
	}
	out += '"';
	return out;
}

static string csv_unquote(string s) {
	if(s.size() >= 2 && s.front() == '"' && s.back() == '"') {
		s = s.substr(1, s.size() - 2);
		for(size_t i = 0; i + 1 < s.size(); ++i) {
			if(s[i] == '"' && s[i + 1] == '"') { s.erase(i + 1, 1); }
		}
	}
	return s;
}

void write_actors_csv(const ActorMap &actors, ofstream &ofs) {
	ofs << "Type,ActorName,Interface,MAC,Driver,channel,json_obj" << endl;
	const string none = "<none>";
	for(const auto &[name, actor]: actors) {
		ofs << actor->get_or(SK::source, none) << MAP_CSV_SEP << name << MAP_CSV_SEP << actor->get_or(SK::iface, none)
			<< MAP_CSV_SEP << actor->get_or(SK::mac, none) << MAP_CSV_SEP << actor->get_or(SK::driver_name, none)
			<< MAP_CSV_SEP << actor->get_or(SK::channel, none) << MAP_CSV_SEP;
		ofs << csv_quote(actor->to_json().dump()) << endl;
	}
}

bool RunStatus::should_skip(const path &p) {
	if(p.string().ends_with(".schema.yaml")) { return true; }
	if(p.string().ends_with(".comp.yaml")) {
		return true; // component configs included by attacks, not standalone test cases
	}
	const auto rel = relative(p, ATTACK_CONFIG());
	const auto first = *rel.begin();
	if(first == "validator") { return true; }
	if(rel == "global_config.yaml") { return true; }
	if(p.extension() != ".yaml") { return true; }
	if(rel.string().contains("/validator/")) { return true; }
	if(rel.string().contains("/target/")) { return true; }
	return false;
}

unordered_map<string, string> RunStatus::scan_attack_configs(const CONFIG_TYPE ct) {
	unordered_map<string, string> t_map;
	const path attack_config_dir = root_dir() / "attack_config";
	if(!exists(attack_config_dir) || !is_directory(attack_config_dir)) { return t_map; }
	for(const auto &entry: recursive_directory_iterator(attack_config_dir)) {
		const auto &path = entry.path();
		string filename = path.filename().string();
		if(should_skip(entry.path())) { continue; }
		try {
			YAML::Node config = YAML::LoadFile(path.string());
			nlohmann::json config_json = yaml_to_json(config);
			if(!config_json.contains("name")) { throw config_err("Path {} has no valid name", path); }
			auto name = config["name"].as<string>();
			if(config_json.contains("config_type") && config_json.at("config_type") == "test_suite" &&
				ct == TEST_SUITE) {
				t_map[name] = path.string();
			} else if(ct == TEST && (!config_json.contains("config_type") || config_json.at("config_type") == "test")) {
				if(t_map.contains(name)) {
					throw config_err("Configs {} and {} have same name! ({})", t_map[name], path, name);
				}
				t_map[name] = path.string();
			}
		} catch(const YAML::Exception &e) {
			throw config_err("Invalid yaml {}:{}:{}: {}", path.string(), e.mark.line + 1, e.mark.column + 1, e.msg);
		}
	}
	return t_map;
}

optional<ActorPtr> RunStatus::actor(const string &actor_name) const {
	if(const auto it = actors.find(actor_name); it != actors.end()) { return it->second; }
	return nullopt;
}

ActorPtr &RunStatus::get_actor(const string &actor_name) {
	if(const auto it = actors.find(actor_name); it != actors.end()) { return it->second; }
	throw config_err("Actor {} not found in actors map", actor_name);
}

const ActorPtr &RunStatus::get_actor(const string &actor_name) const {
	if(const auto it = actors.find(actor_name); it != actors.end()) { return it->second; }
	throw config_err("Actor {} not found in actors map", actor_name);
}

optional<observer::ObserverPtr> RunStatus::observer(const string &observer_name) const {
	if(const auto it = observers.find(observer_name); it != observers.end()) { return it->second; }
	return nullopt;
}

observer::ObserverPtr &RunStatus::get_observer(const string &observer_name) {
	if(const auto it = observers.find(observer_name); it != observers.end()) { return it->second; }
	throw config_err("Observer {} not found in observers map", observer_name);
}

const observer::ObserverPtr &RunStatus::get_observer(const string &observer_name) const {
	if(const auto it = observers.find(observer_name); it != observers.end()) { return it->second; }
	throw config_err("Observer {} not found in observers map", observer_name);
}

void RunStatus::print_test_list() {
	auto tests = scan_attack_configs(TEST);
	if(tests.empty()) {
		cout << "In program are not any tests" << endl;
		return;
	}
	for(const auto &[name, path]: tests) { cout << "Test: " << name << " -> " << path << endl; }
}

void RunStatus::start_observers(const ObserverRunPolicy policy) {
	for(const auto &observer: observers | views::values) {
		try {
			observer->start(*this);
		} catch(const run_err &) {
			if(policy == ObserverRunPolicy::THROW) { throw; }
		}
	}
}

string RunStatus::findConfigByTestName(const string &name) {
	if(auto tests = scan_attack_configs(); tests.contains(name)) { return tests[name]; }
	throw config_err("Unknown test name: " + name + ", Isn't it test suite?");
}

void RunStatus::log_events(vector<unique_ptr<GraphElements>> &elements,
	initializer_list<tuple<actor_name_t, pattern_t, label_t, color_t>> event_d,
	const optional<TimeWindow> &window) const {
	for(auto &[actor, pattern, label, color]: event_d) {
		elements.push_back(make_unique<EventLines>(get_time_logs(*this, actor, pattern, window), label, color));
	}
}

//FIXME strictly connected to actors names from config -> move actor names to some constants?
void RunStatus::log_events(vector<unique_ptr<GraphElements>> &elements, const set<EVENT_SET> &event_sets) const {
	const TimeWindow window{ get_tag_time(combined_log(), START_tag), get_tag_time(combined_log(), END_tag) };
	if(event_sets.contains(DISCONNECT)) {
		//throw error of actors not found
		get_actor("ap");
		get_actor("client");
		log_events(elements,
			{
				{ "ap", "did not acknowledge", "ACK_fail", "red" },
				{ "ap", "AP-STA-DISCONNECTED", "AP DISCONN", "red" },
				{ "client", "CTRL-EVENT-DISCONNECTED", "DISCONN", "red" },
			},
			window);
	}
	if(event_sets.contains(CONNECT)) {
		//throw error of actors not found
		get_actor("ap");
		get_actor("client");
		log_events(elements,
			{
				{ "client", "CTRL-EVENT-CONNECTED", "CONN", "green" },
				{ "ap", "EAPOL-4WAY-HS-COMPLETED", "4Way", "green" },
			},
			window);
	}
	if(event_sets.contains(TESTER_TAGS)) {
		log_events(elements,
			{
				{ COMBINED, START_tag, "START", "black" },
				{ COMBINED, END_tag, "END", "black" },
				{ COMBINED, ATTACK_START_tag, escape_tex("attack_start"), "black" },
				{ COMBINED, ATTACK_STOP_tag, escape_tex("attack_stop"), "black" },
			});
	}
}

void RunStatus::save_result(const nlohmann::json &j) const {
	const path p = run_folder() / RESULT_NAME;
	ofstream f(p);
	if(!f.is_open()) { throw stats_err("Cannot write {}", RESULT_NAME); }
	f << j.dump(2) << "\n";
	f.close();
	if(!f.good()) { throw stats_err("Failed to write {}: {}", RESULT_NAME, strerror(errno)); }
	set_public_perms(p);
}

void RunStatus::save_actor_interface_mapping() const {
	if(_run_folder.empty()) {
		log(LogLevel::WARNING, "save_actor_interface_mapping: run_folder not set");
		return;
	}
	const string path = _run_folder / MAPPING_CSV;
	ofstream ofs(path, ios::out | ios::trunc);
	if(!ofs) {
		log(LogLevel::ERROR, "Failed to open {} for writing CSV mapping", path);
		return;
	}
	write_actors_csv(actors, ofs);
	ofs.close();
	set_public_perms(path);
	log(LogLevel::INFO, "Actor/interface mapping written to CSV: {}", path);
}

void RunStatus::load_actor_interface_mapping() {
	const string csv_path = _run_folder / MAPPING_CSV;
	ifstream ifs(csv_path);
	if(!ifs) {
		log(LogLevel::WARNING, "load_actor_interface_mapping: mapping.csv not found: {}", csv_path);
		return;
	}
	string line;
	getline(ifs, line); // skip header: source,actor_name,iface,mac,driver,channel,json_obj
	while(getline(ifs, line)) {
		if(line.empty()) { continue; }
		// json_obj (field 7) may contain commas - locate only the first 6
		auto npos = string::npos;
		auto next = [&](const size_t from) { return line.find(',', from); };
		size_t c1 = next(0);
		size_t c2 = c1 != npos ? next(c1 + 1) : npos;
		size_t c6 = c2;
		for(int i = 0; i < 4 && c6 != npos; ++i) { c6 = next(c6 + 1); }
		if(c2 == npos || c6 == npos) {
			log(LogLevel::WARNING, "load_actor_interface_mapping: malformed row, skipping");
			continue;
		}
		const string actor_name = line.substr(c1 + 1, c2 - c1 - 1);
		const string json_str = csv_unquote(line.substr(c6 + 1));
		const auto j = nlohmann::json::parse(json_str, nullptr, false);
		if(j.is_discarded()) {
			log(LogLevel::WARNING, "load_actor_interface_mapping: invalid JSON for actor '{}'", actor_name);
			continue;
		}
		auto actor = Actor_config::create(j);
		actor->set(SK::actor_name, actor_name);
		actors.emplace(actor_name, ActorPtr(actor));
	}
	log(LogLevel::INFO, "Loaded {} actors from {}", actors.size(), csv_path);
}

void RunStatus::write_done() const {
	const path done_file = run_folder() / DONE_FILE;
	ofstream done_log(done_file, ios::out | ios::trunc);
	if(!done_log.is_open()) { throw run_err("Cannot write {}: {}", DONE_FILE, strerror(errno)); }
	done_log << "commit: " << GIT_COMMIT_HASH << "\n";
	done_log << "date:   " << current_timestamp() << "\n";
	done_log << "kernel: " << kernel_version() << "\n";
	const auto boot_profile = kernel_boot_profile();
	done_log << "kernel_profile: " << (boot_profile.empty() ? "current" : boot_profile) << "\n";
	done_log << "target_kernel: " << run_config().get_target_kernel() << "\n";
	done_log.close();
	if(!done_log.good()) { throw run_err("Failed to write {}: {}", DONE_FILE, strerror(errno)); }
	set_public_perms(done_file);
}

nlohmann::json RunStatus::load_result() const {
	const path p = run_folder() / RESULT_NAME;
	ifstream f(p);
	if(!f.is_open()) { throw stats_err(RESULT_NAME + " not found"); }
	return nlohmann::json::parse(f);
}
}
