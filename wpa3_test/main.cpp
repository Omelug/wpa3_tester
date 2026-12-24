#include <argparse/argparse.hpp>
#include <fcntl.h>
#include <iostream>
#include <sys/file.h>
#include <unistd.h>
#include <yaml-cpp/yaml.h>

#include "config/RunStatus.h"
#include "config/global_config.h"
#include "default.h"

#include "config/RunSuiteStatus.h"
#include "interrupt.h"
#include "logger/error_log.h"
#include "setup/config_parser.h"

using namespace wpa3_tester;
using namespace std;
using namespace filesystem;

void parse_arguments(argparse::ArgumentParser &program, const int argc, char *argv[]) {
	// test
	program.add_argument("--test").help("Find name by test").metavar("NAME");

	program.add_argument("--test_list").help("List all named tests").implicit_value(true).default_value(false);

	// test suites
	program.add_argument("--test_suite").help("Find name by test suite").metavar("NAME");

	program.add_argument("--test_suite_list")
		.help("List all named test suites")
		.implicit_value(true)
		.default_value(false);

	// direct config
	program.add_argument("--config").help("Path to config file of test run").metavar("PATH");

	// helper for host-side kernel profile switching (prints resolved target_kernel)
	program.add_argument("--print_target_kernel")
		.help("Print target_kernel from resolved config and exit")
		.implicit_value(true)
		.default_value(false);

	try {
		program.parse_args(argc, argv);
	} catch(const run_err &err) { throw config_err(err.what()); }

	if(program.get<bool>("--test_list") && program.get<bool>("--test_suite_list")) {
		throw config_err("Cant use both lists");
	}
	const bool has_config = program.present<string>("--config").has_value();
	const bool has_test = program.present<string>("--test").has_value();
	const bool has_suite = program.present<string>("--test_suite").has_value();
	if(has_config && (has_test || has_suite)) { throw config_err("Can't combine --config with --test/--test_suite"); }
}

static void print_target_kernel(const argparse::ArgumentParser &program) {
	string config_path;
	bool is_suite = false;
	if(const auto config = program.present<string>("--config")) {
		config_path = config.value();
		const YAML::Node node = YAML::LoadFile(config_path);
		const auto json = yaml_to_json(node);
		is_suite = json.contains("config_type") && json.at("config_type") == "test_suite";
	} else if(const auto suite = program.present<string>("--test_suite")) {
		config_path = RunSuiteStatus::findConfigByTestSuiteName(suite.value());
		is_suite = true;
	} else if(const auto test = program.present<string>("--test")) {
		config_path = RunStatus::findConfigByTestName(test.value());
	} else {
		throw config_err("--print_target_kernel requires --test, --test_suite or --config");
	}
	Run_Config rc;
	if(is_suite) {
		parse_run_config(RunSuiteStatus::config_validation(config_path), rc);
	} else {
		parse_run_config(RunStatus::config_validation(config_path), rc);
	}
	rc.merge_from(get_global_run_config());
	cout << rc.get_target_kernel() << '\n';
}

static void solve_arguments(const argparse::ArgumentParser &program) {
	//-----------  prints
	if(program.get<bool>("--test_list")) {
		if(const auto testName = program.present<string>("--test")) {
			const auto tests = RunStatus::scan_attack_configs(TEST);
			if(tests.empty()) {
				cout << "In program are not any tests" << endl;
				return;
			}
			cout << "Test: " << testName.value() << " -> " << tests.at(testName.value()) << '\n';
		} else if(const auto testSuiteName = program.present<string>("--test_suite")) {
			RunSuiteStatus::print_tests_in_suite(testSuiteName.value());
		} else {
			RunStatus::print_test_list();
		}
	}
	if(program.get<bool>("--test_suite_list")) {
		if(const auto testSuiteName = program.present<string>("--test_suite")) {
			const auto tests = RunStatus::scan_attack_configs(TEST_SUITE);
			if(tests.empty()) {
				cout << "In program are not any tests" << endl;
				return;
			}
			cout << "Test-suite: " << testSuiteName.value() << " -> " << tests.at(testSuiteName.value()) << endl;
		} else {
			RunSuiteStatus::print_test_suite_list();
		}
	}

	if(const auto config_path = program.present<string>("--config")) {
		//const bool only_stats = program.get<bool>("--only_stats");
		YAML::Node config = YAML::LoadFile(config_path.value());
		if(nlohmann::json config_json = yaml_to_json(config);
			config_json.contains("config_type") && config_json.at("config_type") == "test_suite") {
			RunSuiteStatus rss(config_path.value());
			rss.execute();
		} else {
			RunStatus rs(config_path.value());
			rs.execute();
		}
	}

	if(const auto testName = program.present<string>("--test")) {
		if(!program.present<string>("--test_suite")) {
			string test_config = RunStatus::findConfigByTestName(testName.value());
			RunStatus rs(test_config, testName.value());
			rs.execute();
		}
	}

	if(const auto testSuiteName = program.present<string>("--test_suite")) {
		string test_config = RunSuiteStatus::findConfigByTestSuiteName(testSuiteName.value());
		RunSuiteStatus rss(test_config, testSuiteName.value());
		//rss.only_stats = program.get<bool>("--only_stats");
		if(const auto testName = program.present<string>("--test")) {
			rss.execute(testName.value());
		} else {
			rss.execute();
		}
	}
}

int main(const int argc, char *argv[]) {
	setup_signals();

	argparse::ArgumentParser program(TESTER_NAME, "1.0");
	parse_arguments(program, argc, argv);
	if(program.get<bool>("--print_target_kernel")) {
		try {
			print_target_kernel(program);
		} catch(const exception &e) {
			cerr << "Error: " << e.what() << endl;
			return 1;
		}
		return 0;
	}
	if(geteuid() != 0) {
		cerr << "Error: must be run as root (sudo)" << endl;
		return 1;
	}

	// lock file for tester (to not run 2 testers at same time)
	const int lock_fd = open("/tmp/wpa3_tester.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0666);
	if(lock_fd >= 0 && flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
		cerr << "Error: another wpa3_tester instance is already running "
				"(lock /tmp/wpa3_tester.lock)"
			 << endl;
		return 1;
	}

	solve_arguments(program);
	return 0;
}
