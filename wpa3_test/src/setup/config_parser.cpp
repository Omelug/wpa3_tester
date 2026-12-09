#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>
#include "config/RunStatus.h"
#include "config/global_config.h"
#include "logger/error_log.h"
#include "logger/log.h"
#include "setup/YAMLValidator.h"
#include "system/firmware/ath9k_htc.h"
#include "system/utils.h"

namespace wpa3_tester {
using namespace std;
using json = nlohmann::json;
using YNode = YAML::Node;
using namespace filesystem;

static json scalar_to_json(const YNode &node) {
	if(node.Tag() == "!") return node.as<string>();
	bool b; int64_t i; double d;
	if(YAML::convert<bool>::decode(node, b))    return b;
	if(YAML::convert<int64_t>::decode(node, i)) return i;
	if(YAML::convert<double>::decode(node, d))  return d;
	return node.as<string>();
}

json yaml_to_json(const YNode &node) {

	if(node.IsScalar()) return scalar_to_json(node);
	if(node.IsSequence()) {
		auto j = json::array();
		for(auto const &item: node) j.push_back(yaml_to_json(item));
		return j;
	}
	if(node.IsMap()) {
		auto j = json::object();
		for(auto it = node.begin(); it != node.end(); ++it) { j[it->first.as<string>()] = yaml_to_json(it->second); }
		return j;
	}
	return {};
}

json yaml_to_json_with_marks(
	const YNode &node, const string &current_path, unordered_map<string, YAML::Mark> &line_map) {
	line_map[current_path.empty() ? "/" : current_path] = node.Mark();

	if(node.IsScalar()) return scalar_to_json(node);
	if(node.IsSequence()) {
		auto j = json::array();
		size_t index = 0;
		for(auto const &item: node)
			j.push_back(yaml_to_json_with_marks(item, current_path + "/" + to_string(index++), line_map));
		return j;
	}
	if(node.IsMap()) {
		auto j = json::object();
		for(auto it = node.begin(); it != node.end(); ++it) {
			const auto key = it->first.as<string>();
			string path = "/" + current_path;
			path += key;
			j[key] = yaml_to_json_with_marks(it->second, path, line_map);
		}
		return j;
	}
	return {};
}

void deep_merge(json &base, const json &patch) {
	for(const auto &[key, val]: patch.items()) {
		if(key == "$DELETE") {
			if(val.is_string()) {
				base.erase(val.get<string>());
			} else if(val.is_array()) {
				for(const auto &k: val) {
					if(k.is_string()) base.erase(k.get<string>());
				}
			}
		} else if(val.is_object() &&
			(val.contains("$UNION") || val.contains("$SUBTRACT") || val.contains("$INTERSECT"))) {
			if(!base.contains(key)) base[key] = json::array();
			json &arr = base[key];
			if(!arr.is_array()) { arr = json::array(); }
			if(val.contains("$UNION")) {
				for(const auto &item: val["$UNION"])
					if(ranges::find(arr, item) == arr.end()) arr.push_back(item);
			}
			if(val.contains("$SUBTRACT")) {
				const auto &sub = val["$SUBTRACT"];
				arr.erase(ranges::remove_if(arr, [&](const json &item) { return ranges::find(sub, item) != sub.end(); })
							  .begin(),
					arr.end());
			}
			if(val.contains("$INTERSECT")) {
				const auto &inter = val["$INTERSECT"];
				arr.erase(
					ranges::remove_if(arr, [&](const json &item) { return ranges::find(inter, item) == inter.end(); })
						.begin(),
					arr.end());
			}
		} else if(val.is_object() && base.contains(key) && base[key].is_object()) {
			deep_merge(base[key], val);
		} else if(val.is_null() && base.contains(key) && !base[key].is_null()) {
			// YAML empty block (key:\n  # all commented) parses as null - keep inherited
			// value; explicit removal uses $DELETE
		} else {
			base[key] = val;
		}
	}
}

json resolve_extends(json current_node, const path &base_dir, vector<string> &hierarchy, const bool is_child = false) {
	if(!current_node.is_object()) { return current_node; }

	// resolve $validator paths to be absolute (string or list)
	if(current_node.contains("$validator")) {
		if(current_node["$validator"].is_string()) {
			current_node["$validator"] = absolute(base_dir / current_node["$validator"].get<string>()).string();
		} else if(current_node["$validator"].is_array()) {
			for(auto &v: current_node["$validator"]) {
				if(v.is_string()) v = absolute(base_dir / v.get<string>()).string();
			}
		}
	}

	if(!current_node.contains("$extends")) {
		for(auto &[key, value]: current_node.items()) { value = resolve_extends(value, base_dir, hierarchy, true); }
		// Only strip $DELETE at file-root level (is_child=false).
		// Nested $DELETE must survive so deep_merge can act on it when
		// the enclosing file's $extends is processed.
		if(!is_child) current_node.erase("$DELETE");
		return current_node;
	}

	// normalize $extends to a list
	json extends_list;
	if(current_node["$extends"].is_string()) {
		extends_list = json::array({ current_node["$extends"] });
	} else if(current_node["$extends"].is_array()) {
		extends_list = current_node["$extends"];
	} else {
		throw config_err("'$extends' must be a string or list of strings");
	}
	current_node.erase("$extends");

	// resolve current node's own children relative to its base_dir first
	for(auto &[key, value]: current_node.items()) { value = resolve_extends(value, base_dir, hierarchy, true); }

	// merge all parents in order (later entries override earlier)
	json merged = json::object();
	for(const auto &ext_item: extends_list) {
		const path parent_path = absolute(base_dir / ext_item.get<string>());
		const string parent_path_str = parent_path.string();

		if(ranges::find(hierarchy, parent_path_str) != hierarchy.end()) {
			throw config_err("Circular inheritance detected! File already in hierarchy: " + parent_path_str);
		}

		hierarchy.push_back(parent_path_str);
		json parent_json = yaml_to_json(YAML::LoadFile(parent_path.string()));
		parent_json = resolve_extends(parent_json, parent_path.parent_path(), hierarchy);
		deep_merge(merged, parent_json);
		hierarchy.pop_back();
	}

	// apply root-level $DELETE: remove keys from merged before current overrides
	if(current_node.contains("$DELETE")) {
		const json del = current_node["$DELETE"];
		current_node.erase("$DELETE");
		if(del.is_string())
			merged.erase(del.get<string>());
		else if(del.is_array())
			for(const auto &k: del)
				if(k.is_string()) merged.erase(k.get<string>());
	}

	// current node overrides all parents (nested $DELETE in sub-objects handled by deep_merge)
	deep_merge(merged, current_node);
	return merged;
}

static void apply_global_vars(json &node, const json &vars) {
	if(node.is_string()) {
		const string s = node.get<string>();
		for(const auto &[key, val]: vars.items()) {
			if(s == gvar_PREFIX + key) {
				node = val;
				return;
			}
		}
		string result = s;
		bool changed = false;
		for(const auto &[key, val]: vars.items()) {
			const string ph = gvar_PREFIX + key;
			const string rep = val.is_string() ? val.get<string>() : val.dump();
			size_t pos = 0;
			while((pos = result.find(ph, pos)) != string::npos) {
				result.replace(pos, ph.size(), rep);
				pos += rep.size();
				changed = true;
			}
		}
		if(changed) node = result;
	} else if(node.is_object()) {
		for(auto &[key, val]: node.items())
			if(!key.starts_with('$')) apply_global_vars(val, vars);
	} else if(node.is_array()) {
		for(auto &el: node) apply_global_vars(el, vars);
	}
}

static void check_no_gvar(const json &node, const string &path = "") {
	if(node.is_string()) {
		if(node.get<string>().find(gvar_PREFIX) != string::npos)
			throw config_err("Unresolved {} placeholder at {}: {}", gvar_PREFIX, path, node.get<string>());
	} else if(node.is_object()) {
		for(const auto &[key, val]: node.items()) check_no_gvar(val, path + "/" + key);
	} else if(node.is_array()) {
		for(size_t i = 0; i < node.size(); ++i) check_no_gvar(node[i], path + "/" + to_string(i));
	}
}

json RunStatus::extends_recursive(const nlohmann::json &config_json, const path &config_path) {
	const path config_dir = config_path.parent_path();
	vector<string> hierarchy;
	// prevent self-extension: include the current config file in the hierarchy
	hierarchy.push_back(absolute(config_path).string());
	return resolve_extends(config_json, config_dir, hierarchy);
}

void RunStatus::validate_recursive(nlohmann::json &current_node, const path &base_dir) {
	if(current_node.is_object()) {
		if(current_node.contains("$validator")) {
			auto apply_validator = [&](const string &schema_file) {
				static unordered_map<string, YAMLValidator> cache;
				const string key = weakly_canonical(base_dir / schema_file).string();
				auto [it, ins] = cache.try_emplace(key, base_dir / schema_file);
				it->second.validate(current_node);
			};
			if(current_node.at("$validator").is_string()) {
				apply_validator(current_node.at("$validator").get<string>());
			} else if(current_node.at("$validator").is_array()) {
				// copy before the loop: validate() reassigns current_node, which invalidates iterators into it
				const json validator_list = current_node.at("$validator");
				for(const auto &v: validator_list) {
					if(v.is_string()) apply_validator(v.get<string>());
				}
			}
			current_node.erase("$validator");
		}

		for(auto &[key, value]: current_node.items()) { validate_recursive(value, base_dir); }
	} else if(current_node.is_array()) {
		for(auto &element: current_node) { validate_recursive(element, base_dir); }
	}
}

void save_yaml(const json &json_obj, const path &out_path) {
	const YAML::Node node = YAML::Load(json_obj.dump());
	auto force_block_style = [](auto &self, YAML::Node yaml_node) -> void {
		if(yaml_node.IsMap() || yaml_node.IsSequence()) {
			yaml_node.SetStyle(YAML::EmitterStyle::Block);
			for(auto it = yaml_node.begin(); it != yaml_node.end(); ++it) {
				if(yaml_node.IsMap()) {
					self(self, it->second);
				} else {
					self(self, *it);
				}
			}
		}
	};
	force_block_style(force_block_style, node);
	ofstream out(out_path);
	if(!out) throw run_err("Failed to open {} for writing", out_path);
	out << node << endl;
	out.close();
	set_public_perms(out_path);
	log(LogLevel::DEBUG, "Config saved to {}", out_path);
}

json RunStatus::config_validation(const path &config_path, const path &save_debug_dir) {
	json config_json;
	auto save_debug = [&] {
		if(save_debug_dir.empty()) return;
		error_code ec;
		create_directories(save_debug_dir, ec);
		save_yaml(config_json, save_debug_dir / "validation_error.yaml");
	};
	try {
		unordered_map<string, YAML::Mark> line_map;
		config_json = yaml_to_json_with_marks(YAML::LoadFile(config_path), "", line_map);

		// substitute global_variables before extends/validation
		auto &gcfg = get_global_config();
		if(gcfg.contains("global_variables") && gcfg.at("global_variables").is_object())
			apply_global_vars(config_json, gcfg.at("global_variables"));
		check_no_gvar(config_json);

		// extends, validators
		config_json = extends_recursive(config_json, config_path);
		validate_recursive(config_json, config_path.parent_path());

		//global validation
		static const YAMLValidator validator(root_dir() / "attack_config" / "validator" / "test_validator.schema.yaml");
		validator.validate(config_json, line_map, config_path.string());
		return config_json;
	} catch(const tester_error &) { save_debug(); throw; }
	  catch(const domain_error &e)     { save_debug(); throw config_err("Schema error: {}", e.what()); }
	  catch(const invalid_argument &e) { save_debug(); throw config_err("Error in config: {}", e.what()); }
	  catch(const exception &e)        { save_debug(); throw config_err("Config validation error: {}", e.what()); }
}

void RunStatus::ensure_requirement(const string &req) const {
	assert(req == "ath_masker" or req == "ath9k_noorder_change");
	if(req == "ath_masker") firmware::load_ath_masker(_run_config.get_install_req());
	if(req == "ath9k_noorder_change") firmware::load_ath9k_noorder_change();
}

void RunStatus::check_local_requirements() {
	set<string> all_requirements;

	if(_config.contains("requirements")) {
		const auto &reqs = _config.at("requirements");
		if(reqs.is_object() && reqs.contains("simple")) {
			for(const auto &req: reqs.at("simple")) {
				if(req.is_string()) all_requirements.insert(req.get<string>());
			}
		}
	}

	// per-actor requirements
	for(auto &[actor_name, actor_data]: _config.at("actors").items()) {
		if(!actor_data.contains("setup") || !actor_data.at("setup").contains("requirements")) continue;
		const auto &reqs = actor_data.at("setup").at("requirements");
		if(reqs.is_object() && reqs.contains("simple")) {
			for(const auto &req: reqs.at("simple"))
				if(req.is_string()) all_requirements.insert(req.get<string>());
		}
	}

	for(const auto &req: all_requirements) {
		log(LogLevel::INFO, "Found requirement: {}", req);
		ensure_requirement(req);
	}
}

}
