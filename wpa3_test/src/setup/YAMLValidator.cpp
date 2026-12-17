#include "setup/YAMLValidator.h"
#include "logger/error_log.h"
#include "setup/config_parser.h"
#include <filesystem>
#include <nlohmann/json-schema.hpp>
#include <sstream>
using namespace std;
using namespace filesystem;
using namespace nlohmann;
static string ptr_to_schema_path(const json::json_pointer &ptr) {
	string schema_path;
	stringstream ss(ptr.to_string());
	string token;
	while (getline(ss, token, '/')) {
		if (token.empty()) continue;
		for (size_t p = 0; (p = token.find("~1", p)) != string::npos; p++) token.replace(p, 2, "/");
		for (size_t p = 0; (p = token.find("~0", p)) != string::npos; p++) token.replace(p, 2, "~");
		schema_path += "/properties/" + token;
	}
	return schema_path;
}
void DetailedSchemaErrorHandler::error(const json::json_pointer &ptr, const json &instance, const string &message) {
	basic_error_handler::error(ptr, instance, message);
	ostringstream ss;
	const string path_str = ptr.empty() ? "/" : ptr.to_string();
	ss << "\n[Validation Error]";
	const auto it = line_map_.find(path_str);
	if(it != line_map_.end() && it->second.line >= 0) {
		ss << "\n  File Location: " << filename_ << ":" << (it->second.line + 1) << ":" << (it->second.column + 1);
	}
	ss << "\n  Path: " << path_str;
	ss << "\n  Details: " << message;
	if(!instance.is_null() && !instance.is_object() && !instance.is_array()) {
		ss << "\n  Provided Value: " << instance.dump();
	}
	const auto deep = extract_deep_errors(ptr, instance, message);
	if(!deep.empty()) {
		for(const auto &d: deep) { ss << "\n  " << d; }
	} else {
		const string custom_err = extract_custom_error(ptr);
		if(!custom_err.empty()) { ss << "\n  " << custom_err; }
	}
	formatted_errors_.push_back(ss.str());
}
string DetailedSchemaErrorHandler::extract_custom_error(const json::json_pointer &ptr) const {
	try {
		if(ptr.empty()) { return ""; }
		const string schema_path = ptr_to_schema_path(ptr);
		if(schema_path.empty()) { return ""; }
		const json::json_pointer schema_ptr(schema_path);
		if(root_schema_.contains(schema_ptr)) {
			const auto &target_node = root_schema_[schema_ptr];
			if(target_node.contains("errorMessage")) {
				return "Rule Violation: " + target_node["errorMessage"].get<string>();
			}
			if(target_node.contains("description")) {
				return "Description: " + target_node["description"].get<string>();
			}
		}
	} catch(const exception &e) { log(wpa3_tester::LogLevel::DEBUG, "extract_custom_error: schema pointer lookup failed for {}: {}", ptr.to_string(), e.what()); }
	return "";
}
vector<string> DetailedSchemaErrorHandler::extract_deep_errors(
	const json::json_pointer &ptr, const json &instance, const string &message) const {
	vector<string> results;
	const string needle = "validation failed for additional property '";
	const size_t pos = message.find(needle);
	if(pos == string::npos) { return results; }
	const size_t name_start = pos + needle.size();
	const size_t name_end = message.find('\'', name_start);
	if(name_end == string::npos) { return results; }
	const string prop_name = message.substr(name_start, name_end - name_start);
	if(!instance.is_object() || !instance.contains(prop_name)) { return results; }
	const json &prop_value = instance[prop_name];
	const string schema_path = ptr_to_schema_path(ptr) + "/additionalProperties";
	const json::json_pointer ap_ptr(schema_path);
	if(!root_schema_.contains(ap_ptr)) { return results; }
	// Resolve local $ref (e.g. '#/$defs/Actor')
	const json *resolved = &root_schema_[ap_ptr];
	if(resolved->contains("$ref")) {
		const string &ref = (*resolved)["$ref"].get<string>();
		if(!ref.empty() && ref[0] == '#') {
			const json::json_pointer ref_ptr(ref.substr(1));
			if(root_schema_.contains(ref_ptr)) { resolved = &root_schema_[ref_ptr]; }
		}
	}
	// re-validate prop_value to recover the specific failing field path
	// embed $defs so internal $refs resolve
	struct collecting_err: error_handler {
		struct entry {
			json::json_pointer ptr;
			string message;
		};
		vector<entry> errors;
		void error(const json::json_pointer &p, const json &, const string &m) override { errors.push_back({ p, m }); }
	} ceh;
	json combined = *resolved;
	if(root_schema_.contains("$defs")) { combined["$defs"] = root_schema_["$defs"]; }
	const json_schema::json_validator tmp_validator(combined, YAMLValidator::make_loader(schema_dir_));
	tmp_validator.validate(prop_value, ceh);
	for(const auto &e: ceh.errors) {
		if(e.ptr.empty()) {
			continue; // root-level (allOf/oneOf failures) - covered by allOf scan below
		}
		results.push_back("In '" + prop_name + "' at " + e.ptr.to_string() + ": " + e.message);
	}
	if(resolved->contains("allOf")) {
		for(const auto &item: (*resolved)["allOf"]) {
			json_schema::json_validator temp_v(item);
			const json &copy = prop_value;
			basic_error_handler eh;
			temp_v.validate(copy, eh);
			if(!eh) { continue; }
			string err_msg;
			if(item.contains("errorMessage") && item["errorMessage"].is_string()) {
				err_msg = item["errorMessage"].get<string>();
			} else if(item.contains("then") && item["then"].contains("errorMessage") &&
				item["then"]["errorMessage"].is_string()) {
				err_msg = item["then"]["errorMessage"].get<string>();
			}
			if(!err_msg.empty()) { results.push_back("Rule Violation: " + err_msg); }
		}
	}
	return results;
}
YAMLValidator::YAMLValidator(const path &schema_path) {
	schema_dir_ = schema_path.parent_path();
	r_schema = wpa3_tester::yaml_to_json(YAML::LoadFile(schema_path.string()));
	const auto &ext = r_schema.contains("$extends") ? r_schema["$extends"] : json{};
	if(ext.is_string() || ext.is_array()) {
		std::vector hierarchy = { absolute(schema_path).string() };
		r_schema = wpa3_tester::resolve_extends(r_schema, schema_dir_, hierarchy);
	}
	validator = json_validator(r_schema, make_loader(schema_dir_));
}
void YAMLValidator::validate(
	json &current_node, const unordered_map<string, YAML::Mark> &line_map, const string &filename) const {
	DetailedSchemaErrorHandler err_handler(r_schema, filename, line_map, schema_dir_);
	const auto patch = validator.validate(current_node, err_handler);
	if(err_handler) { throw wpa3_tester::setup_err("Config error: {} \n", err_handler.get_summary()); }
	current_node = current_node.patch(patch);
}
json_schema::schema_loader YAMLValidator::make_loader(const path &schema_dir) {
	return [schema_dir](const json_uri &uri, json &schema) {
		const string &p = uri.path();
		const string clean_p = !p.empty() && p[0] == '/' ? p.substr(1) : p;
		const path ref_path = weakly_canonical(schema_dir / clean_p);
		if(!exists(ref_path)) { throw wpa3_tester::run_err("Schema not found: {}", ref_path); }
		schema = wpa3_tester::yaml_to_json(YAML::LoadFile(ref_path.string()));
	};
}
