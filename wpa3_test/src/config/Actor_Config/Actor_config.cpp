#include "config/Actor_Config/Actor_config.h"
#include "config/Actor_Config/ActorPtr.h"
#include "config/Actor_Config/Actor_Config_external.h"
#include "config/Actor_Config/Actor_Config_internal.h"
#include "config/Actor_Config/Actor_Config_sim.h"
#include "config/Actor_Config/actor_keys.h"
#include "default.h"
#include "ex_program/external_actors/ExternalConn.h"
#include "logger/error_log.h"
#include "system/hw_capabilities.h"
#include <net/if.h>
#include <iostream>
#include <sstream>
namespace wpa3_tester{
using namespace std;
using json = nlohmann::json;
string Actor_config::operator[](const string &key) const {
	if(const auto k = sk_cast(key); k.has_value()) {
		const auto &v = (*this)[*k];
		if(!v.has_value()) throw config_err("Actor_config: key '" + key + "' has no value");
		return *v;
	}
	throw config_err("Actor_config: unknown string key '" + key + "'");
}
Actor_config::Actor_config(const json &actor_j, string source) {
	if(!source.empty()) set(SK::source, source);
	if(actor_j.contains("selection") && actor_j.at("selection").is_object()) {
		const auto &sel = actor_j.at("selection");
		for(const auto k: sk_keys()) {
			const auto name = string(sk_name(k));
			if(!sel.contains(name)) continue;
			if(sel[name].is_string()) {
				this->set(k, sel[name].get<string>());
			} else if(sel[name].is_number()) {
				this->set(k, to_string(sel[name].get<int>()));
			} else if(sel[name].is_array() && k == SK::driver_name) {
				string joined;
				for(const auto &v: sel[name]) {
					if(!joined.empty()) joined += CSV_SEP;
					joined += v.get<string>();
				}
				this->set(k, joined);
			}
		}
		if(sel.contains("condition") && sel.at("condition").is_array()) {
			for(const auto &cond: sel.at("condition")) {
				auto raw = cond.get<string>();
				const bool negated = raw.starts_with('!');
				const auto name = negated ? raw.substr(1) : raw;
				if(const auto k = bk_cast(name); k.has_value()) (*this)[*k] = !negated;
			}
		}
	}
	if(actor_j.contains("netns")) set(SK::netns, actor_j.at("netns").get<string>());
	if(actor_j.contains("source")) set(SK::source, actor_j.at("source").get<string>());
	if(actor_j.contains("ip_addr")) set(SK::ip_addr, actor_j.at("ip_addr").get<string>());
	if(actor_j.contains("sniff_iface")) set(BK::sniff_iface, actor_j.at("sniff_iface").get<bool>());
	if((*this)[SK::source].has_value() && !is_WB() && !(*this)[SK::mac].has_value() &&
		(*this)[SK::permanent_mac].has_value()) {
		set(SK::mac, (*this)[SK::permanent_mac]);
	}
}
Actor_config::~Actor_config() {
	if(conn && conn.use_count() == 1) conn->disconnect();
}
bool Actor_config::matches(const Actor_config &offer) const {
	for(const auto k: sk_keys()) {
		const auto &required = (*this)[k];
		if(!required.has_value()) continue;
		const auto &offered = offer[k];
		if(!offered.has_value()) continue;
		if(k == SK::driver_name && required->contains(CSV_SEP)) {
			bool any = false;
			stringstream ss(*required);
			string tok;
			while(getline(ss, tok, CSV_SEP)) {
				if(tok == *offered) {
					any = true;
					break;
				}
			}
			if(!any) return false;
		} else {
			if(required != offered) return false;
		}
	}
	// sniff need monitor mode
	if(get_or(BK::sniff_iface, false) && !offer.get_or(BK::monitor, false)) return false;
	return ranges::all_of(bk_keys(), [&](const auto k) {
		const auto &required = (*this)[k];
		if(!required.has_value()) return true;
		const auto &offered = offer[k];
		if(!offered.has_value()) return true;
		return required == offered;
	});
}
Actor_config &Actor_config::operator+=(const Actor_config &other) {
	for(const auto k: sk_keys()) {
		const auto &val = other[k];
		if(!val.has_value()) continue;
		auto &mine = (*this)[k];
		if(!mine.has_value()) {
			mine = val;
		} else if(mine != val) {
			throw run_err(
				"Actor_config conflict on key '" + string(sk_name(k)) + "': '" + *mine + "' vs '" + *val + "'");
		}
	}
	for(const auto k: bk_keys()) {
		const auto &val = other[k];
		if(!val.has_value()) continue;
		auto &mine = (*this)[k];
		if(!mine.has_value()) {
			mine = val;
		} else if(mine != val) {
			throw run_err("Actor_config conflict on bool key '" + string(bk_name(k)) + "'");
		}
	}
	return *this;
}
void Actor_config::set(const SK key, const optional<string> &new_value) {
	if((key == SK::mac || key == SK::permanent_mac) && new_value.has_value()) {
		string mac_lower = new_value.value();
		ranges::transform(mac_lower, mac_lower.begin(), [](const unsigned char c) { return tolower(c); });
		(*this)[key] = mac_lower;
		return;
	}
	(*this)[key] = new_value;
}
void Actor_config::set(const BK key, const optional<bool> &new_value) { (*this)[key] = new_value; }
void Actor_config::set(const vector<SK> &keys, const optional<string> &new_value) {
	for(const auto k: keys) set(k, new_value);
}
void Actor_config::set(const vector<BK> &keys, const optional<bool> &new_value) {
	for(const auto k: keys) set(k, new_value);
}
void Actor_config::set(const ActorPtr &source, const ParamFilter &filter) {
	for(const auto k: filter.first) set(k, (*source)[k]);
	for(const auto k: filter.second) set(k, (*source)[k]);
}
void Actor_config::set(const ActorPtr &source, const SK key) {
	if((*source)[key].has_value()) set(key, (*source)[key]);
}
void Actor_config::set(const ActorPtr &source, const BK key) {
	if((*source)[key].has_value()) set(key, (*source)[key]);
}
optional<string> &Actor_config::operator[](SK key) {
	//driver
	if(key == SK::driver_name) return _driver.driver_name;
	if(key == SK::driver_hash) return _driver.driver_hash;
	if(key == SK::module_hash) return _driver.module_hash;
	return str_vals[static_cast<size_t>(key)];
}
const optional<string> &Actor_config::operator[](SK key) const {
	//driver
	if(key == SK::driver_name) return _driver.driver_name;
	if(key == SK::driver_hash) return _driver.driver_hash;
	if(key == SK::module_hash) return _driver.module_hash;
	return str_vals[static_cast<size_t>(key)];
}
optional<bool> &Actor_config::operator[](BK key) { return bool_vals[static_cast<size_t>(key)]; }
const optional<bool> &Actor_config::operator[](BK key) const { return bool_vals[static_cast<size_t>(key)]; }
string Actor_config::get(const SK key) const {
	const auto &v = (*this)[key];
	if(!v.has_value()) throw config_err("Actor_config: key '" + string(sk_name(key)) + "' has no value");
	return *v;
}
bool Actor_config::get(const BK key) const {
	const auto &v = (*this)[key];
	if(!v.has_value()) throw config_err("Actor_config: bool key '" + string(bk_name(key)) + "' has no value");
	return *v;
}
//helpers
string Actor_config::get_iface_name(const string &prefix, const string &suffix) const {
	const auto max_base = IFNAMSIZ - 1 - static_cast<int>(prefix.size()) - static_cast<int>(suffix.size());
	if(max_base <= 0) throw config_err("get_iface_name: prefix+suffix '" + prefix + "'/'" + suffix + "' too long for IFNAMSIZ");
	return prefix + get(SK::iface).substr(0, max_base) + suffix;
}
string Actor_config::get_ap_iface() const { return get_iface_name(AP_IFACE_PREFIX); }
string Actor_config::get_mon_iface() const { return get_iface_name(MONITOR_IFACE_PREFIX); }
auto Actor_config::is(const SK key, const std::string &str_value) const -> bool {
	if(key == SK::source && str_value != "internal" && str_value != "external" && str_value != "simulation") {
		log(LogLevel::ERROR, "is(source): invalid value '{}'", str_value);
		assert(false && "is(source): must be internal/external/simulation");
	}
	return get(key) == str_value;
}
string Actor_config::get_or(const SK key, string default_val) const {
	const auto &v = (*this)[key];
	return v.value_or(std::move(default_val));
}
bool Actor_config::get_or(const BK key, const bool default_val) const {
	const auto &v = (*this)[key];
	return v.value_or(default_val);
}
string Actor_config::to_str(const ParamFilter *filter) const {
	string result;
	bool first = true;
	const auto visit_sk = [&](const SK k) {
		const auto &v = (*this)[k];
		if(!v.has_value()) return;
		if(!first) result += ", ";
		result += string(sk_name(k)) + "=" + *v;
		first = false;
	};
	if(filter) {
		for(const SK k: filter->first) visit_sk(k);
	}else {
		for(const SK k: sk_keys()) visit_sk(k);
	}
	vector<string> conds;
	const auto visit_bk = [&](const BK k) {
		const auto &v = (*this)[k];
		if(!v.has_value()) return;
		conds.push_back(*v ? string(bk_name(k)) : "!" + string(bk_name(k)));
	};
	if(filter) {
		for(const BK k: filter->second) visit_bk(k);
	}else {
		for(const BK k: bk_keys()) visit_bk(k);
	}
	if(!conds.empty()) {
		result += " [";
		for(size_t i = 0; i < conds.size(); ++i) {
			if(i > 0) result += ", ";
			result += conds[i];
		}
		result += ']';
	}
	return result;
}
json Actor_config::to_json(const ParamFilter *filter) const {
	json sel = json::object();
	const auto visit_sk = [&](const SK k) {
		if(k == SK::netns || k == SK::source) return;
		const auto &v = (*this)[k];
		if(v.has_value()) sel[string(sk_name(k))] = *v;
	};
	if(filter)
		for(const SK k: filter->first) visit_sk(k);
	else
		for(const SK k: sk_keys()) visit_sk(k);
	json conditions = json::array();
	const auto visit_bk = [&](const BK k) {
		const auto &v = (*this)[k];
		if(!v.has_value()) return;
		auto name = string(bk_name(k));
		conditions.push_back(*v ? name : "!" + name);
	};
	if(filter)
		for(const BK k: filter->second) visit_bk(k);
	else
		for(const BK k: bk_keys()) visit_bk(k);
	if(!conditions.empty()) sel["condition"] = conditions;
	json result = json::object();
	result["selection"] = sel;
	if(!filter) {
		if((*this)[SK::netns].has_value()) result["netns"] = *(*this)[SK::netns];
		if((*this)[SK::source].has_value()) result["source"] = *(*this)[SK::source];
	}
	return result;
}
json Actor_config::hw_info_caps_to_flat_json() const {
	json j = json::object();
	for(const auto sk: sk_keys()) {
		if(!HwInfo::is_hw_info(sk)) continue;
		const auto &v = (*this)[sk];
		if(v.has_value()) j[string(sk_name(sk))] = *v;
	}
	for(const auto bk: bk_keys()) {
		if(!HwInfo::is_hw_info(bk)) continue;
		const auto &v = (*this)[bk];
		if(v.has_value()) j[string(bk_name(bk))] = *v;
	}
	return j;
}
void Actor_config::caps_from_flat_json(const json &j) {
	for(const auto k: bk_keys()) {
		if(!HwInfo::is_hw_info(k)) continue;
		const auto name = string(bk_name(k));
		if(j.contains(name) && j.at(name).is_boolean()) (*this)[k] = j.at(name).get<bool>();
	}
}
void Actor_config::print_ActorMap(const string &title, const vector<ActorPtr> &actors) {
	cout << title << ":\n";
	for(size_t i = 0; i < actors.size(); ++i) cout << "[" << i << "] " << actors[i]->to_str() << "\n";
	cout << flush;
}
void Actor_config::print_ActorMap(const string &title, const ActorMap &actors) {
	cout << title << ":\n";
	for(const auto &[key, actor_ptr]: actors) {
		const ActorPtr actor = actor_ptr;
		const auto &host = actor[SK::whitebox_host];
		cout << "[" << key << "] " << (host.has_value() ? *host : "Actor_" + key) << " " << actor->to_str() << "\n";
	}
	cout << flush;
}
bool Actor_config::is_WB() const {
	return get(SK::source) == "simulation" || get(SK::source) == "internal" || is_external_WB();
}
bool Actor_config::is_external_WB() const {
	return get(SK::source) == "external" &&
		((*this)[SK::whitebox_host].has_value() || (*this)[SK::whitebox_ip].has_value());
}
bool Actor_config::monitor_needed() const {
	return get_or(BK::monitor, false) || get_or(BK::active_monitor, false) || get_or(BK::control_monitor, false);
}
void Actor_config::disconnect() {
	if(!conn) return;
	conn->disable_actor(ActorPtr(shared_from_this()));
	conn->disconnect();
}
shared_ptr<Actor_config> Actor_config::create(const json &j) {
	const auto source = j.at("source").get<string>();
	if(source == "simulation") return make_shared<Actor_Config_sim>(j);
	if(source == "external") return make_shared<Actor_Config_external>(j);
	return make_shared<Actor_Config_internal>(j);
}
}
