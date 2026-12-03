#pragma once
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace wpa3_tester {

struct described_bool {
	struct pair_t {
		std::optional<bool> value;
		std::string description;
	};
	std::vector<pair_t> pairs;

	described_bool &operator+=(pair_t p) {
		if(p.value.has_value()) { pairs.push_back(std::move(p)); }
		return *this;
	}
	described_bool &operator+=(const described_bool &other) {
		pairs.insert(pairs.end(), other.pairs.begin(), other.pairs.end());
		return *this;
	}

	[[nodiscard]] bool empty() const noexcept { return pairs.empty(); }
	[[nodiscard]] const pair_t &last() const { return pairs.back(); }
	[[nodiscard]] std::optional<bool> value() const { return pairs.empty() ? std::nullopt : pairs.back().value; }

	bool operator<(const described_bool &other) const { return value() < other.value(); }
	bool operator>(const described_bool &other) const { return value() > other.value(); }
	bool operator!=(const described_bool &other) const { return value() != other.value(); }
	bool operator==(const described_bool &other) const { return value() == other.value(); }
};

struct described_str {
	struct pair_t {
		std::string value;
		std::string description;
	};
	std::vector<pair_t> pairs;

	described_str &operator+=(pair_t p) {
		if(!p.value.empty()) { pairs.push_back(std::move(p)); }
		return *this;
	}

	[[nodiscard]] bool empty() const noexcept { return pairs.empty(); }
	[[nodiscard]] const pair_t &last() const { return pairs.back(); }
	[[nodiscard]] const std::string &value() const {
		static constexpr std::string empty_s;
		return pairs.empty() ? empty_s : pairs.back().value;
	}

	bool operator<(const described_str &other) const { return value() < other.value(); }
	bool operator>(const described_str &other) const { return value() > other.value(); }
	bool operator!=(const described_str &other) const { return value() != other.value(); }
	bool operator==(const described_str &other) const { return value() == other.value(); }
};

inline void to_json(nlohmann::json &j, const described_bool::pair_t &p) {
	j = { { "value", p.value.has_value() ? nlohmann::json(*p.value) : nlohmann::json(nullptr) },
		{ "description", p.description } };
}
inline void from_json(const nlohmann::json &j, described_bool::pair_t &p) {
	j.at("description").get_to(p.description);
	const auto &v = j.at("value");
	p.value = v.is_null() ? std::nullopt : std::optional(v.get<bool>());
}
inline void to_json(nlohmann::json &j, const described_bool &d) { j = d.pairs; }
inline void from_json(const nlohmann::json &j, described_bool &d) {
	if(j.is_array()) { d.pairs = j.get<std::vector<described_bool::pair_t>>(); return; }
	if(j.is_boolean()) { d.pairs = { { j.get<bool>(), {} } }; return; }
	d.pairs = {};
}

inline void to_json(nlohmann::json &j, const described_str::pair_t &p) {
	j = { { "value", p.value }, { "description", p.description } };
}
inline void from_json(const nlohmann::json &j, described_str::pair_t &p) {
	j.at("value").get_to(p.value);
	j.at("description").get_to(p.description);
}
inline void to_json(nlohmann::json &j, const described_str &d) { j = d.pairs; }
inline void from_json(const nlohmann::json &j, described_str &d) {
	if(j.is_array()) { d.pairs = j.get<std::vector<described_str::pair_t>>(); return; }
	if(j.is_string()) { d.pairs = { { j.get<std::string>(), {} } }; return; }
	d.pairs = {};
}

struct described_int {
	struct pair_t {
		int value = 0;
		std::string description;
	};
	std::vector<pair_t> pairs;

	described_int &operator+=(pair_t p) {
		pairs.push_back(std::move(p));
		return *this;
	}

	[[nodiscard]] bool empty() const noexcept { return pairs.empty(); }
	[[nodiscard]] const pair_t &last() const { return pairs.back(); }
	[[nodiscard]] int value() const { return pairs.empty() ? 0 : pairs.back().value; }

	bool operator<(const described_int &other) const { return value() < other.value(); }
	bool operator>(const described_int &other) const { return value() > other.value(); }
	bool operator!=(const described_int &other) const { return value() != other.value(); }
	bool operator==(const described_int &other) const { return value() == other.value(); }
};

inline void to_json(nlohmann::json &j, const described_int::pair_t &p) {
	j = { { "value", p.value }, { "description", p.description } };
}
inline void from_json(const nlohmann::json &j, described_int::pair_t &p) {
	j.at("value").get_to(p.value);
	j.at("description").get_to(p.description);
}
inline void to_json(nlohmann::json &j, const described_int &d) { j = d.pairs; }
inline void from_json(const nlohmann::json &j, described_int &d) {
	d.pairs = j.get<std::vector<described_int::pair_t>>();
}

}
