#pragma once
#include <memory>
#include <string>
#include "Actor_config.h"
namespace wpa3_tester {
class Actor_config;
class ActorPtr {
protected:
	std::shared_ptr<Actor_config> ptr;
public:
	explicit ActorPtr() = default;
	explicit ActorPtr(std::shared_ptr<Actor_config> p);
	Actor_config *operator->() const;
	Actor_config &operator*() const;
	[[nodiscard]] Actor_config *get() const;
	[[nodiscard]] std::string get(SK key) const;
	[[nodiscard]] std::string get_ap_iface() const;
	[[nodiscard]] std::string get_mon_iface() const;
	// help function for secure
	[[nodiscard]] bool is(SK key, const std::string &str_value) const;
	[[nodiscard]] bool get(BK key) const;
	[[nodiscard]] std::shared_ptr<Actor_config> shared() const;
	std::string operator[](const std::string &key) const;
	std::optional<std::string> &operator[](SK key);
	const std::optional<std::string> &operator[](SK key) const;
	std::optional<bool> &operator[](BK key);
	const std::optional<bool> &operator[](BK key) const;
	friend bool operator==(const ActorPtr &lhs, const ActorPtr &rhs) { return lhs.ptr == rhs.ptr; }
	friend bool operator<(const ActorPtr &lhs, const ActorPtr &rhs) { return lhs.ptr < rhs.ptr; }
};
}
