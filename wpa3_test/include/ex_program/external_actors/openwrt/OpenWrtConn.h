#pragma once
#include <string>
#include "config/RunStatus.h"
#include "ex_program/external_actors/ExternalConn.h"

namespace wpa3_tester {
class OpenWrtConn: public ExternalConn {
	std::thread logger_thread;
	// --- device functions
	std::string wait_for_ifname(const std::string &section) const;
	void setup_monitor_iface(
		const std::string &radio_name, const ActorPtr &actor, const nlohmann::json &program_config) const;
	void ensure_hostapd_sae_groups_support(const RunStatus &rs, const std::string &actor_name) const;
	std::string uci_batch(const std::vector<std::string> &cmds, bool log_errors = true, int *ret = nullptr) const;
public:
	void check_req(const nlohmann::json &config, const std::string &actor_name) override;
	void forward_internet(const std::string &remote_ip) const;
	void time_fix() const;
	void setup_iface(
		const std::string &radio_name, ActorPtr &actor, const nlohmann::json &config, RunStatus *rs) override;
	explicit OpenWrtConn() = default;
	bool connect(const ActorPtr &actor) override;
	std::vector<std::string> get_radio_list() override;
	void set_monitor_mode(const std::string &iface) const override;
	void set_managed_mode(const std::string &iface) const override;
	void set_ip(const std::string &iface, const std::string &ip_addr) const override;
	std::string get_radio(const std::string &iface) const;
	std::string get_wifi_iface_section(const std::string &iface) const;
	void setup_ap(const RunStatus &rs, ActorPtr &actor) override;
	void apply_ap_config(const RunStatus &rs, const ActorPtr &actor) override;
	void wait_ap_settled(const ActorPtr &actor) override;
	void save_ap_config(const RunStatus &rs, const ActorPtr &actor) override;
	void logger(RunStatus &rs, const std::string &actor_name) override;
	void get_hw_capabilities(const ActorPtr &actor) override;
	void get_router_info(RunStatus &rs, const std::string &actor_name) override;
	void disable_actor(const ActorPtr &a) override;
	void disable_all_aps() override;
	static void parse_hw_capabilities(const ActorPtr &actor, const std::string &output);
};
}
