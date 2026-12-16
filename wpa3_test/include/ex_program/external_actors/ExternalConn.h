#pragma once
#include <libssh/libssh.h>
#include <optional>
#include "config/Actor_Config/ActorPtr.h"
#include "logger/error_log.h"
#include "system/wifi_channel.h"

namespace wpa3_tester {

class RunStatus;
class Actor_config;
class ExternalConn {
public:
	using DisconnectCallback = std::function<void()>;
protected:
	mutable std::mutex session_mtx; //mutex to create ssh channels
	std::vector<DisconnectCallback> disconnect_callbacks;
	ssh_session session = nullptr;
public:
	explicit ExternalConn();
	virtual ~ExternalConn();
	virtual bool connect(const ActorPtr &actor);
	virtual std::string get_hostname();
	virtual std::vector<std::string> get_radio_list();
	std::string get_mac_address(const std::string &iface) const;
	std::string get_driver(const std::string &radio) const;
	std::optional<std::string> get_driver_hash(const std::string &driver_name) const;
	std::optional<std::string> get_module_hash(const std::string &driver_name) const;
	[[nodiscard]] bool is_connected() const { return session != nullptr; }
	virtual std::string exec(const std::string &cmd, bool kill_on_exit, int *ret_err, bool merge_stderr) const;
	std::string exec(const std::string &cmd, bool kill_on_exit, int *ret_err) const { return exec(cmd, kill_on_exit, ret_err, false); }
	std::string exec(const std::string &cmd) const { return exec(cmd, false, nullptr, false); }
	std::string exec(const std::string &cmd, const bool kill_on_exit) const { return exec(cmd, kill_on_exit, nullptr, false); }
	void set_iface_up(const std::string &iface) const;
	void create_sniff_iface(const std::string &iface, const std::string &sniff_iface) const;
	bool set_channel(const std::string &iface, const Channel &ch) const;
	virtual void set_monitor_mode(const std::string &iface) const;
	virtual void set_managed_mode(const std::string &iface) const;
	virtual void set_ip(const std::string &iface, const std::string &ip_addr) const;
	void upload_file(const std::filesystem::path &local_path, const std::filesystem::path &remote_path) const;
	void upload_script_raw(const std::filesystem::path &local_path, const std::filesystem::path &remote_path) const;
	void download_file(const std::filesystem::path &remote_path, const std::filesystem::path &local_path) const;
	virtual void setup_ap(const RunStatus &, ActorPtr &) { throw not_implemented_err("setup_ap"); }
	virtual void setup_iface(const std::string &, ActorPtr &, const nlohmann::json &, RunStatus *) {
		throw not_implemented_err("setup_iface");
	}
	// wait until the AP radio/BSS configured on this actor is really up and stable
	virtual void wait_ap_settled(const ActorPtr &) {}
	// apply the wifi config written by setup_ap() and wait until the AP is up
	virtual void apply_ap_config(const RunStatus &, const ActorPtr &) {}
	// save the running AP config (must be called after the config was applied)
	virtual void save_ap_config(const RunStatus &, const ActorPtr &) {}
	virtual void check_req(const nlohmann::json &, const std::string &) { throw not_implemented_err("check_req"); }
	virtual void logger(RunStatus &, const std::string &) { throw not_implemented_err("logger"); }
	virtual void get_hw_capabilities(const ActorPtr &) { throw not_implemented_err("get_hw_capabilities"); }
	virtual void get_router_info(RunStatus &, const std::string &) {}
	virtual void disable_actor(const ActorPtr &) {}
	virtual void disable_all_aps() {}
	void on_disconnect(DisconnectCallback cb);
	void disconnect();
	// -------- SSH connection --------
	// persistent SSH channel running "tcpdump -i <iface> -U -w -"; caller owns and must close it.
	ssh_channel open_capture_channel(const std::string &iface) const;
	// upload remote_injector binary to /tmp/wpa3_injector if outdated.
	void ensure_inject_binary() const;
	// open SSH channel for frame injection //TODO not working (openwrt crash)
	ssh_channel open_inject_channel(const std::string &iface) const;
};
}