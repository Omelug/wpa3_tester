#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <cstdio>
#include <doctest.h>
#include <filesystem>
#include <unistd.h>
#include "config/Actor_Config/Actor_Config_sim.h"
#include "system/hw_capabilities.h"
#include "system/netlink_helper.h"

using namespace std;
using namespace wpa3_tester;
namespace fs = filesystem;

struct HwsimTestActor : Actor_Config_sim {
	using Actor_Config_sim::Actor_Config_sim;
	HwsimTestActor() = default;
	explicit HwsimTestActor(const Actor_config &o): Actor_Config_sim(o) {}
	// setup_actor() calls cleanup() first, but its process/interface cleanup is covered
	// by CleanupTests and is unnecessary on the fresh hwsim interface. Keep only the
	// rfkill unblock, because a type change (e.g. monitor) can re-engage rfkill on hwsim.
	void cleanup() const override { hw_capabilities::run_cmd({ "rfkill", "unblock", "wifi" }, nullopt, RunPrint::NO_PRINT); }
};

static string iw_info(const string &iface) {
	FILE *p = popen(("iw dev " + iface + " info 2>&1").c_str(), "r");
	if(!p) return {};
	string out;
	char buf[256];
	while(fgets(buf, sizeof(buf), p)) out += buf;
	pclose(p);
	return out;
}

static bool g_hwsim_ok = false;

static void load_hwsim() {
	static bool attempted = false;
	if(attempted) return;
	attempted = true;

	unordered_set<string> before;
	for(const auto &[name, radio, type]: hw_capabilities::list_interfaces(InterfaceType::Wifi, nullopt))
		before.insert(name);

	if(hw_capabilities::run_cmd({ "modprobe", "mac80211_hwsim", "radios=2" }, nullopt, RunPrint::NO_PRINT) != 0) return;

	hw_capabilities::run_cmd({ "udevadm", "settle" }, nullopt, RunPrint::NO_PRINT);
	// only rename interfaces newly created by modprobe above - never touch pre-existing (real) Wi-Fi cards
	for(const auto &[name, radio, type]: hw_capabilities::list_interfaces(InterfaceType::Wifi, nullopt))
		if(!before.contains(name))
			hw_capabilities::run_cmd({ "ip", "link", "set", name, "name", HWSIM_IFACE_PREFIX + name }, nullopt, RunPrint::NO_PRINT);
	hw_capabilities::run_cmd({ "udevadm", "settle" }, nullopt, RunPrint::NO_PRINT);

	g_hwsim_ok = !hw_capabilities::list_interfaces(InterfaceType::WifiVirtualHwsim, nullopt).empty();
	if(g_hwsim_ok) atexit([] { hw_capabilities::run_cmd({ "modprobe", "-r", "mac80211_hwsim" }, nullopt, RunPrint::NO_PRINT); });
}

struct HwsimFixture {
	bool ok = false;
	string iface;
	string perm_mac;
	ActorPtr base;

	HwsimFixture() {
		load_hwsim();
		if(!g_hwsim_ok) return;

		const auto found = hw_capabilities::list_interfaces(InterfaceType::WifiVirtualHwsim, nullopt);
		const auto &[name, radio, type] = found[0];
		iface = name;
		perm_mac = hw_capabilities::get_permanent_mac(iface, nullopt);

		const auto a = make_shared<Actor_Config_sim>();
		a->set(SK::mac, "02:bb:cc:dd:ee:01");
		a->set(SK::iface, name);
		a->set(SK::radio, radio);
		base = ActorPtr(a);

		ok = true;
		reset();
	}

	[[nodiscard]] bool skip() const {
		if(!ok) MESSAGE("Skipping: mac80211_hwsim not available on this kernel");
		return !ok;
	}

	void reset() const {
		if(netlink_helper::query_wifi_iftype(iface, nullopt) != NL80211_IFTYPE_STATION) {
			hw_capabilities::set_iface_down(iface, nullopt);
			hw_capabilities::set_wifi_type(iface, NL80211_IFTYPE_STATION, nullopt);
		}
		if(hw_capabilities::get_mac_address(iface, nullopt).to_string() != perm_mac)
			hw_capabilities::set_mac_address(iface, MacAddr(perm_mac), nullopt);
	}

	[[nodiscard]] ActorPtr make_actor(const string &name = "test") const {
		const auto a = make_shared<HwsimTestActor>(*base);
		a->set(SK::actor_name, name);
		a->set(SK::permanent_mac, perm_mac);
		return ActorPtr(a);
	}

	static nlohmann::json cfg(const string &name = "test", nlohmann::json extra = {}) {
		return { { "actors", { { name, extra } } } };
	}
};

TEST_CASE("setup_actor - only set options") {
	HwsimFixture f;
	if(f.skip()) return;
	auto actor = f.make_actor();
	ActorPtr actor_rule(make_shared<Actor_Config_sim>());
	actor_rule->set({ SK::mac, SK::permanent_mac }, "02:bb:cc:dd:ee:01");
	auto actor_hw_sim = f.make_actor();
	actor_rule->set(SK::iface, actor_hw_sim.get(SK::iface));
	actor_rule->set(SK::actor_name, "actor_name_test");
	actor_rule->set({ BK::GHz2_4,
						BK::GHz5,
						BK::GHz6,
						BK::w80211n,
						BK::w80211ac,
						BK::w80211ax,
						BK::beacon_prot,
						BK::CSA,
						BK::OCV,
						BK::MFP,
						BK::WPA_PSK,
						BK::WPA3_SAE },
		true);

	ActorPtr actor_opt(make_shared<HwsimTestActor>());
	actor_opt->set(SK::actor_name, "actor_opt_test");
	nlohmann::json config = { { "actors", { { "actor_opt_test", {} } } } };
	actor_opt->setup_actor(config, actor_rule);

	// not set band if not set in actor
	for(const BK k: { BK::GHz2_4, BK::GHz5, BK::GHz6 }) CHECK_EQ(actor_opt[k], nullopt);

	for(const BK k: { BK::w80211n,
			BK::w80211ac,
			BK::w80211ax,
			BK::beacon_prot,
			BK::CSA,
			BK::OCV,
			BK::MFP,
			BK::WPA_PSK,
			BK::WPA3_SAE })
		CHECK(actor_opt.get(k));
}

TEST_CASE("setup_actor - band set if actor_opt has it") {
	HwsimFixture f;
	if(f.skip()) return;
	ActorPtr actor_rule(make_shared<Actor_Config_sim>());
	actor_rule->set({ SK::mac, SK::permanent_mac }, "02:bb:cc:dd:ee:01");
	auto actor_hw_sim = f.make_actor();
	actor_rule->set(SK::iface, actor_hw_sim.get(SK::iface));
	actor_rule->set(SK::actor_name, "actor_name_test");
	actor_rule->set({ BK::GHz2_4, BK::GHz5, BK::GHz6 }, true);

	ActorPtr actor_opt(make_shared<HwsimTestActor>());
	actor_opt->set(SK::actor_name, "actor_opt_test");
	actor_opt->set(BK::GHz2_4, true);
	nlohmann::json config = { { "actors", { { "actor_opt_test", {} } } } };
	actor_opt->setup_actor(config, actor_rule);

	CHECK_EQ(actor_opt[BK::GHz2_4], optional{ true });
	CHECK_EQ(actor_opt[BK::GHz5], nullopt);
	CHECK_EQ(actor_opt[BK::GHz6], nullopt);
}

TEST_CASE("hwsim setup_actor - change mac address") {
	HwsimFixture f;
	if(f.skip()) return;

	const string new_mac = "02:bb:cc:dd:ee:01";
	auto actor = f.make_actor();
	actor->set(SK::mac, new_mac);

	actor->setup_actor(HwsimFixture::cfg(), f.base);

	CHECK_EQ(hw_capabilities::get_mac_address(f.iface, nullopt).to_string(), new_mac);
}

TEST_CASE("hwsim setup_actor - set AP mode") {
	HwsimFixture f;
	if(f.skip()) return;

	auto probe = f.make_actor();
	hw_capabilities::get_nl80211_caps(probe);
	if(!probe.get(BK::AP)) {
		MESSAGE("Skipping: AP mode not supported by mac80211_hwsim on this kernel");
		return;
	}

	auto actor = f.make_actor();
	actor->set(BK::AP, true);

	actor->setup_actor(HwsimFixture::cfg(), f.base);

	CHECK_NE(iw_info(f.iface).contains("type AP"), string::npos);
}

TEST_CASE("hwsim setup_actor - set managed mode") {
	HwsimFixture f;
	if(f.skip()) return;
	// start from monitor so the switch is meaningful
	hw_capabilities::run_cmd({ "iw", "dev", f.iface, "set", "type", "monitor" }, nullopt, RunPrint::NO_PRINT);

	auto actor = f.make_actor();
	actor->set(BK::managed, true);

	actor->setup_actor(HwsimFixture::cfg(), f.base);

	CHECK(iw_info(f.iface).contains("type managed"));
}

TEST_CASE("hwsim setup_actor - set monitor mode") {
	HwsimFixture f;
	if(f.skip()) return;

	auto actor = f.make_actor();
	actor->set(BK::monitor, true);

	actor->setup_actor(HwsimFixture::cfg(), f.base);

	// sysfs type 803 = ARPHRD_IEEE80211_RADIOTAP
	CHECK_EQ(hw_capabilities::read_sysfs(f.iface, "type"), "803");
}

TEST_CASE("hwsim setup_actor - set channel") {
	HwsimFixture f;
	if(f.skip()) return;

	auto actor = f.make_actor();
	actor->set(BK::monitor, true);
	actor->set(SK::channel, "6");
	actor->set(BK::GHz2_4, true);

	actor->setup_actor(HwsimFixture::cfg(), f.base);

	CHECK(iw_info(f.iface).contains("channel 6"));
}

TEST_CASE("hwsim setup_actor - create sniff iface") {
	HwsimFixture f;
	if(f.skip()) return;

	auto actor = f.make_actor();
	actor->set(BK::sniff_iface, true);
	actor->setup_actor(HwsimFixture::cfg("test", {}), f.base);

	const string sniff = actor->get_mon_iface();
	CHECK(fs::exists("/sys/class/net/" + sniff));

	hw_capabilities::run_cmd({ "iw", "dev", sniff, "del" }, nullopt, RunPrint::NO_PRINT);
}
