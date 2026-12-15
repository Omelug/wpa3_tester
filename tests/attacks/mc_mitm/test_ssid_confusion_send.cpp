#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include "attacks/mc_mitm/ssid_confusion/ssid_helper.h"
#include "attacks/mc_mitm/wifi_util.h"
#include "config/Actor_Config/Actor_Config_internal.h"
#include "net_parser/radiotap_defs.h"
#include "pcap_helper.h"

using namespace std;
using namespace wpa3_tester;
using namespace wpa3_tester::ssid_confusion;

namespace {

constexpr auto AP_MAC = "11:22:33:44:55:66";
constexpr auto CLIENT_MAC = "aa:bb:cc:dd:ee:ff";

// Mocks sock_rogue/sock_real sends by intercepting at the raw-frame level.
// ensure_radiotap() still runs; only the actual pcap socket call is bypassed.
class SsidConfusionTestable : public SsidConfusion {
public:
    using SsidConfusion::SsidConfusion;

    mutable vector<frame_raw_t> rogue_captured;
    mutable vector<frame_raw_t> real_captured;

    void send_to_rogue(const frame_raw_t &raw) const override { rogue_captured.push_back(ensure_radiotap(raw)); }
    void send_to_real(const frame_raw_t &raw) const override  { real_captured.push_back(ensure_radiotap(raw)); }
};

unique_ptr<SsidConfusionTestable> make_ssid_fixture() {
    auto r_sta = ActorPtr(make_shared<Actor_Config_internal>());
    auto r_ap  = ActorPtr(make_shared<Actor_Config_internal>());
    auto sta   = ActorPtr(make_shared<Actor_Config_internal>());
    auto ap    = ActorPtr(make_shared<Actor_Config_internal>());
    r_sta->set(SK::iface, "wlan1");
    r_sta->set(SK::channel, "1");
    r_sta->set(BK::GHz2_4, true);
    r_ap->set(SK::iface, "wlan2");
    r_ap->set(SK::channel, "6");
    r_ap->set(BK::GHz2_4, true);
    sta->set(SK::mac, string(CLIENT_MAC));
    ap->set(SK::mac,  string(AP_MAC));
    ap->set(SK::ssid, "TestNet");
    return make_unique<SsidConfusionTestable>(r_sta, r_ap, sta, ap, nullopt, "SafeNet", 100);
}

// Return raw bytes with the leading RadioTap header stripped.
frame_raw_t strip_radiotap(const frame_raw_t &raw) {
    const uint16_t rt_len = radiotap::get_rt_len(raw);
    REQUIRE_GE(rt_len, radiotap::RT_HDR_SIZE);
    REQUIRE_LE(rt_len, raw.size());
    return {raw.begin() + rt_len, raw.end()};
}

frame_raw_t with_minimal_radiotap(const frame_raw_t &dot11_raw) {
    frame_raw_t out(radiotap::MINIMAL_INJECT_HDR.begin(), radiotap::MINIMAL_INJECT_HDR.end());
    out.insert(out.end(), dot11_raw.begin(), dot11_raw.end());
    return out;
}

} // namespace

TEST_SUITE("SsidConfusion::send_to_rogue") {

    TEST_CASE("raw beacon gets RadioTap and preserves 802.11 bytes") {
        auto m = make_ssid_fixture();
        const auto raw = test_helpers::read_pcap_file("test_data/wifi_util/beacon.pcapng");
        const auto dot11_raw = strip_radiotap(raw);

        m->send_to_rogue(dot11_raw);

        REQUIRE_EQ(m->rogue_captured.size(), 1);
        CHECK_EQ(m->rogue_captured[0], with_minimal_radiotap(dot11_raw));
    }
}

TEST_SUITE("SsidConfusion::send_to_real") {

    TEST_CASE("raw beacon gets RadioTap and preserves 802.11 bytes") {
        auto m = make_ssid_fixture();
        const auto raw = test_helpers::read_pcap_file("test_data/wifi_util/beacon.pcapng");
        const auto dot11_raw = strip_radiotap(raw);

        m->send_to_real(dot11_raw);

        REQUIRE_EQ(m->real_captured.size(), 1);
        CHECK_EQ(m->real_captured[0], with_minimal_radiotap(dot11_raw));
    }
}
