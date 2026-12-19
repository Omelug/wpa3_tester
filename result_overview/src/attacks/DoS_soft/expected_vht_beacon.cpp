#include "attacks/DoS_soft/expected_vht_beacon.h"
#include <filesystem>
#include <string>
#include "page_cache.h"
#include "visual/DoS_soft/expected_vht_beacon/expected_vht_beacon_suite.h"

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::expected_vht_beacon_suite::ExpVhtTestEntry;

void generate_expected_vht_beacon(const path &output_dir, const path &data_dir) {
	const path page_dir = output_dir / "attacks" / "DoS_soft" / "expected_vht_beacon";
	const path base = data_dir / DATA_SUITE / "DoS_soft" / "expected_vht_beacon";
	if(data_unchanged(page_dir, base)) { return; }

	HtmlGuard f(page_dir);

	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Expected VHT Beacon DoS - Results</title>
    <link rel="stylesheet" href="../../../style.css">
    <script src="../../../table_visualizer.js"></script>
</head>
<body>
    <a href="../../../index.html" class="back-link"><= Overview</a>
    <h1> fake legacy beacon DoS </h1>

    <div class="card">
		<p><b>Info:</b> https://github.com/domienschepers/wifi-framework/blob/master/test-dos.py</p>
        <p><b>prerequisites:</b> client connected to a VHT (802.11ac) access point</p>
        <p>
			The attacker captures the real AP beacon, strips
            <code>VHT_CAP</code> and <code>VHT_OP</code> IEs, and re-injects
            it on the AP's BSSID. The mac80211 kernel driver detects that the AP
            appears to have switched from VHT to legacy mode and forcibly disconnects
            the client (AP appears to change mode (expected HT/VHT, found legacy))
			- code in mac80211 https://github.com/torvalds/linux/blob/master/net/mac80211/mlme.c
        </p>
        <p>
            On mt76x2u this is also a side effect of the Bl0ck/BARS attack. (driver hash E8509E602D471F610761434)
        </p>
        <p><b>success:</b>
			client receives fake legacy beacon and disconnects from the AP
		</p>
        <p>
            <b>Note:</b> Protected Deauthentication frames are encrypted, so their
            reason code cannot be parsed without the network password/key; reading
            the encrypted body bytes as a reason code can produce a spurious
            <code>DEAUTHCODEINVALID</code> alert, which WIDS filters out for
            protected Deauth frames.
        </p>
    </div>

    <div class="card">
        <h2>Mitigations</h2>
        <ul>
            <li><b>Beacon Protection (BIGTK, 802.11ax)</b> - fake beacons without a valid
                BIP-CMAC-256 tag are silently dropped. Not yet widely deployed.
				# TODO more about hostapd implementation in https://www.mathyvanhoef.com/p/tools.html
				# (need to be hardware supported only on AP? )
			</li>
        </ul>
    </div>

)html";

	auto emit_table = [&](const string &title, const path &suite_data_dir, const string &t_name) {
		ExpVhtTestEntry::render_table(f, title, suite_data_dir, page_dir, t_name);
	};

	//emit_table("2.4 GHz", base / "basic" / "expected_vht_beacon_2_4GHz_filler", "expected_vht_beacon_2_4GHz_filler");
	emit_table(
		"RogueAP (5 GHz)", base / "basic" / "expected_vht_beacon_5GHz_filler", "expected_vht_beacon_5GHz_filler");
	emit_table("RogueAP (2.4 GHz)",
		base / "rogueAP" / "expected_vht_beacon_rogueAP_filler",
		"expected_vht_beacon_rogueAP_filler");
	emit_table("D-Link",
		base / "external" / "Dlink" / "expected_vht_beacon_ex_Dlink_filler",
		"expected_vht_beacon_ex_Dlink_filler");

	f << "</body></html>";
	write_data_stamp(page_dir, base);
}

}
