#include "attacks/downgrade/wpa3_trans_downgrade.h"
#include <filesystem>
#include <string>
#include "page_cache.h"
#include "visual/downgrade/wpa3_downgrade_filler.h"
#include "visual/suite_helper.h"

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::wpa3_downgrade_filler::Wpa3TransDowngradeTestEntry;

void generate_wpa3_trans_downgrade(const path &output_dir, const path &data_dir) {

	const path page_dir = output_dir / "attacks" / "downgrade" / "wpa3_trans_downgrade";
	const path base = data_dir / DATA_SUITE / "downgrade" / "wpa3_down";
	if(data_unchanged(page_dir, base)) return;

	HtmlGuard f(page_dir);

	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>WPA3 Transition Downgrade - Results</title>
	<link rel="stylesheet" href="../../../style.css">
	<script src="../../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../../index.html" class="back-link"><= Overview</a>
	<h1>WPA3 Transition - Downgrade to WPA2-PSK</h1>

	<div class="card">
		<p><b>Sources:</b> [8] z WPA3 specification 3.5 (https://www.wi-fi.org/system/files/WPA3%20Specification%20v3.5.pdf)</p>
		<p><b>Prerequisites:</b> client connected to a WPA3-Transition AP (SAE+PSK).</p>
		<p>A rogue WPA2-PSK only AP with the same SSID is running</p>
		<p>After the legitimate AP is stopped, a vulnerable client automatically associates using WPA2-PSK, completing a downgrade attack.</p>
		<p>Its prerequisite for get password in other attacks</p>
		<p><b>Success:</b> client send valid hash to rogue WPA2-PSK AP</p>
	</div>

	<div class="card">
		<h2>Mitigations</h2>
		<ul>
			<li>Enforce SAE-only association with wpa3 disable (disable PSK fallback, client needs to save it to some list)</li>
			<li>WPA3-only mode (no transition mode)</li>
		</ul>
	</div>
)html";

	auto emit_table = [&](const string &title, const path &suite_data_dir, const string &t_name){
		Wpa3TransDowngradeTestEntry::render_table(f, title, suite_data_dir,
												  page_dir, t_name);
	};

	const path wpa3_down_dir = data_dir / DATA_SUITE / "downgrade"/  "wpa3_down";
	emit_table("Internal filler", wpa3_down_dir / "wpa3_downgrade_filler", "wpa3_downgrade_filler");
	emit_table("Internal WPA2 filler", wpa3_down_dir / "wpa3_downgrade_wpa2_filler", "wpa3_downgrade_wpa2_filler");
	emit_table("External client", wpa3_down_dir / "external" / "wpa3_down_ex_filler", "wpa3_down_ex_filler");

	f << "</body></html>";
	write_data_stamp(page_dir, base);
}

}
