#include "attacks/DoS_soft/malformed_eapol1.h"
#include "page_cache.h"
#include "system/utils.h"
#include "visual/DoS_soft/malformed_eapol1/malformed_eapol1_suite.h"
#include <filesystem>

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::malformed_eapol1_filler::MalformedEapol1TestEntry;

void generate_malformed_eapol1(const path &output_dir, const path &data_dir) {
	const path page_dir = output_dir / "attacks" / "DoS_soft" / "malformed_eapol1";
	const path base = data_dir / DATA_SUITE / "DoS_soft" / "malformed_eapol1";
	if(data_unchanged(page_dir, base)) return;

	HtmlGuard f(page_dir);

	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>Malformed EAPOL-1 DoS - Results</title>
	<link rel="stylesheet" href="../../../style.css">
	<script src="../../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../../index.html" class="back-link"><= Overview</a>
	<h1>Malformed EAPOL Key Frame DoS</h1>

	<div class="card">
		<p><b>prerequisites:</b> client attempting WPA3 handshake with access point</p>
		<p>The attacker injects a malformed EAPOL 1 Key frame (invalid tag length) during
		   the 4-way handshake, causing the client to disconnect.</p>
		<p><b>success:</b> client disconnected from access point</p>
	</div>

)html";

	auto emit_table = [&](const string &title, const path &suite_data_dir, const string &t_name){
		MalformedEapol1TestEntry::render_table(f, title, suite_data_dir, page_dir, t_name);
	};

	// emit tables for each variant

	auto base_att_dir = data_dir / DATA_SUITE / "DoS_soft" / "malformed_eapol1";
	emit_table("Test Results",
		base_att_dir / "malformed_eapol1_basic_suite", "malformed_eapol1_basic_suite");
	emit_table("Dlink",
		base_att_dir / "external" / "m_eapol1_rogueAP_Dlink_filler", "m_eapol1_rogueAP_Dlink_filler");
	emit_table("Malformed eapol1 filler",
		base_att_dir / "malformed_eapol1_filler", "malformed_eapol1_filler");


	f << "</body></html>";
	write_data_stamp(page_dir, base);
}

}