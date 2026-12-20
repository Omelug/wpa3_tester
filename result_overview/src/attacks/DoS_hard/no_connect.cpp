#include "attacks/DoS_hard/no_connect.h"
#include <array>
#include <filesystem>
#include <string>
#include "page_cache.h"
#include "visual/DoS_hard/no_connect/no_connect_entry.h"
#include "visual/suite_helper.h"

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::no_connect::NoConnectEntry;

void generate_no_connect(const path &output_dir, const path &data_dir) {
	const path page_dir = output_dir / "attacks" / "DoS_hard" / "no_connect";
	const path base = data_dir / DATA_SUITE / "DoS_hard" / "no_connect" / "no_connect_filler";
	if(data_unchanged(page_dir, base)) { return; }
	HtmlGuard f(page_dir);
	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>No-connect DoS attacks - Results</title>
	<link rel="stylesheet" href="../../../style.css">
	<script src="../../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../../index.html" class="back-link"><= Overview</a>
	<h1>WPA3-SAE no-connect DoS attacks</h1>
	<div class="card">
		<p><b>Source:</b> K. Lounis, M. Zulkernine -
		   <i>Bad-token: Denial of service attacks on WPA3</i>;
		   see also E. Chatzoglou, G. Kambourakis, C. Kolias,
		   <i>How is your Wi-Fi connection today? DoS attacks on WPA3-SAE</i>,
		   Journal of Information Security and Applications 64 (2022) 103058, Sec. 7.</p>
		<p>All three attacks prevent a WPA3-SAE client from connecting to the AP
		   without knowing the passphrase.</p>
		<ul>
			<li><b>Peer Deceiver</b> - sniffs the STA SAE Commit and injects a spoofed AP
			    rejection (<code>STATUS_UNSUPPORTED_GROUP</code>) before the real AP responds;
			    the STA drops the handshake.</li>
			<li><b>Bad-Token</b> - sniffs the AP SAE Commit reply and injects a fake STA SAE
			    Confirm with a bad token before the legitimate STA can send its Confirm;
			    the AP rejects the STA with <code>Unspecified Failure</code>.</li>
			<li><b>Ghost Attack</b> - floods the client with fake Association Responses
			    (<code>STATUS_INVALID_AKMP</code>) before the real AP responds;
			    the STA aborts the connection.</li>
		</ul>
		<p><b>Result columns:</b>
		   <code>Client connected?</code> - client connected during the attack window;
		   <code>Connected after?</code> - client connected again during the post-attack
		   <code>sleep_after_sec</code> window.
		   A successful no-connect attack keeps the client disconnected during the attack
		   (<code>false</code>) and the client can reconnect after the attack
		   (<code>true</code> for <code>Connected after?</code>).</p>
	</div>
)html";

	struct AttackTable {
		const char *title;
		const char *module;
	};

	const array<AttackTable, 3> attacks = { {
		{ "Peer Deceiver", "peer_deceiver" },
		{ "Bad-Token", "bad_token" },
		{ "Ghost Attack", "ghost_attack" },
	} };
	for(const auto &attack: attacks) {
		NoConnectEntry::render_table(f, attack.title, base / attack.module, page_dir, attack.module);
	}
	f << "</body></html>";
	write_data_stamp(page_dir, base);
}
}
