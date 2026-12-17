#include "attacks/DoS_soft/sa_query_dos/sa_query_dos.h"
#include <filesystem>
#include <string>
#include "page_cache.h"
#include "visual/DoS_soft/sa_query_dos/sa_query_dos_suite.h"
namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::sa_query_dos_suite::SaQueryDosEntry;
void generate_sa_query_dos(const path &output_dir, const path &data_dir) {
	const path page_dir = output_dir / "attacks" / "DoS_soft" / "sa_query_dos";
	const path base = data_dir / DATA_SUITE / "DoS_soft" / "sa_query_dos";
	if(data_unchanged(page_dir, base)) return;
	HtmlGuard f(page_dir);
	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>SA Query / power-save DoS - Results</title>
	<link rel="stylesheet" href="../../../style.css">
	<script src="../../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../../index.html" class="back-link"><= Overview</a>
	<h1>SA Query / power-save DoS</h1>
	<div class="card">
		<p><b>Source:</b> Bypassing Wi-Fi Encryption by Manipulating Transmit Queues,	Sec.4.1
		- https://www.usenix.org/conference/usenixsecurity23/presentation/schepers
		</p>
		<p><b>Prerequisites:</b> PMF-capable network (AP runs the SA Query procedure)
		   associated client, some time without traffix to not awake client
		</p>
		<p> Attacker spoofs an Association Request from the client with PM=1
		    AP marks the client asleep and buffers SA Query requests <br>
		    After the SA Query timeout the attacker sends a second Association Request with PM=0,
		   so the AP allows the association and removes the old pairwise key</p>
		<p><b>Success:</b> the AP removes the client/key (AP view), and ideally the
		   client itself disconnects (client view)
			Iperf connectivity turns down when the client is effectively removed from the AP.
		</p>
	</div>
	<div class="card">
		<h2>Mitigations</h2>
		<ul>
			<li>do not buffer SA Query frames</li>
			<li>Do not trust the PM bit from an unauthenticated association request.</li>
		</ul>
	</div>
)html";
	SaQueryDosEntry::render_table(f, "AP-side success (AP removed client)",
		base / "sa_query_dos_filler", page_dir, "sa_query_dos_filler");
	SaQueryDosEntry::render_table(f, "Client-side success (client disconnected)",
		base / "sa_query_dos_client_side_filler", page_dir, "sa_query_dos_client_side_filler");
	f << "</body></html>";
	write_data_stamp(page_dir, base);
}
}
