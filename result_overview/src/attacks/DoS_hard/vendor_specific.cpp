#include "attacks/DoS_hard/vendor_specific.h"
#include <filesystem>
#include "overview/html_guard.h"
#include "page_cache.h"
#include "visual/DoS_hard/vendor_specific/vendor_specific_entry.h"
#include "visual/suite_helper.h"
namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
void generate_vendor_specific(const path &output_dir, const path &data_dir) {
	const path page_dir = output_dir / "attacks" / "DoS_hard" / "vendor_specific";
	const path base = data_dir / DATA_SUITE / "DoS_hard" / "vendor_specific" / "vendor_specific_all_suite";
	if(data_unchanged(page_dir, base)) return;
	HtmlGuard f(page_dir);
	f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>Vendor-specific WPA3-SAE DoS - Results</title>
	<link rel="stylesheet" href="../../../style.css">
	<script src="../../../table_visualizer.js"></script>
</head>
<body>
	<a href="../../../index.html" class="back-link"><= Overview</a>
	<h1>Vendor-specific WPA3-SAE DoS (paper Section 6)</h1>
	<div class="card">
		<p><b>Source:</b> E. Chatzoglou, G. Kambourakis, C. Kolias -
		   <i>How is your Wi-Fi connection today? DoS attacks on WPA3-SAE</i>,
		   Journal of Information Security and Applications 64 (2022) 103058.</p>
		<p>Cases I-XIII.  Cases XII/XIII target MediaTek; cases I-VII Broadcom and
		   VIII-XI Qualcomm.  The cross-band cases need both AP radios enabled.</p>
		<p><b>Result columns:</b>
		   <code>Iperf connectivity</code> = <code>down</code> (&ge;5 consecutive
		   zero-byte intervals), <code>unstable</code> (shorter outage),
		   <code>error</code> (iperf did not start/connect and produced no samples)
		   or <code>ok</code>.
		   The iperf graph draws two curves: TX (client -> AP) and RX (AP -> client)
		   from iperf3 --bidir.
		   <code>Disconnected during attack</code> uses only the
		   <code>@attack_start</code>..<code>@attack_stop</code> window, so AP
		   teardown is not counted as a successful attack.</p>
		<p><b>Time axis:</b> resource monitoring starts before injection
		   (<code>sleep_before_sec</code> + iperf baseline), so CPU/RAM before
		   <code>attack_start</code> is the normal baseline.  The graph x-axis starts
		   at the first resource sample and the attack markers are converted to that
		   same epoch.</p>
	</div>
)html";
	visual::vendor_specific::VendorSpecificEntry::render_table(
		f, "vendor_specific_all_suite", base, page_dir, "vendor_specific_all_suite");
	f << "</body></html>";
	write_data_stamp(page_dir, base);
}
}