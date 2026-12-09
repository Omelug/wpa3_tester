#include "attacks/mc_mitm/mc_mitm.h"
#include <filesystem>
#include <string>
#include "overview/html_utils.h"
#include "page_cache.h"
#include "visual/mc_mitm/mc_mitm_filler.h"

namespace wpa3_tester::overview {
using namespace std;
using namespace filesystem;
using visual::mc_mitm_filler::McMitmEntry;

void generate_mc_mitm(const path &output_dir, const path &data_dir) {
    const path page_dir = output_dir / "attacks" / "mc_mitm" / "mc_mitm";
    const path base = data_dir / DATA_SUITE / "mc_mitm" / "mc_mitm";
    if(data_unchanged(page_dir, base)) return;

    HtmlGuard f(page_dir);

    f << R"html(<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>mc-mitm Attack - Results</title>
    <link rel="stylesheet" href="../../../style.css">
    <script src="../../../table_visualizer.js"></script>
</head>
<body>
    <a href="../../../index.html" class="back-link"><= Overview</a>
    <h1>Multi-Channel MitM (mc-mitm)</h1>

    <div class="card">
        <p><b>Prerequisites:</b> client connected to a legitimate AP, working CSA attack</p>
        <p>The attacker uses two wireless interfaces:
			<b>rogue_client</b> monitors the real channel and <b>rogue_ap</b> runs a rogue AP on a different channel.
			CSA beacons and deauth frames move the target client from the real AP to the rogue channel. (check CSA attack for more details)
            Once the client associates with the rogue AP, traffic is forwarded through the attacker,
            achieving a transparent MitM position without breaking connectivity.</p>
        <p><b>Success:</b> client associates with the rogue AP (ClientState == GotMitm)</p>

		<img src="../../../images/mc_mitm.svg" alt="CSA attack diagram" style="max-width:60%; margin-top:12px; display:block; margin-left:auto; margin-right:auto;">


    </div>


)html";

    McMitmEntry::render_table(f, "mc-mitm",
							  data_dir / DATA_SUITE / "mc_mitm" / "mc_mitm_filler",
							  page_dir, "mc_mitm_filler");

    f << "</body></html>";
    write_data_stamp(page_dir, base);
}

}
