#include "report.h"
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
namespace fs = std::filesystem;
// path parsing
void parse_pcap_path(const fs::path& pcap, const fs::path& root,
                     std::string& test_name, std::string& observer,
                     std::string& attacker)
{
    std::error_code ec;
    fs::path rel = fs::relative(pcap, root, ec);
    if (ec) rel = pcap;
    std::vector<std::string> parts;
    for (const auto& p : rel) parts.push_back(p.string());
    int obs_idx = -1;
    for (int i = 0; std::cmp_less(i, parts.size()); ++i)
        if (parts[i] == "observer") { obs_idx = i; break; }
    if (obs_idx >= 0) {
        test_name = obs_idx >= 1 ? parts[obs_idx - 1] : "?";
        attacker  = obs_idx >= 2 ? parts[obs_idx - 2] : "?";
        observer  = (obs_idx + 1 < static_cast<int>(parts.size())) ? parts[obs_idx + 1] : "?";
    } else {
        test_name = pcap.parent_path().parent_path().filename().string();
        observer  = pcap.parent_path().filename().string();
        attacker  = "?";
    }
}
// HTML
static std::string esc(const std::string& s){
    std::string r;
    for (const char c : s)
        switch (c) {
        case '&': r += "&amp;";  break;
        case '<': r += "&lt;";   break;
        case '>': r += "&gt;";   break;
        case '"': r += "&quot;"; break;
        default:  r += c;
        }
    return r;
}
static std::string ts_str(const int64_t ts)
{
    char buf[32]{};
	const auto t = static_cast<time_t>(ts);
	tm tm{};
    gmtime_r(&t, &tm);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}
std::string build_html(const std::vector<PcapRecord>& records)
{
    size_t total = 0;
    for (const auto& r : records) total += r.alerts.size();
    char now_buf[32]{};
	const time_t now = time(nullptr);
	tm nowtm{};
    gmtime_r(&now, &nowtm);
    strftime(now_buf, sizeof(now_buf), "%Y-%m-%d %H:%M UTC", &nowtm);
    std::ostringstream o;
    o << R"(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WIDS - Kismet Alerts</title>
<style>
  body{font-family:monospace;background:#111;color:#eee;padding:1em}
  h1{color:#f80;margin-bottom:.3em}
  .meta{color:#888;font-size:.85em;margin-bottom:1em}
  table{border-collapse:collapse;width:100%}
  th{background:#222;color:#f80;text-align:left;padding:6px 10px;position:sticky;top:0}
  td{padding:5px 10px;border-bottom:1px solid #2a2a2a;vertical-align:top;font-size:.9em}
  tr:hover td{background:#1a1a1a}
  .alert-name{color:#f55;font-weight:bold}
  .no-alerts{color:#555;font-style:italic}
  .path{color:#777;font-size:.8em}
  .ts{color:#888;font-size:.8em}
</style>
</head>
<body>
<h1>WIDS - Kismet Alerts</h1>
)";
    o << "<p class=\"meta\">Generated: " << now_buf
      << " &nbsp;|&nbsp; Total alerts: " << total
      << " &nbsp;|&nbsp; PCaps: " << records.size() << "</p>\n"
      << "<table>\n"
      << "<tr><th>Test</th><th>Attacker</th><th>Observer</th>"
      << "<th>Alert</th><th>MAC</th><th>Time (UTC)</th><th>Details</th><th>Path</th></tr>\n";
    for (const auto& rec : records) {
        if (rec.alerts.empty()) {
            o << "<tr>"
              << "<td>" << esc(rec.test_name) << "</td>"
              << "<td>" << esc(rec.attacker)  << "</td>"
              << "<td>" << esc(rec.observer)  << "</td>"
              << R"(<td colspan="4" class="no-alerts">- no alerts -</td>)"
              << "<td class=\"path\">" << esc(rec.path) << "</td>"
              << "</tr>\n";
        } else {
            bool first = true;
            for (const auto& a : rec.alerts) {
                o << "<tr>";
                if (first) {
					const size_t n = rec.alerts.size();
                    o << "<td rowspan=\"" << n << "\">" << esc(rec.test_name) << "</td>"
                      << "<td rowspan=\"" << n << "\">" << esc(rec.attacker)  << "</td>"
                      << "<td rowspan=\"" << n << "\">" << esc(rec.observer)  << "</td>";
                    first = false;
                }
                o << "<td class=\"alert-name\">" << esc(a.header)  << "</td>"
                  << "<td>"                      << esc(a.devmac)  << "</td>"
                  << "<td class=\"ts\">"          << ts_str(a.ts_sec) << "</td>"
                  << "<td>"                      << esc(a.text)    << "</td>";
                if (&a == &rec.alerts.front())
                    o << R"(<td class="path" rowspan=")" << rec.alerts.size()
                      << "\">" << esc(rec.path) << "</td>";
                o << "</tr>\n";
            }
        }
    }
    o << "</table>\n</body>\n</html>\n";
    return o.str();
}
// CSV
void write_csv(const std::vector<PcapRecord>& records, const fs::path& path){
    std::ofstream f(path);
    f << "path,test_name,observer,attacker,alert,mac,ts,details\n";
    auto q = [](const std::string& s) {
        std::string r = "\"";
        for (const char c : s) { if (c == '"') r += '"'; r += c; }
        return r + '"';
    };
    for (const auto& rec : records) {
        if (rec.alerts.empty()) {
            f << q(rec.path) << ',' << q(rec.test_name) << ','
              << q(rec.observer) << ',' << q(rec.attacker) << ",,,,\n";
        } else {
            for (const auto& a : rec.alerts) {
                f << q(rec.path)      << ',' << q(rec.test_name) << ','
                  << q(rec.observer)  << ',' << q(rec.attacker)  << ','
                  << q(a.header)      << ',' << q(a.devmac)      << ','
                  << a.ts_sec         << ',' << q(a.text)        << '\n';
            }
        }
    }
}
