#include "report.h"
#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <ranges>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>
#include "plugins/plugins.h"
using namespace std;
using namespace filesystem;

// path parsing
void parse_pcap_path(const path &pcap, const path &root, string &test_name, string &observer, string &attacker) {
	error_code ec;
	path rel = relative(pcap, root, ec);
	if(ec) { rel = pcap; }
	vector<string> parts;
	for(const auto &p: rel) { parts.push_back(p.string()); }
	int obs_idx = -1;
	for(int i = 0; cmp_less(i, parts.size()); ++i) {
		if(parts[i] == "observer") {
			obs_idx = i;
			break;
		}
	}
	if(obs_idx >= 0) {
		test_name = obs_idx >= 1 ? parts[obs_idx - 1] : "?";
		attacker = obs_idx >= 2 ? parts[obs_idx - 2] : "?";
		observer = obs_idx + 1 < static_cast<int>(parts.size()) ? parts[obs_idx + 1] : "?";
	} else {
		test_name = pcap.parent_path().parent_path().filename().string();
		observer = pcap.parent_path().filename().string();
		attacker = "?";
	}
}

// HTML
static string esc(const string &s) {
	string r;
	for(const char c: s) {
		switch(c) {
		case '&': r += "&amp;"; break;
		case '<': r += "&lt;"; break;
		case '>': r += "&gt;"; break;
		case '"': r += "&quot;"; break;
		default: r += c;
		}
	}
	return r;
}

static string ts_str(const int64_t ts) {
	char buf[64]{};
	const auto t = static_cast<time_t>(ts);
	tm tm{};
	localtime_r(&t, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S %Z (%z)", &tm);
	return buf;
}

string build_html(const vector<PcapRecord> &records) {
	size_t total = 0;
	for(const auto &r: records) { total += r.alerts.size(); }
	char now_buf[64]{};
	const time_t now = time(nullptr);
	tm nowtm{};
	localtime_r(&now, &nowtm);
	strftime(now_buf, sizeof(now_buf), "%Y-%m-%d %H:%M:%S %Z (%z)", &nowtm);
	ostringstream o;
	o << R"(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WIDS - Kismet Alerts</title>
<style>
  body{font-family:monospace;background:#f5f4f2;color:#444;padding:1em;max-width:900px}
  h1{margin-bottom:.3em;color:#555}
  .meta{color:#999;font-size:.85em;margin-bottom:1em}
  details{padding:.2em 0}
  details>details,details>ul{margin-left:1.2em}
  summary{cursor:pointer;padding:.35em .2em;list-style:none;display:flex;align-items:baseline;gap:.5em;border-bottom:1px solid #e8e6e2}
  summary::-webkit-details-marker{display:none}
  summary::before{content:"\25B6";font-size:.65em;color:#bbb;transition:transform .12s;flex-shrink:0}
  details[open]>summary::before{transform:rotate(90deg)}
  summary:hover{background:#ece9e4}
  .badge{background:#e5e3df;color:#888;border-radius:3px;padding:0 .4em;font-size:.78em}
  .badge.has-alerts{background:#f0e8e8;color:#b77}
  .label{color:#999;font-size:.85em}
  .alerts{margin:.3em 0;padding:0;list-style:none}
  .alerts li{padding:.35em .5em;border-left:2px solid #ddd;margin-bottom:.25em}
  .alerts li:hover{border-left-color:#aaa}
  .aname{font-weight:bold;color:#555}
  .atime{color:#aaa;font-size:.8em}
  .atext{color:#777;font-size:.85em}
  .amac{color:#aaa;font-size:.8em}
  .path{color:#bbb;font-size:.75em;margin:.1em 0 .3em .2em}
</style>
</head>
<body>
<h1>WIDS - Kismet Alerts</h1>
)";
	o << "<p class=\"meta\">Generated: " << now_buf << " &nbsp;|&nbsp; Total alerts: " << total
	  << " &nbsp;|&nbsp; PCaps: " << records.size()
	  << " &nbsp;|&nbsp; <a href=\"test_index.html\">Plugin tests</a></p>\n";

	// path trie
	struct Node {
		map<string, Node> children;
		const PcapRecord *rec = nullptr;
	};

	Node root;
	for(const auto &rec: records) {
		Node *cur = &root;
		for(const auto &seg: path(rec.path)) {
			if(const auto s = seg.string(); s != "/") { cur = &cur->children[s]; }
		}
		cur->rec = &rec;
	}
	function<size_t(const Node &)> subtotal = [&](const Node &n) -> size_t {
		size_t s = n.rec ? n.rec->alerts.size() : 0;
		for(const auto &v: n.children | views::values) { s += subtotal(v); }
		return s;
	};
	function<void(const Node &, const string &)> render = [&](const Node &node, const string &name) {
		// Collapse unary chains into one path entry so only branching points nest.
		string label = name;
		const Node *cur = &node;
		while(!cur->rec && cur->children.size() == 1) {
			const auto &[k, v] = *cur->children.begin();
			label += "/" + k;
			cur = &v;
		}
		if(!cur->rec) { label += '/'; }
		const size_t cnt = subtotal(*cur);
		const bool has = cnt > 0;
		o << "<details><summary>"
		  << "<span class=\"badge" << (has ? " has-alerts" : "") << "\">" << cnt << "</span>" << esc(label)
		  << "</summary>\n";
		if(cur->rec) {
			o << "<ul class=\"alerts\">\n";
			for(const auto &a: cur->rec->alerts) {
				o << "<li>"
				  << "<span class=\"aname\">" << esc(a.header) << "</span>"
				  << " <span class=\"amac\">" << esc(a.devmac) << "</span>"
				  << " <span class=\"atime\">" << ts_str(a.ts_sec) << "</span>"
				  << "<br><span class=\"atext\">" << esc(a.text) << "</span>"
				  << "</li>\n";
			}
			o << "</ul>\n";
		}
		for(const auto &[k, v]: cur->children) { render(v, k); }
		o << "</details>\n";
	};
	for(const auto &[k, v]: root.children) { render(v, k); }
	o << "</body>\n</html>\n";
	return o.str();
}

string build_test_html(const path &test_data_dir) {
	struct TestCase {
		string name;
		string description;
		vector<string> expected; // alert headers from expected.txt
		vector<Alert> got;
	};

	vector<TestCase> cases;
	for(const auto &e: directory_iterator(test_data_dir)) {
		if(!e.is_directory()) { continue; }
		path pcap = e.path() / "attack.pcap";
		path exp = e.path() / "expected.txt";
		if(!exists(pcap) || !exists(exp)) { continue; }
		TestCase tc;
		tc.name = e.path().filename().string();
		ifstream ef(exp);
		for(string line; getline(ef, line);) {
			if(!line.empty()) { tc.expected.push_back(line); }
		}
		path desc_path = e.path() / "description.md";
		if(exists(desc_path)) {
			ifstream df(desc_path);
			getline(df, tc.description); // first line only
		}
		tc.got = run_plugins(pcap, tc.name);
		cases.push_back(std::move(tc));
	}
	ranges::sort(cases, {}, &TestCase::name);
	char now_buf[64]{};
	const time_t now = time(nullptr);
	tm nowtm{};
	localtime_r(&now, &nowtm);
	strftime(now_buf, sizeof(now_buf), "%Y-%m-%d %H:%M:%S %Z (%z)", &nowtm);
	int pass = 0, fail = 0;
	for(const auto &tc: cases) {
		set exp_set(tc.expected.begin(), tc.expected.end());
		set<string> got_set;
		for(const auto &a: tc.got) { got_set.insert(a.header); }
		(exp_set == got_set ? pass : fail)++;
	}
	ostringstream o;
	o << R"(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WIDS plugin test results</title>
<style>
  body{font-family:monospace;background:#f5f4f2;color:#444;padding:1em;max-width:1100px}
  h1{color:#555;margin-bottom:.3em}
  .meta{color:#999;font-size:.85em;margin-bottom:1em}
  table{border-collapse:collapse;width:100%}
  th{background:#e8e6e2;padding:.4em .6em;text-align:left;border-bottom:2px solid #ccc}
  td{padding:.35em .6em;border-bottom:1px solid #e8e6e2;vertical-align:top}
  tr:hover td{background:#ece9e4}
  .pass{color:#4a7;font-weight:bold}
  .fail{color:#b55;font-weight:bold}
  .badge{display:inline-block;padding:0 .35em;border-radius:3px;font-size:.8em;background:#e5e3df;color:#888}
  .badge.got{background:#f0e8e8;color:#b77}
  .desc{color:#888;font-size:.85em}
</style>
</head>
<body>
<h1>WIDS plugin test results</h1>
)";
	o << "<p class=\"meta\">Generated: " << now_buf << " &nbsp;|&nbsp; <span class=\"pass\">" << pass << " pass</span>"
	  << " &nbsp;|&nbsp; <span class=\"fail\">" << fail << " fail</span>"
	  << " &nbsp;|&nbsp; <a href=\"index.html\">Kismet alerts</a></p>\n";
	o << "<table>\n<tr><th>Plugin</th><th>Description</th><th>Expected</th><th>Got</th><th>Status</th></tr>\n";
	for(const auto &tc: cases) {
		set exp_set(tc.expected.begin(), tc.expected.end());
		set<string> got_set;
		for(const auto &a: tc.got) { got_set.insert(a.header); }
		const bool ok = exp_set == got_set;
		o << "<tr>";
		o << "<td>" << esc(tc.name) << "</td>";
		o << "<td><span class=\"desc\">" << esc(tc.description) << "</span></td>";
		o << "<td>";
		for(const auto &h: tc.expected) { o << "<span class=\"badge\">" << esc(h) << "</span> "; }
		o << "</td>";
		o << "<td>";
		for(const auto &a: tc.got) {
			o << R"(<span class="badge got" title=")" << esc(a.text) << "\">" << esc(a.header) << "</span> ";
		}
		o << "</td>";
		o << "<td><span class=\"" << (ok ? "pass\">PASS" : "fail\">FAIL") << "</span></td>";
		o << "</tr>\n";
	}
	o << "</table>\n</body>\n</html>\n";
	return o.str();
}

// CSV
void write_csv(const vector<PcapRecord> &records, const path &path) {
	ofstream f(path);
	f << "path,test_name,observer,attacker,alert,mac,ts,details\n";
	auto q = [](const string &s) {
		string r = "\"";
		for(const char c: s) {
			if(c == '"') { r += '"'; }
			r += c;
		}
		return r + '"';
	};
	for(const auto &rec: records) {
		if(rec.alerts.empty()) {
			f << q(rec.path) << ',' << q(rec.test_name) << ',' << q(rec.observer) << ',' << q(rec.attacker) << ",,,,\n";
		} else {
			for(const auto &a: rec.alerts) {
				f << q(rec.path) << ',' << q(rec.test_name) << ',' << q(rec.observer) << ',' << q(rec.attacker) << ','
				  << q(a.header) << ',' << q(a.devmac) << ',' << a.ts_sec << ',' << q(a.text) << '\n';
			}
		}
	}
}
