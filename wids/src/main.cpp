#include "cache.h"
#include "kismet.h"
#include "report.h"
#include "types.h"
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <print>
#include <string>
#include <string_view>
#include <vector>


using namespace std;
using namespace std::chrono;
using namespace std::filesystem;

static void usage(const char* argv0){
    std::println(stderr,
        "Usage:\n  {} --data_dir <path> [--out <dir>] [--force]\n  {} --pcap <file>     [--out <dir>] [--force]\n       [--test_name <n>] [--observer <o>] [--attacker <a>]\n\n  --data_dir  crawl for attacker_capture.pcap files (batch mode)\n  --pcap      single pcap file\n  --out       output directory (default: wids_out)\n  --force     ignore cache, re-run Kismet on every pcap",
        argv0, argv0);
}
static vector<PcapRecord> run_batch(const path& data_root,
                                         const path& out_dir,
                                         bool force)
{
    path cache_file = out_dir / "cache.json";
    Cache cache = force ? Cache{} : load_cache(cache_file);
    vector<path> pcaps;
    for (const auto& e : recursive_directory_iterator(data_root))
        if (e.path().filename() == "attacker_capture.pcap")
            pcaps.push_back(e.path());
    ranges::sort(pcaps);
    // Split into cached and uncached; run Kismet once for all uncached.
    vector<PcapRecord> records;
    vector<size_t> kismet_indices; // indices into records needing Kismet
    vector<path>    kismet_pcaps;
    for (const auto& pcap : pcaps) {
        PcapRecord rec;
        rec.path = relative(pcap, data_root).string();
        parse_pcap_path(pcap, data_root, rec.test_name, rec.observer, rec.attacker);
        if (!force && cache_hit(cache, pcap)) {
            rec.alerts = cache.at(pcap.string()).alerts;
            println(stderr, "[cache]  {:60}  {} alert(s)",
                    rec.test_name, rec.alerts.size());
        } else {
            kismet_indices.push_back(records.size());
            kismet_pcaps.push_back(pcap);
        }
        records.push_back(std::move(rec));
    }
    if (!kismet_pcaps.empty()) {
        println(stderr, "[kismet] processing {} pcap(s) in one session...",
                kismet_pcaps.size());
        auto batch = kismet_alerts_batch(kismet_pcaps);
        for (size_t i = 0; i < kismet_indices.size(); ++i) {
            size_t ri = kismet_indices[i];
            records[ri].alerts = std::move(batch[i]);
            const auto& rec = records[ri];
            print(stderr, "         {:60}  {} alert(s)", rec.test_name, rec.alerts.size());
            for (const auto& a : rec.alerts)
                print(stderr, "  [{}]", a.header);
            println(stderr, "");
            cache_store(cache, kismet_pcaps[i], records[ri].alerts);
        }
    }
    save_cache(cache, cache_file);
    return records;
}

int main(int argc, char* argv[]){
    path    data_dir;
    path    pcap_file;
    path    out_dir = "wids_out";
    string test_name;
    string observer;
    string attacker;
    bool        force = false;
    for (int i = 1; i < argc; ++i) {
        string_view a = argv[i];
        auto next = [&]() -> const char* { return (i + 1 < argc) ? argv[++i] : ""; };
        if      (a == "--data_dir")  data_dir  = next();
        else if (a == "--pcap")      pcap_file = next();
        else if (a == "--out")       out_dir   = next();
        else if (a == "--test_name") test_name = next();
        else if (a == "--observer")  observer  = next();
        else if (a == "--attacker")  attacker  = next();
        else if (a == "--force")     force     = true;
        else { println(stderr, "Unknown option: {}", argv[i]); usage(argv[0]); return 1; }
    }
    if (data_dir.empty() && pcap_file.empty()) { usage(argv[0]); return 1; }
    create_directories(out_dir);
    vector<PcapRecord> records;
    if (!data_dir.empty()) {
        records = run_batch(data_dir, out_dir, force);
    } else {
        PcapRecord rec;
        rec.path = pcap_file.string();
        parse_pcap_path(pcap_file, pcap_file.parent_path(),
                        rec.test_name, rec.observer, rec.attacker);
        if (!test_name.empty()) rec.test_name = test_name;
        if (!observer.empty())  rec.observer  = observer;
        if (!attacker.empty())  rec.attacker  = attacker;
        path cache_file = out_dir / "cache.json";
        Cache cache = force ? Cache{} : load_cache(cache_file);
        if (!force && cache_hit(cache, pcap_file)) {
            rec.alerts = cache.at(pcap_file.string()).alerts;
            println(stderr, "[cache]  {}  {} alert(s)",
                    rec.path, rec.alerts.size());
        } else {
            println(stderr, "[kismet] {}", rec.path);
            rec.alerts = kismet_alerts_for(pcap_file);
            println(stderr, "         {} alert(s)", rec.alerts.size());
            cache_store(cache, pcap_file, rec.alerts);
        }
        save_cache(cache, cache_file);
        records.push_back(std::move(rec));
    }
    path html = out_dir / "index.html";
    path csv  = out_dir / "alerts.csv";
    { ofstream f(html); f << build_html(records); }
    write_csv(records, csv);
    println("HTML: {}\nCSV:  {}", html.c_str(), csv.c_str());
    return 0;
}
