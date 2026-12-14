#pragma once
#include <string>
#include <vector>
struct Alert {
    int64_t     ts_sec = 0;
    std::string phyname;
    std::string devmac;
    std::string header;
    std::string text;
};

struct PcapRecord {
    std::string        path;       // relative to data_root
    std::string        test_name;
    std::string        observer;   // tshark / tcpdump
    std::string        attacker;
    std::vector<Alert> alerts;
};
