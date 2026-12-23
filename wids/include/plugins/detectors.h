#pragma once
#include <map>
#include <string>
#include <vector>
#include "plugins/frame.h"
#include "types.h"

namespace wpa3_tester {
class AuthSpoofDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	// src MAC -> first Alert seen for that source
	std::map<std::string, Alert> seen_;
	// src key -> destination, used to suppress per-source alerts in aggregates
	std::map<std::string, std::string> alert_dst_;
	// dst MAC -> (source MAC -> first timestamp) for SAE Auth rejections
	std::map<std::string, std::map<std::string, int64_t>> sources_;
};

class AssocSpoofDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	struct Stats {
		std::string src;
		std::string dst;
		uint16_t status = 0;
		std::vector<int64_t> timestamps;
	};

	// "src|dst" -> timestamps of non-retry AssocResp errors
	std::map<std::string, Stats> frames_;
};

class SaeFloodDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	// bssid -> commit timestamps
	std::map<std::string, std::vector<int64_t>> commits_;
};

class SaQueryDosDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	// target STA MAC (unprotected) or sorted MAC pair (protected) -> timestamps
	std::map<std::string, std::vector<int64_t>> requests_;
	std::map<std::string, std::string> pair_target_;
	std::map<std::string, bool> protected_;
};

class MalformedEapol1Detector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	// key: "src|dst" -> first Alert seen (avoid per-frame noise)
	std::map<std::string, Alert> seen_;
};

class ReflectionAttackDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	struct Request {
		std::string src;
		std::string dst;
	};

	// key: EAP id + opcode + src/dst + raw EAP-PWD payload
	std::map<std::string, Request> requests_;
	// "response_src|response_dst" -> first alert for that peer pair
	std::map<std::string, Alert> alerts_;
};

class InvalidCurveDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	// sorted peer pair -> negotiated EAP-PWD group from EAP-PWD-ID
	std::map<std::string, uint16_t> groups_;
	// sorted peer pair -> first alert
	std::map<std::string, Alert> alerts_;
};

class BeaconDowngradeDetector {
public:
	void on_frame(int64_t ts, const Dot11Frame &f);
	std::vector<Alert> finish();
private:
	struct BssidState {
		bool ht = false;
		bool vht = false;
		bool alerted = false;
	};

	// BSSID -> HT/VHT capability previously seen in beacons
	std::map<std::string, BssidState> states_;
	std::map<std::string, Alert> alerts_;
};

// Bl0ck (802.11 BAR/BA DoS, arXiv:2302.05899).
// Opens pcap directly to process TYPE_CTRL frames skipped by for_each_dot11.
// Alerts: BARSPOOF (FN!=0 BAR), BARSFLOOD (FN=0 BAR flood), BASPOOF (FN!=0 BA).
class Bl0ckDetector {
public:
	static std::vector<Alert> run(const std::filesystem::path &pcap);
};
}
