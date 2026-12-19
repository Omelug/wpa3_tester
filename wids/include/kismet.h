#pragma once
#include <filesystem>
#include <vector>
#include "types.h"

std::vector<std::vector<Alert>> kismet_alerts_batch(const std::vector<std::filesystem::path> &pcaps);
std::vector<Alert> kismet_alerts_for(const std::filesystem::path &pcap);
// Kismet parses the reason code even on Protected (encrypted) Deauth frames,
// where the body is CCMP ciphertext and the bytes are meaningless without the
// network key. Drop DEAUTHCODEINVALID alerts explainable by such a frame.
void filter_protected_deauth_alerts(const std::filesystem::path &pcap, std::vector<Alert> &alerts);
