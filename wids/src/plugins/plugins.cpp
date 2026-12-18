#include "plugins/plugins.h"
#include <filesystem>
#include <string_view>
#include <vector>

// forward declarations
std::vector<Alert> run_assoc_spoof(const std::filesystem::path &);
std::vector<Alert> run_sae_flood(const std::filesystem::path &);
std::vector<Alert> run_sa_query_dos(const std::filesystem::path &);
std::vector<Alert> run_malformed_eapol1(const std::filesystem::path &);

std::vector<Alert> run_plugins(const std::filesystem::path &pcap, const std::string_view hint) {
	auto has = [&](const std::string_view s) { return hint.empty() || hint.find(s) != std::string_view::npos; };
	std::vector<Alert> out;
	if(has("assoc_spoof") || has("ghost") || has("peer_deceiver") || has("bad_token") || has("no_connect")) {
		out.append_range(run_assoc_spoof(pcap));
	}
	if(has("sae_flood") || has("dragondrain") || has("cookie_guzzler") || has("double_decker") ||
		has("memory_omnivore") || has("pmk_gobbler") || has("sae_dos")) {
		out.append_range(run_sae_flood(pcap));
	}
	if(has("sa_query")) { out.append_range(run_sa_query_dos(pcap)); }
	if(has("malformed_eapol") || has("eapol")) { out.append_range(run_malformed_eapol1(pcap)); }
	return out;
}
