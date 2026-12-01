#pragma once
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
namespace wpa3_tester::overview {
struct DirStamp { time_t newest = 0; uint64_t sum = 0; };
inline DirStamp dir_stamp(const std::filesystem::path &dir) {
	DirStamp s;
	if(!std::filesystem::exists(dir)) return s;
	// skip observer/ subtrees - result_overview writes derived CSV/PNG files there,
	// which rsync --delete then removes on the next sync, causing a permanent cache-miss cycle
	for(auto it = std::filesystem::recursive_directory_iterator(
			dir, std::filesystem::directory_options::skip_permission_denied);
		it != std::filesystem::recursive_directory_iterator{};
		++it) {
		if(it->is_directory()) {
			if(it->path().filename() == "observer") it.disable_recursion_pending();
			continue;
		}
		struct stat st{};
		if(stat(it->path().c_str(), &st) != 0) continue;
		if(st.st_mtime > s.newest) s.newest = st.st_mtime;
		s.sum += static_cast<uint64_t>(st.st_mtime);
	}
	return s;
}
// ponytail: kept for two-source overload compatibility
inline time_t newest_mtime(const std::filesystem::path &dir) { return dir_stamp(dir).newest; }
inline DirStamp read_data_stamp(const std::filesystem::path &page_dir) {
	std::ifstream f(page_dir / ".data_stamp");
	if(!f) return {};
	DirStamp s;
	f >> s.newest >> s.sum;
	return s;
}
inline void write_data_stamp(const std::filesystem::path &page_dir, const std::filesystem::path &data_dir) {
	const auto s = dir_stamp(data_dir);
	std::ofstream f(page_dir / ".data_stamp");
	f << s.newest << ' ' << s.sum;
}
inline void write_data_stamp(const std::filesystem::path &page_dir,
	const std::filesystem::path &d1, const std::filesystem::path &d2) {
	const auto s1 = dir_stamp(d1), s2 = dir_stamp(d2);
	std::ofstream f(page_dir / ".data_stamp");
	f << std::max(s1.newest, s2.newest) << ' ' << (s1.sum + s2.sum);
}
inline bool data_unchanged(const std::filesystem::path &page_dir, const std::filesystem::path &data_dir) {
	const auto cur = dir_stamp(data_dir);
	if(cur.newest == 0) return false;
	const auto saved = read_data_stamp(page_dir);
	return saved.newest == cur.newest && saved.sum == cur.sum;
}
inline bool data_unchanged(const std::filesystem::path &page_dir,
	const std::filesystem::path &d1, const std::filesystem::path &d2) {
	const auto s1 = dir_stamp(d1), s2 = dir_stamp(d2);
	const DirStamp cur{ std::max(s1.newest, s2.newest), s1.sum + s2.sum };
	if(cur.newest == 0) return false;
	const auto saved = read_data_stamp(page_dir);
	return saved.newest == cur.newest && saved.sum == cur.sum;
}
}
