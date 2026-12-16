#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "attacks/DoS_hard/dos_helpers.h"
#include "attacks/components/sniffer_helper.h"
#include "net_parser/radiotap_defs.h"

namespace {
using wpa3_tester::frame_raw_t;

frame_raw_t make_radiotap(const std::vector<uint32_t> &present_words, const size_t extra_field_bytes = 1) {
	const size_t rt_len = wpa3_tester::radiotap::RT_PRESENT_OFFSET +
		present_words.size() * sizeof(wpa3_tester::radiotap::PresentFlags) + extra_field_bytes;
	frame_raw_t frame(rt_len, 0);
	frame[2] = static_cast<uint8_t>(rt_len & 0xff);
	frame[3] = static_cast<uint8_t>((rt_len >> 8) & 0xff);
	size_t offset = wpa3_tester::radiotap::RT_PRESENT_OFFSET;
	for(const uint32_t word: present_words) {
		for(unsigned byte = 0; byte < 4; ++byte) frame[offset++] = static_cast<uint8_t>((word >> (byte * 8)) & 0xff);
	}
	return frame;
}

size_t expected_flags_offset(const std::vector<uint32_t> &present_words) {
	size_t offset = wpa3_tester::radiotap::RT_PRESENT_OFFSET +
		present_words.size() * sizeof(wpa3_tester::radiotap::PresentFlags);
	if(present_words.front() & wpa3_tester::radiotap::RT_TSFT) {
		offset = (offset + wpa3_tester::radiotap::RT_TSFT_SIZE - 1) & ~(wpa3_tester::radiotap::RT_TSFT_SIZE - 1);
		offset += wpa3_tester::radiotap::RT_TSFT_SIZE;
	}
	return offset;
}
}

TEST_CASE("radiotap_bad_fcs reads the Flags field") {
	const std::vector<uint32_t> present = { wpa3_tester::radiotap::RT_FLAGS };
	auto frame = make_radiotap(present);
	frame[expected_flags_offset(present)] = wpa3_tester::radiotap::F_BADFCS;

	CHECK_LT(wpa3_tester::components::radiotap_bad_fcs(frame, static_cast, uint16_t>(frame.size())));

	frame[expected_flags_offset(present)] = 0;
	CHECK_FALSE(wpa3_tester::components::radiotap_bad_fcs(frame, static_cast<uint16_t>(frame.size())));
}

TEST_CASE("radiotap_bad_fcs accounts for TSFT alignment") {
	const std::vector present = { wpa3_tester::radiotap::RT_TSFT | wpa3_tester::radiotap::RT_FLAGS };
	auto frame = make_radiotap(present, 17);
	frame[expected_flags_offset(present)] = wpa3_tester::radiotap::F_BADFCS;

	CHECK_LT(wpa3_tester::components::radiotap_bad_fcs(frame, static_cast, uint16_t>(frame.size())));
}

TEST_CASE("radiotap_bad_fcs follows extended present words and namespace switches") {
	const std::vector<uint32_t> present = { wpa3_tester::radiotap::RT_FLAGS | wpa3_tester::radiotap::RT_EXT,
		wpa3_tester::radiotap::RT_VENDOR_NS | wpa3_tester::radiotap::RT_EXT,
		wpa3_tester::radiotap::RT_RADIOTAP_NS };
	auto frame = make_radiotap(present, 8);
	frame[expected_flags_offset(present)] = wpa3_tester::radiotap::F_BADFCS | wpa3_tester::radiotap::F_FCS;

	CHECK_LT(wpa3_tester::components::radiotap_bad_fcs(frame, static_cast, uint16_t>(frame.size())));
	CHECK(wpa3_tester::dos_helpers::check_fcs_present(frame));
}

TEST_CASE("radiotap_bad_fcs rejects absent or truncated Flags fields") {
	auto no_flags = make_radiotap({ 0 });
	CHECK_FALSE(wpa3_tester::components::radiotap_bad_fcs(no_flags, static_cast<uint16_t>(no_flags.size())));
	CHECK_FALSE(wpa3_tester::dos_helpers::check_fcs_present(no_flags));

	auto missing_extended_word = make_radiotap({ wpa3_tester::radiotap::RT_FLAGS | wpa3_tester::radiotap::RT_EXT });
	CHECK_FALSE(wpa3_tester::components::radiotap_bad_fcs(
		missing_extended_word, static_cast<uint16_t>(missing_extended_word.size())));
	CHECK_FALSE(wpa3_tester::dos_helpers::check_fcs_present(missing_extended_word));

	auto short_flags = make_radiotap({ wpa3_tester::radiotap::RT_FLAGS }, 0);
	CHECK_FALSE(wpa3_tester::components::radiotap_bad_fcs(short_flags, static_cast<uint16_t>(short_flags.size())));
	CHECK_FALSE(wpa3_tester::dos_helpers::check_fcs_present(short_flags));
}

TEST_CASE("check_fcs_present reports the radiotap FCS flag") {
	const std::vector<uint32_t> present = { wpa3_tester::radiotap::RT_FLAGS };
	auto frame = make_radiotap(present);
	frame[expected_flags_offset(present)] = wpa3_tester::radiotap::F_FCS;

	CHECK(wpa3_tester::dos_helpers::check_fcs_present(frame));
	CHECK_FALSE(wpa3_tester::components::radiotap_bad_fcs(frame, static_cast<uint16_t>(frame.size())));

	frame[expected_flags_offset(present)] = 0;
	CHECK_FALSE(wpa3_tester::dos_helpers::check_fcs_present(frame));
}
