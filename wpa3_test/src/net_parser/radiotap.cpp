#include "net_parser/byte_order.h"
#include "net_parser/radiotap_defs.h"

namespace wpa3_tester::radiotap {

// {alignment, field_size} pairs from https://www.radiotap.org/fields/defined
// NOTE: incomplete, only fields needed for field_offset traversal
struct FieldLayout {
	size_t align;
	size_t size;
};

static std::optional<FieldLayout> field_layout(const unsigned field_index) {
	switch(field_index) {
	case TSFT: return FieldLayout{ 8, 8 };			// u64
	case FLAGS: return FieldLayout{ 1, 1 };			// u8
	case RATE: return FieldLayout{ 1, 1 };			// u8
	case CHANNEL: return FieldLayout{ 2, 4 };		// u16 freq + u16 flags
	case FHSS: return FieldLayout{ 2, 2 };			// u8 hop_set + u8 hop_pattern
	case DBM_ANTSIGNAL: return FieldLayout{ 1, 1 }; // s8
	default: return std::nullopt;
	}
}

std::optional<size_t> field_offset(
	const std::span<const uint8_t> raw, const size_t rt_len, const unsigned target_field) {
	if(rt_len < RT_HDR_SIZE || raw.size() < rt_len || raw[0] != VERSION) { return std::nullopt; }

	size_t present_end = RT_PRESENT_OFFSET;
	while(true) {
		if(present_end > rt_len || rt_len - present_end < sizeof(uint32_t)) { return std::nullopt; }
		const auto word = byte_order::load_le<uint32_t>(raw.data() + present_end);
		present_end += sizeof(uint32_t);
		if(!(word & RT_EXT)) { break; }
	}

	size_t field_off = present_end;
	bool radiotap_namespace = true;
	size_t word_idx = 0;
	for(size_t word_off = RT_PRESENT_OFFSET; word_off < present_end; word_off += sizeof(uint32_t), ++word_idx) {
		const auto word = byte_order::load_le<uint32_t>(raw.data() + word_off);
		for(unsigned bit = 0; bit < 32; ++bit) {
			if(!(word & (1u << bit))) { continue; }

			if(bit == RADIOTAP_NAMESPACE) {
				radiotap_namespace = true;
				continue;
			}
			if(bit == VENDOR_NAMESPACE) {
				radiotap_namespace = false;
				field_off = (field_off + VENDOR_NS_ALIGN - 1) & ~(VENDOR_NS_ALIGN - 1);
				if(field_off > rt_len || rt_len - field_off < VENDOR_NS_HDR_SIZE) { return std::nullopt; }
				const size_t skip = byte_order::load_le<uint16_t>(raw.data() + field_off + VENDOR_NS_SKIP_OFF);
				if(skip > rt_len - field_off - VENDOR_NS_HDR_SIZE) { return std::nullopt; }
				field_off += VENDOR_NS_HDR_SIZE + skip;
				continue;
			}
			if(bit == EXT || !radiotap_namespace) { continue; }

			const auto layout = field_layout(bit);
			if(!layout) { return std::nullopt; }
			field_off = (field_off + layout->align - 1) & ~(layout->align - 1);
			if(field_off > rt_len || layout->size > rt_len - field_off) { return std::nullopt; }
			if(word_idx == 0 && bit == target_field) { return field_off; }
			field_off += layout->size;
		}
	}
	return std::nullopt;
}

int8_t get_signal(const std::vector<uint8_t> &raw, const uint16_t rt_len) {
	const auto off = field_offset(raw, rt_len, DBM_ANTSIGNAL);
	return off ? static_cast<int8_t>(raw[*off]) : 0;
}

uint16_t get_channel_freq(const std::vector<uint8_t> &raw, const uint16_t rt_len) {
	const auto off = field_offset(raw, rt_len, CHANNEL);
	if(!off || *off + 2 > rt_len) { return 0; }
	return byte_order::load_le<uint16_t>(raw.data() + *off);
}

}
