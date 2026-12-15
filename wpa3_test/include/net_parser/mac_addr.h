#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
namespace wpa3_tester {
// 48-bit MAC address - IEEE Std 802.11-2024, Section 9.2.4.3; RFC 7042, Section 2.1
struct MacAddr {
    static constexpr size_t len = 6;              // 48 bits = 6 octets - IEEE Std 802.11-2024, Section 9.2.4.3
    static constexpr size_t str_len = len * 3 - 1; // "xx:xx:xx:xx:xx:xx"
    static constexpr uint8_t broadcast_byte = 0xff; // broadcast: all octets 0xFF - RFC 7042, Section 2.1
    static constexpr uint8_t multicast_bit  = 0x01; // I/G bit: LSB of first octet - RFC 7042, Section 2.1
    std::array<uint8_t, len> bytes{};
    MacAddr() = default;
    explicit MacAddr(const uint8_t *src) {
        std::copy_n(src, len, bytes.begin());
    }
	explicit MacAddr(const std::string_view s) {
        if(s.size() != str_len)
            throw std::invalid_argument("MacAddr: expected \"xx:xx:xx:xx:xx:xx\"");
        auto hex_nibble = [](char c) -> uint8_t {
            if(c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
            if(c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
            if(c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
            throw std::invalid_argument("MacAddr: invalid hex digit");
        };
        for(size_t i = 0; i < len; ++i) {
            const size_t pos = i * 3;
            bytes[i] = static_cast<uint8_t>((hex_nibble(s[pos]) << 4) | hex_nibble(s[pos + 1]));
        }
    }
    MacAddr(const std::string &s) : MacAddr(std::string_view(s)) {}
    explicit MacAddr(const char *s) : MacAddr(std::string_view(s)) {}
    [[nodiscard]] std::string to_string() const {
        return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    }
    [[nodiscard]] static MacAddr broadcast() { MacAddr m; m.bytes.fill(broadcast_byte); return m; }
    [[nodiscard]] bool is_broadcast() const {
        return std::ranges::all_of(bytes, [](uint8_t b) { return b == broadcast_byte; });
    }
    [[nodiscard]] bool is_multicast() const { return (bytes[0] & multicast_bit) != 0; }
    [[nodiscard]] bool is_zero() const { return bytes == std::array<uint8_t, len>{}; }
    auto operator<=>(const MacAddr &) const = default;
    [[nodiscard]] bool operator==(const MacAddr &) const = default;
    friend bool operator==(const MacAddr &a, std::string_view b)       { return std::string_view(a.to_string()) == b; }
    friend bool operator==(std::string_view a, const MacAddr &b)       { return a == std::string_view(b.to_string()); }
    friend bool operator==(const MacAddr &a, const std::string &b)     { return a.to_string() == b; }
    friend bool operator==(const std::string &a, const MacAddr &b)     { return a == b.to_string(); }
};
}
inline std::ostream &operator<<(std::ostream &os, const wpa3_tester::MacAddr &m) {
    return os << m.to_string();
}
template<>
struct std::formatter<wpa3_tester::MacAddr>: formatter<string> {
	auto format(const wpa3_tester::MacAddr &m, auto &ctx) const {
		return formatter<string>::format(m.to_string(), ctx);
	}
};

template<>
struct std::hash<wpa3_tester::MacAddr> {
	size_t operator()(const wpa3_tester::MacAddr &m) const noexcept {
		// pack 6 bytes into uint64_t, hash the whole value at once
		uint64_t v = 0;
		for(size_t i = 0; i < wpa3_tester::MacAddr::len; ++i) {
			v = (v << 8) | m.bytes[i];
		}
		return std::hash<uint64_t>{}(v);
	}
};
