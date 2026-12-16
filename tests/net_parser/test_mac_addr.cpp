#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>
#include <array>
#include <cstdint>
#include <stdexcept>
#include "net_parser/mac_addr.h"
using wpa3_tester::MacAddr;
TEST_CASE("MacAddr - default constructed is zero") {
	CHECK(MacAddr().is_zero());
	CHECK_EQ(MacAddr().to_string(), "00:00:00:00:00:00");
}
TEST_CASE("MacAddr - construct from bytes") {
	const std::array<uint8_t, 6> raw{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
	const MacAddr m(raw.data());
	CHECK_EQ(m.to_string(), "aa:bb:cc:dd:ee:ff");
}
TEST_CASE("MacAddr - construct from string") {
	CHECK_EQ(MacAddr("aa:bb:cc:dd:ee:ff").to_string(), "aa:bb:cc:dd:ee:ff");
	CHECK_EQ(MacAddr("00:11:22:33:44:55").to_string(), "00:11:22:33:44:55");
	CHECK_EQ(MacAddr("AA:BB:CC:DD:EE:FF").to_string(), "aa:bb:cc:dd:ee:ff");
	const std::string s = "aa:bb:cc:dd:ee:ff";
	const MacAddr implicit = s;
	CHECK_EQ(implicit.to_string(), s);
}
TEST_CASE("MacAddr - string parse errors") {
	CHECK_THROWS_AS(MacAddr("aa:bb:cc:dd:ee"), std::invalid_argument);
	CHECK_THROWS_AS(MacAddr("aa:bb:cc:dd:ee:ff:00"), std::invalid_argument);
	CHECK_THROWS_AS(MacAddr("zz:bb:cc:dd:ee:ff"), std::invalid_argument);
}
TEST_CASE("MacAddr - is_broadcast") {
	CHECK(MacAddr::broadcast().is_broadcast());
	CHECK_FALSE(MacAddr("ff:ff:ff:ff:ff:fe").is_broadcast());
	CHECK_FALSE(MacAddr("00:11:22:33:44:55").is_broadcast());
}
TEST_CASE("MacAddr - is_multicast") {
	CHECK(MacAddr("01:00:5e:00:00:01").is_multicast()); // IPv4 multicast
	CHECK(MacAddr::broadcast().is_multicast()); // broadcast has multicast bit set
	CHECK_FALSE(MacAddr("00:11:22:33:44:55").is_multicast());
	CHECK_FALSE(MacAddr("02:11:22:33:44:55").is_multicast()); // locally administered, not multicast
}
TEST_CASE("MacAddr - is_zero") {
	CHECK(MacAddr("00:00:00:00:00:00").is_zero());
	CHECK_FALSE(MacAddr("00:00:00:00:00:01").is_zero());
}
TEST_CASE("MacAddr - comparison") {
	const MacAddr a("aa:bb:cc:dd:ee:ff");
	const MacAddr b("aa:bb:cc:dd:ee:ff");
	const MacAddr c("00:11:22:33:44:55");
	CHECK_EQ(a, b);
	CHECK_NE(a, c);
	CHECK_LT(c, a);
}
TEST_CASE("MacAddr - formatter") {
	CHECK_EQ(std::format("{}", MacAddr("aa:bb:cc:dd:ee:ff")), "aa:bb:cc:dd:ee:ff");
	CHECK_EQ(std::format("src={} dst={}", MacAddr("aa:bb:cc:00:00:01"), MacAddr::broadcast()),
	         "src=aa:bb:cc:00:00:01 dst=ff:ff:ff:ff:ff:ff");
}
