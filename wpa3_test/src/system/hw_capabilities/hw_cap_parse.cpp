#include <random>
#include "config/RunStatus.h"
#include "system/hw_capabilities.h"
namespace wpa3_tester{
using namespace std;
using namespace filesystem;
MacAddr hw_capabilities::rand_mac(){
	static mt19937 gen(random_device{}());
	uniform_int_distribution<uint8_t> dis;
	array<uint8_t, MacAddr::len> bytes{};
	ranges::generate(bytes, [&]{ return dis(gen); });
	return MacAddr(bytes.data());
}
}