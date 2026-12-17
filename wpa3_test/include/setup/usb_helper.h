#pragma once
#include <filesystem>
#include <string>
#include <vector>
namespace wpa3_tester {
struct UsbResetInfo {
	std::filesystem::path dev_path; // e.g. /sys/bus/usb/devices/1-1.4.4.3
	std::string iface_id;			// e.g. "1-1.4.4.3"
	std::string driver_name;		// e.g. "rtl8852au" (usb_driver.name)
	std::string module_name;		// e.g. "8852au"    (ko filename, for modprobe)
	std::string vendor_id;			// e.g. "0cf3"
	std::string product_id;			// e.g. "9271"
	int speed_mbps = 0;				// e.g. 480 or 5000, from sysfs speed
	int bcd_usb = 0;				// e.g. 300 for USB 3.0, from sysfs bcdUSB
};
std::vector<UsbResetInfo> collect_all_usb_devices();
void usb_bus_reset(const std::vector<UsbResetInfo> &devs);
void reset_usb_ifaces();
}
