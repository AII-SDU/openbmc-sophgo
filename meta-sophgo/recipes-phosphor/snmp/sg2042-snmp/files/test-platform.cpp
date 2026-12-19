// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#include "platform.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <utility>

using namespace sg2042;
namespace
{
int checks = 0;
void expect(bool condition, const std::string& what)
{
    ++checks;
    if (!condition) throw std::runtime_error(what);
}
template<class F> void fails(F&& action, const std::string& what)
{
    bool failed = false;
    try { action(); } catch (const std::exception&) { failed = true; }
    expect(failed, what);
}
class FakeBus : public Bus
{
  public:
    std::map<std::string, std::map<std::string, Properties>> objects;
    int writes = 0;
    int failAt = 0;
    Tree tree(const std::string& root, const std::vector<std::string>& filters) override
    {
        Tree result;
        for (const auto& [path, interfaces] : objects)
        {
            bool matched = false;
            std::vector<std::string> names;
            for (const auto& [interface, properties] : interfaces)
            {
                names.emplace_back(interface);
                matched |= std::find(filters.begin(), filters.end(), interface) != filters.end();
            }
            if (matched && path.find(root) == 0) result[path]["test.owner"] = names;
        }
        return result;
    }
    Properties get(const std::string& path, const std::string& interface) override
    {
        return objects.at(path).at(interface);
    }
    void set(const std::string& path, const std::string& interface,
             const std::string& property, const Value& value) override
    {
        ++writes;
        if (writes == failAt) throw std::runtime_error("Injected D-Bus write failure");
        objects.at(path).at(interface).at(property) = value;
    }
};

void sensorTests()
{
    expect(milliValue(1.205) == 1205, "1.205 A preserves input current precision");
    expect(milliValue(19.937) == 19937, "19.937 A preserves output current precision");
    expect(milliValue(222.5) == 222500, "222.5 V does not truncate or wrap");
    expect(milliValue(-12.375) == -12375, "negative temperatures are signed");
    expect(milliValue(0.0) == 0, "a real zero remains valid");
    expect(!milliValue(std::nan("")), "NaN is not zero");
    expect(!milliValue(std::numeric_limits<double>::infinity()), "infinity is unavailable");
    expect(!milliValue(3000000), "Integer32 overflow is not wrapped");
    expect(std::stod(decimal(19.937)) == 19.937, "decimal round-trips");
    FakeBus bus;
    const std::string path = "/xyz/openbmc_project/sensors/current/PSU2_Input_Current";
    const std::string available = "xyz.openbmc_project.State.Decorator.Availability";
    const std::string critical = "xyz.openbmc_project.Sensor.Threshold.Critical";
    bus.objects[path][sensorInterface] = {{"Value", 1.205},
        {"Unit", std::string("xyz.openbmc_project.Sensor.Value.Unit.Amperes")}};
    bus.objects[path][available] = {{"Available", true}};
    bus.objects[path][critical] = {{"CriticalAlarmHigh", false}};
    auto sensors = readSensors(bus);
    expect(sensors.size() == 1, "actual D-Bus sensor enumerated");
    expect(sensors[0].reading == 1.205 && sensors[0].unit == "Amperes", "D-Bus units are not IPMI raw factors");
    expect(sensors[0].status == 1, "valid sensor is ok");
    bus.objects[path][critical]["CriticalAlarmHigh"] = true;
    expect(readSensors(bus)[0].status == 3, "critical alarm maps to critical");
    bus.objects[path][available]["Available"] = false;
    sensors = readSensors(bus);
    expect(!sensors[0].reading && sensors[0].status == 4, "unavailable never returns zero/stale value");
    bus.objects[path][available]["Available"] = true;
    bus.objects[path][sensorInterface]["Value"] = std::nan("");
    expect(!readSensors(bus)[0].reading, "NaN sensor value is unavailable");
    bus.objects.clear();
    expect(readSensors(bus).empty(), "removed D-Bus object disappears");
    expect(indexFor(path) == indexFor(path) && indexFor(path) > 0, "index is stable and positive");
    expect(indexFor(path) != indexFor(path + "2"), "different path gets a different index");
}

void bootTests()
{
    FakeBus bus;
    const std::string defaultSource = std::string(sourceInterface) + ".Sources.Default";
    const std::string regularMode = std::string(modeInterface) + ".Modes.Regular";
    bus.objects[bootPath][sourceInterface] = {{"BootSource", defaultSource}};
    bus.objects[bootPath][modeInterface] = {{"BootMode", regularMode}};
    bus.objects[bootPath][enableInterface] = {{"Enabled", false}};
    bus.objects[oneTimePath][enableInterface] = {{"Enabled", false}};
    expect(bootDevice(readBoot(bus)) == 1, "default boot device");
    expect(bootPolicy(readBoot(bus)) == 1, "disabled boot policy");
    writeBoot(bus, 7, 3);
    expect(bootDevice(readBoot(bus)) == 3, "network maps to root BootSource");
    expect(!readBoot(bus).enabled, "device does not implicitly enable override");
    writeBoot(bus, 8, 2);
    expect(bootPolicy(readBoot(bus)) == 2, "one-time enables both flags");
    writeBoot(bus, 8, 3);
    expect(bootPolicy(readBoot(bus)) == 3 && !readBoot(bus).once, "continuous disables one_time");
    writeBoot(bus, 7, 6);
    expect(bootDevice(readBoot(bus)) == 6, "setup maps BootMode and resets source");
    writeBoot(bus, 7, 2);
    expect(bootDevice(readBoot(bus)) == 2 && readBoot(bus).mode == regularMode, "disk clears old setup mode");
    writeBoot(bus, 7, 8);
    expect(bootDevice(readBoot(bus)) == 8, "HTTP has its own explicit value");
    const auto before = readBoot(bus);
    bus.failAt = bus.writes + 2;
    fails([&]{writeBoot(bus, 7, 6);}, "injected second Set fails");
    const auto after = readBoot(bus);
    expect(after.source == before.source && after.mode == before.mode, "partial source/mode writes rolled back");
    bus.failAt = 0;
    const int writes = bus.writes;
    fails([&]{writeBoot(bus, 7, 9);}, "invalid device rejected");
    expect(bus.writes == writes, "invalid device has no side effects");
    expect(!validSet(6, 4294967298LL), "wide integer cannot truncate to power-on action");
    expect(!validSet(6, -1) && !validSet(7, 0) && !validSet(8, 4), "invalid SET ranges rejected");
    writeBoot(bus, 8, 1);
    expect(bootPolicy(readBoot(bus)) == 1, "boot override can be disabled");
}

void powerAndAssetTests()
{
    FakeBus bus;
    bus.objects[chassisPath][chassisInterface] = {
        {"CurrentPowerState", std::string(chassisInterface) + ".PowerState.Off"},
        {"RequestedPowerTransition", std::string(chassisInterface) + ".Transition.Off"}};
    bus.objects[hostPath][hostInterface] = {
        {"RequestedHostTransition", std::string(hostInterface) + ".Transition.Off"}};
    expect(powerState(bus) == 2, "chassis off maps correctly");
    fails([&]{powerAction(bus, 4);}, "reboot on off host is rejected");
    expect(bus.writes == 0, "rejected reboot never changes hardware");
    powerAction(bus, 1);
    expect(bus.writes == 0, "noAction is a no-op");
    powerAction(bus, 2);
    expect(property<std::string>(bus.get(chassisPath, chassisInterface), "RequestedPowerTransition") ==
        std::string(chassisInterface) + ".Transition.On", "power-on uses existing chassis transition");
    bus.objects[chassisPath][chassisInterface]["CurrentPowerState"] =
        std::string(chassisInterface) + ".PowerState.On";
    powerAction(bus, 4);
    expect(property<std::string>(bus.get(hostPath, hostInterface), "RequestedHostTransition") ==
        std::string(hostInterface) + ".Transition.Reboot", "reboot uses host transition");
    const int writes = bus.writes;
    fails([&]{powerAction(bus, 0);}, "unknown action rejected");
    expect(bus.writes == writes, "unknown action has no side effects");
    bus.objects[boardPath][itemInterface] = {{"PrettyName", std::string("DongShan SG2042 BMC")}, {"Present", true}};
    bus.objects[boardPath][assetInterface] = {{"Model", std::string("SG2042")}, {"SerialNumber", std::string("N/A")}};
    bus.objects[boardPath][std::string(itemInterface) + ".Board"] = {};
    auto inventory = readInventory(bus);
    expect(inventory.size() == 1 && inventory[0].model == "SG2042", "actual board inventory exposed");
    expect(inventory[0].serial.empty() && inventory[0].tag.empty(), "missing asset data is not invented");
    expect(inventory[0].kind == "Board" && inventory[0].present == 1, "board type/presence mapped");
}
} // namespace

int main()
{
    try
    {
        sensorTests();
        bootTests();
        powerAndAssetTests();
        std::cout << "PASS: " << checks << " platform mapping/error-path checks\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "FAIL after " << checks << " checks: " << error.what() << '\n';
        return 1;
    }
}
