// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#include "platform.hpp"

#include <algorithm>
#include <iomanip>
#include <locale>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace sg2042
{
namespace
{
bool has(const Owners& owners, const std::string& interface)
{
    for (const auto& [owner, interfaces] : owners)
        if (std::find(interfaces.begin(), interfaces.end(), interface) != interfaces.end())
            return true;
    return false;
}

std::string text(const Properties& properties, const std::string& name)
{
    auto value = property<std::string>(properties, name).value_or("");
    // An EEPROM placeholder is not a real serial/asset number.
    return value == "N/A" || value == "Unknown" ? "" : value;
}

int boolean(const Properties& properties, const std::string& name)
{
    const auto value = property<bool>(properties, name);
    return value ? (*value ? 1 : 2) : 3;
}

std::string suffix(const std::string& value)
{
    return value.substr(value.find_last_of('.') + 1);
}
} // namespace

std::string decimal(double value)
{
    std::ostringstream stream;
    stream.imbue(std::locale::classic());
    stream << std::setprecision(std::numeric_limits<double>::max_digits10) << value;
    return stream.str();
}

std::vector<Sensor> readSensors(Bus& bus)
{
    const auto tree = bus.tree("/xyz/openbmc_project/sensors", {sensorInterface});
    std::vector<Sensor> result;
    std::set<uint32_t> indices;
    for (const auto& [path, owners] : tree)
    {
        if (!indices.insert(indexFor(path)).second)
            throw std::runtime_error("SNMP sensor index collision: " + path);
        Sensor sensor;
        sensor.path = path;
        sensor.name = path.substr(path.find_last_of('/') + 1);
        try
        {
            const auto values = bus.get(path, sensorInterface);
            sensor.unit = suffix(text(values, "Unit"));
            sensor.reading = property<double>(values, "Value");
            bool available = sensor.reading && std::isfinite(*sensor.reading) &&
                             !sensor.unit.empty();
            constexpr auto availability = "xyz.openbmc_project.State.Decorator.Availability";
            constexpr auto operational = "xyz.openbmc_project.State.Decorator.OperationalStatus";
            if (has(owners, availability))
                available &= property<bool>(bus.get(path, availability), "Available").value_or(false);
            if (has(owners, operational))
                available &= property<bool>(bus.get(path, operational), "Functional").value_or(false);
            sensor.status = available ? 1 : 4;
            if (!available)
                sensor.reading.reset();
            else
            {
                for (const auto& [level, severity] :
                     std::vector<std::pair<std::string, int>>{{"Warning", 2}, {"Critical", 3}})
                {
                    const auto interface = "xyz.openbmc_project.Sensor.Threshold." + level;
                    if (!has(owners, interface))
                        continue;
                    const auto thresholds = bus.get(path, interface);
                    if (property<bool>(thresholds, level + "AlarmHigh").value_or(false) ||
                        property<bool>(thresholds, level + "AlarmLow").value_or(false))
                        sensor.status = std::max(sensor.status, severity);
                }
            }
        }
        catch (const std::exception&)
        {
            // Keep the identity/status, but never retain a stale/zero reading.
            sensor.status = 4;
            sensor.reading.reset();
        }
        result.emplace_back(std::move(sensor));
    }
    return result;
}

std::vector<Inventory> readInventory(Bus& bus)
{
    const auto tree = bus.tree("/xyz/openbmc_project/inventory", {itemInterface, assetInterface});
    std::vector<Inventory> result;
    std::set<uint32_t> indices;
    for (const auto& [path, owners] : tree)
    {
        if (!indices.insert(indexFor(path)).second)
            throw std::runtime_error("SNMP inventory index collision: " + path);
        Inventory item;
        item.path = path;
        item.name = path.substr(path.find_last_of('/') + 1);
        item.kind = "other";
        for (const auto& kind : {"System", "Board", "Chassis", "PowerSupply", "Fan"})
            if (has(owners, std::string(itemInterface) + "." + kind))
                item.kind = kind;
        try
        {
            if (has(owners, itemInterface))
            {
                const auto properties = bus.get(path, itemInterface);
                item.present = boolean(properties, "Present");
                const auto prettyName = text(properties, "PrettyName");
                if (!prettyName.empty())
                    item.name = prettyName;
            }
            if (has(owners, assetInterface))
            {
                const auto properties = bus.get(path, assetInterface);
                item.manufacturer = text(properties, "Manufacturer");
                item.model = text(properties, "Model");
                item.serial = text(properties, "SerialNumber");
                item.part = text(properties, "PartNumber");
            }
            if (has(owners, tagInterface))
                item.tag = text(bus.get(path, tagInterface), "AssetTag");
            constexpr auto operational = "xyz.openbmc_project.State.Decorator.OperationalStatus";
            if (has(owners, operational))
                item.functional = boolean(bus.get(path, operational), "Functional");
        }
        catch (const std::exception&)
        {
            // Preserve fields actually read; missing fields stay explicitly empty/unknown.
        }
        result.emplace_back(std::move(item));
    }
    return result;
}

Boot readBoot(Bus& bus)
{
    // SG2042 shares BootSource/BootMode on /boot. /boot/one_time only has Enabled.
    Boot boot;
    boot.source = property<std::string>(bus.get(bootPath, sourceInterface), "BootSource").value();
    boot.mode = property<std::string>(bus.get(bootPath, modeInterface), "BootMode").value();
    boot.enabled = property<bool>(bus.get(bootPath, enableInterface), "Enabled").value();
    boot.once = property<bool>(bus.get(oneTimePath, enableInterface), "Enabled").value();
    return boot;
}

int bootDevice(const Boot& boot)
{
    const auto mode = suffix(boot.mode);
    if (mode == "Setup") return 6;
    if (mode == "Safe") return 7;
    const std::vector<std::string> sources =
        {"Default", "Disk", "Network", "ExternalMedia", "RemovableMedia", "HTTP"};
    const auto found = std::find(sources.begin(), sources.end(), suffix(boot.source));
    if (found == sources.end())
        throw std::runtime_error("Unsupported D-Bus boot source");
    const int value = static_cast<int>(found - sources.begin()) + 1;
    return value == 6 ? 8 : value;
}

int bootPolicy(const Boot& boot)
{
    return boot.enabled ? (boot.once ? 2 : 3) : 1;
}

bool validSet(int object, int64_t value)
{
    return (object == 6 && value >= 1 && value <= 4) ||
           (object == 7 && value >= 1 && value <= 8) ||
           (object == 8 && value >= 1 && value <= 3);
}

void writeBoot(Bus& bus, int object, int value)
{
    if ((object != 7 && object != 8) || !validSet(object, value))
        throw std::invalid_argument("Invalid boot SET");
    const auto old = readBoot(bus);
    using Change = std::tuple<std::string, std::string, std::string, Value>;
    std::vector<Change> undo;
    auto change = [&](const std::string& path, const std::string& interface,
                      const std::string& property, const Value& after, const Value& before) {
        if (after == before) return;
        // Remember before issuing Set: a timeout can occur after the service applied it.
        undo.emplace_back(path, interface, property, before);
        bus.set(path, interface, property, after);
    };
    try
    {
        if (object == 7)
        {
            const std::vector<std::string> sources =
                {"Default", "Disk", "Network", "ExternalMedia", "RemovableMedia",
                 "Default", "Default", "HTTP"};
            const auto source = std::string(sourceInterface) + ".Sources." + sources.at(value - 1);
            const auto mode = std::string(modeInterface) + ".Modes." +
                              (value == 6 ? "Setup" : value == 7 ? "Safe" : "Regular");
            change(bootPath, sourceInterface, "BootSource", source, old.source);
            change(bootPath, modeInterface, "BootMode", mode, old.mode);
            // Device selection alone does not silently enable/disable an override.
        }
        else
        {
            change(oneTimePath, enableInterface, "Enabled", value == 2, old.once);
            change(bootPath, enableInterface, "Enabled", value != 1, old.enabled);
        }
    }
    catch (...)
    {
        bool failed = false;
        for (auto it = undo.rbegin(); it != undo.rend(); ++it)
        {
            try { bus.set(std::get<0>(*it), std::get<1>(*it), std::get<2>(*it), std::get<3>(*it)); }
            catch (...) { failed = true; }
        }
        if (failed)
            throw std::runtime_error("Boot SET failed and D-Bus rollback failed");
        throw;
    }
}

int powerState(Bus& bus)
{
    const auto state = suffix(property<std::string>(
        bus.get(chassisPath, chassisInterface), "CurrentPowerState").value());
    if (state == "Off") return 2;
    if (state == "On") return 3;
    return 1;
}

void powerAction(Bus& bus, int value)
{
    if (!validSet(6, value))
        throw std::invalid_argument("Invalid power action");
    if (value == 1) return;
    if (value == 4 && powerState(bus) != 3)
        throw std::invalid_argument("Cannot reboot a powered-off host");
    // Off is explicitly a chassis hard-off. Reboot uses the existing host power-cycle path.
    if (value == 4)
        bus.set(hostPath, hostInterface, "RequestedHostTransition",
                std::string(hostInterface) + ".Transition.Reboot");
    else
        bus.set(chassisPath, chassisInterface, "RequestedPowerTransition",
                std::string(chassisInterface) + (value == 2 ? ".Transition.On" : ".Transition.Off"));
}
} // namespace sg2042
