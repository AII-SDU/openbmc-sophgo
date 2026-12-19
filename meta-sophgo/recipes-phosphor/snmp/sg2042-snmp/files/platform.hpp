// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#pragma once

#include <cmath>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace sg2042
{
using Value = std::variant<std::string, double, bool, int64_t, uint64_t>;
using Properties = std::map<std::string, Value>;
using Owners = std::map<std::string, std::vector<std::string>>;
using Tree = std::map<std::string, Owners>;

inline constexpr auto sensorInterface = "xyz.openbmc_project.Sensor.Value";
inline constexpr auto itemInterface = "xyz.openbmc_project.Inventory.Item";
inline constexpr auto assetInterface = "xyz.openbmc_project.Inventory.Decorator.Asset";
inline constexpr auto tagInterface = "xyz.openbmc_project.Inventory.Decorator.AssetTag";
inline constexpr auto enableInterface = "xyz.openbmc_project.Object.Enable";
inline constexpr auto sourceInterface = "xyz.openbmc_project.Control.Boot.Source";
inline constexpr auto modeInterface = "xyz.openbmc_project.Control.Boot.Mode";
inline constexpr auto chassisInterface = "xyz.openbmc_project.State.Chassis";
inline constexpr auto hostInterface = "xyz.openbmc_project.State.Host";
inline constexpr auto bootPath = "/xyz/openbmc_project/control/host0/boot";
inline constexpr auto oneTimePath = "/xyz/openbmc_project/control/host0/boot/one_time";
inline constexpr auto chassisPath = "/xyz/openbmc_project/state/chassis0";
inline constexpr auto hostPath = "/xyz/openbmc_project/state/host0";
inline constexpr auto boardPath =
    "/xyz/openbmc_project/inventory/system/board/DongShan_SG2042";

class Bus
{
  public:
    virtual ~Bus() = default;
    virtual Tree tree(const std::string& root,
                      const std::vector<std::string>& interfaces) = 0;
    virtual Properties get(const std::string& path, const std::string& interface) = 0;
    virtual void set(const std::string& path, const std::string& interface,
                     const std::string& property, const Value& value) = 0;
};

template <class T>
std::optional<T> property(const Properties& properties, const std::string& name)
{
    const auto it = properties.find(name);
    if (it != properties.end())
        if (const auto* value = std::get_if<T>(&it->second))
            return *value;
    return std::nullopt;
}

inline uint32_t indexFor(const std::string& path)
{
    // A deterministic positive Integer32, unchanged by discovery order/reboot.
    uint32_t hash = 2166136261U;
    for (unsigned char c : path)
        hash = (hash ^ c) * 16777619U;
    hash &= 0x7fffffffU;
    return hash == 0 ? 1U : hash;
}

inline std::optional<int32_t> milliValue(double value)
{
    const double scaled = std::round(value * 1000.0);
    if (!std::isfinite(scaled) || scaled < std::numeric_limits<int32_t>::min() ||
        scaled > std::numeric_limits<int32_t>::max())
        return std::nullopt;
    return static_cast<int32_t>(scaled);
}

struct Sensor
{
    std::string path, name, unit;
    std::optional<double> reading;
    // ok(1), warning(2), critical(3), unavailable(4)
    int status = 4;
};

struct Inventory
{
    std::string path, name, kind, manufacturer, model, serial, part, tag;
    // yes(1), no(2), unknown(3)
    int present = 3;
    int functional = 3;
};

struct Boot
{
    std::string source, mode;
    bool enabled = false;
    bool once = false;
};

std::vector<Sensor> readSensors(Bus& bus);
std::vector<Inventory> readInventory(Bus& bus);
Boot readBoot(Bus& bus);
int bootDevice(const Boot& boot);
int bootPolicy(const Boot& boot);
void writeBoot(Bus& bus, int object, int value);
int powerState(Bus& bus);
void powerAction(Bus& bus, int value);
bool validSet(int object, int64_t value);
std::string decimal(double value);
} // namespace sg2042
