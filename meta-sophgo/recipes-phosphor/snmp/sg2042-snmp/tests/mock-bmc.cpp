// SPDX-License-Identifier: Apache-2.0
// Isolated test fixture only. Never installed in the BMC image.
#include "platform.hpp"
#include <systemd/sd-bus.h>
#include <algorithm>
#include <cerrno>
#include <iostream>
#include <map>
#include <stdexcept>

using namespace sg2042;
namespace
{
constexpr auto mapper = "xyz.openbmc_project.ObjectMapper";
struct Object { std::string path, interface; Properties properties; };
std::map<std::pair<std::string, std::string>, Object> objects;
void check(int value) { if (value < 0) throw std::runtime_error(std::to_string(value)); }
int get(sd_bus*, const char*, const char*, const char* property,
        sd_bus_message* reply, void* data, sd_bus_error*)
{
    const auto& value = static_cast<Object*>(data)->properties.at(property);
    if (const auto* string = std::get_if<std::string>(&value))
        return sd_bus_message_append(reply, "s", string->c_str());
    if (const auto* number = std::get_if<double>(&value))
        return sd_bus_message_append(reply, "d", *number);
    if (const auto* boolean = std::get_if<bool>(&value))
        return sd_bus_message_append(reply, "b", static_cast<int>(*boolean));
    return -EINVAL;
}
int set(sd_bus* bus, const char* path, const char* interface, const char* property,
        sd_bus_message* input, void* data, sd_bus_error* error)
{
    auto& value = static_cast<Object*>(data)->properties.at(property);
    if (std::holds_alternative<std::string>(value))
    {
        const char* string = nullptr;
        const int result = sd_bus_message_read(input, "s", &string);
        if (result < 0) return result;
        if (std::string(string).find(".Modes.Safe") != std::string::npos)
            return sd_bus_error_set_const(error, SD_BUS_ERROR_FAILED, "Injected boot mode failure");
        value = std::string(string);
    }
    else if (std::holds_alternative<double>(value))
    {
        double number;
        const int result = sd_bus_message_read(input, "d", &number);
        if (result < 0) return result;
        value = number;
    }
    else
    {
        int boolean;
        const int result = sd_bus_message_read(input, "b", &boolean);
        if (result < 0) return result;
        value = boolean != 0;
    }
    sd_bus_emit_properties_changed(bus, path, interface, property, nullptr);
    return 1;
}
#define PROPERTY(name, signature) SD_BUS_WRITABLE_PROPERTY(name, signature, get, set, 0, SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE)
const sd_bus_vtable sensor[] = {SD_BUS_VTABLE_START(0), PROPERTY("Value", "d"), PROPERTY("Unit", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable available[] = {SD_BUS_VTABLE_START(0), PROPERTY("Available", "b"), SD_BUS_VTABLE_END};
const sd_bus_vtable threshold[] = {SD_BUS_VTABLE_START(0), PROPERTY("CriticalAlarmHigh", "b"), PROPERTY("CriticalAlarmLow", "b"), SD_BUS_VTABLE_END};
const sd_bus_vtable item[] = {SD_BUS_VTABLE_START(0), PROPERTY("PrettyName", "s"), PROPERTY("Present", "b"), SD_BUS_VTABLE_END};
const sd_bus_vtable asset[] = {SD_BUS_VTABLE_START(0), PROPERTY("Manufacturer", "s"), PROPERTY("Model", "s"), PROPERTY("SerialNumber", "s"), PROPERTY("PartNumber", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable tag[] = {SD_BUS_VTABLE_START(0), PROPERTY("AssetTag", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable enable[] = {SD_BUS_VTABLE_START(0), PROPERTY("Enabled", "b"), SD_BUS_VTABLE_END};
const sd_bus_vtable source[] = {SD_BUS_VTABLE_START(0), PROPERTY("BootSource", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable mode[] = {SD_BUS_VTABLE_START(0), PROPERTY("BootMode", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable chassis[] = {SD_BUS_VTABLE_START(0), PROPERTY("CurrentPowerState", "s"), PROPERTY("RequestedPowerTransition", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable host[] = {SD_BUS_VTABLE_START(0), PROPERTY("RequestedHostTransition", "s"), SD_BUS_VTABLE_END};
const sd_bus_vtable empty[] = {SD_BUS_VTABLE_START(0), SD_BUS_VTABLE_END};

std::vector<std::string> filters(sd_bus_message* request)
{
    std::vector<std::string> values;
    check(sd_bus_message_enter_container(request, 'a', "s"));
    const char* value = nullptr;
    int result;
    while ((result = sd_bus_message_read(request, "s", &value)) > 0) values.emplace_back(value);
    check(result);
    check(sd_bus_message_exit_container(request));
    return values;
}
int mapperCall(sd_bus_message* request, void*, sd_bus_error*)
{
    const char* path = nullptr;
    check(sd_bus_message_read(request, "s", &path));
    const bool subtree = std::string(sd_bus_message_get_member(request)) == "GetSubTree";
    if (subtree) { int depth; check(sd_bus_message_read(request, "i", &depth)); }
    const auto wanted = filters(request);
    std::map<std::string, std::vector<std::string>> paths;
    for (const auto& [key, object] : objects)
        if ((subtree && object.path.find(path) == 0) || (!subtree && object.path == path))
            paths[object.path].push_back(object.interface);
    sd_bus_message* reply = nullptr;
    check(sd_bus_message_new_method_return(request, &reply));
    check(sd_bus_message_open_container(reply, 'a', subtree ? "{sa{sas}}" : "{sas}"));
    for (const auto& [objectPath, interfaces] : paths)
    {
        if (!wanted.empty() && std::none_of(interfaces.begin(), interfaces.end(), [&](const auto& name) {
                return std::find(wanted.begin(), wanted.end(), name) != wanted.end(); })) continue;
        if (subtree)
        {
            check(sd_bus_message_open_container(reply, 'e', "sa{sas}"));
            check(sd_bus_message_append(reply, "s", objectPath.c_str()));
            check(sd_bus_message_open_container(reply, 'a', "{sas}"));
        }
        check(sd_bus_message_open_container(reply, 'e', "sas"));
        check(sd_bus_message_append(reply, "s", mapper));
        check(sd_bus_message_open_container(reply, 'a', "s"));
        for (const auto& interface : interfaces)
            check(sd_bus_message_append(reply, "s", interface.c_str()));
        check(sd_bus_message_close_container(reply));
        check(sd_bus_message_close_container(reply));
        if (subtree)
        {
            check(sd_bus_message_close_container(reply));
            check(sd_bus_message_close_container(reply));
        }
    }
    check(sd_bus_message_close_container(reply));
    const int result = sd_bus_send(nullptr, reply, nullptr);
    sd_bus_message_unref(reply);
    return result;
}
const sd_bus_vtable mapperTable[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_METHOD("GetSubTree", "sias", "a{sa{sas}}", mapperCall, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_METHOD("GetObject", "sas", "a{sas}", mapperCall, SD_BUS_VTABLE_UNPRIVILEGED),
    SD_BUS_VTABLE_END
};
} // namespace

int main()
{
    try
    {
        sd_bus* bus = nullptr;
        check(sd_bus_open_system(&bus));
        auto add = [&](const std::string& path, const std::string& interface,
                       Properties properties, const sd_bus_vtable* table) {
            auto key = std::make_pair(path, interface);
            objects.emplace(key, Object{path, interface, std::move(properties)});
            check(sd_bus_add_object_vtable(bus, nullptr, path.c_str(), interface.c_str(), table, &objects.at(key)));
        };
        check(sd_bus_add_object_vtable(bus, nullptr, "/xyz/openbmc_project/object_mapper", mapper, mapperTable, nullptr));
        for (const auto& [name, number, unit] : std::vector<std::tuple<std::string, double, std::string>>{
                 {"current/PSU2_Input_Current", 1.205, "Amperes"},
                 {"current/PSU2_Output_Current", 19.937, "Amperes"},
                 {"voltage/PSU2_Input_Voltage", 222.5, "Volts"},
                 {"temperature/CPU0", 49.125, "DegreesC"},
                 {"power/PSU2_Input_Power", 188, "Watts"},
                 {"fan_tach/Fan0", 4000, "RPMS"}})
        {
            const auto path = "/xyz/openbmc_project/sensors/" + name;
            add(path, sensorInterface, {{"Value", number}, {"Unit", "xyz.openbmc_project.Sensor.Value.Unit." + unit}}, sensor);
            add(path, "xyz.openbmc_project.State.Decorator.Availability", {{"Available", true}}, available);
            add(path, "xyz.openbmc_project.Sensor.Threshold.Critical", {{"CriticalAlarmHigh", false}, {"CriticalAlarmLow", false}}, threshold);
        }
        add(bootPath, sourceInterface, {{"BootSource", std::string(sourceInterface) + ".Sources.Default"}}, source);
        add(bootPath, modeInterface, {{"BootMode", std::string(modeInterface) + ".Modes.Regular"}}, mode);
        add(bootPath, enableInterface, {{"Enabled", false}}, enable);
        add(oneTimePath, enableInterface, {{"Enabled", false}}, enable);
        add(chassisPath, chassisInterface, {{"CurrentPowerState", std::string(chassisInterface) + ".PowerState.On"},
             {"RequestedPowerTransition", std::string(chassisInterface) + ".Transition.On"}}, chassis);
        add(hostPath, hostInterface, {{"RequestedHostTransition", std::string(hostInterface) + ".Transition.Off"}}, host);
        add(boardPath, itemInterface, {{"PrettyName", std::string("DongShan SG2042 BMC")}, {"Present", true}}, item);
        add(boardPath, std::string(itemInterface) + ".Board", {}, empty);
        add(boardPath, assetInterface, {{"Manufacturer", std::string("SOPHGO")}, {"Model", std::string("SG2042-test-fixture")},
             {"SerialNumber", std::string("TEST-SERIAL-ONLY")}, {"PartNumber", std::string("SG2042")}}, asset);
        add(boardPath, tagInterface, {{"AssetTag", std::string("TEST-ASSET-ONLY")}}, tag);
        const std::string psu = "/xyz/openbmc_project/inventory/system/PSU2";
        add(psu, itemInterface, {{"PrettyName", std::string("PSU2")}, {"Present", true}}, item);
        add(psu, std::string(itemInterface) + ".PowerSupply", {}, empty);
        add(psu, assetInterface, {{"Manufacturer", std::string("TEST")}, {"Model", std::string("TEST-PSU")},
             {"SerialNumber", std::string("TEST-PSU-SERIAL")}, {"PartNumber", std::string("TEST")}}, asset);
        check(sd_bus_request_name(bus, mapper, 0));
        std::cout << "READY\n" << std::flush;
        for (;;)
        {
            int result;
            while ((result = sd_bus_process(bus, nullptr)) > 0) {}
            check(result);
            check(sd_bus_wait(bus, 1000000));
        }
    }
    catch (const std::exception& error)
    {
        std::cerr << "Mock BMC: " << error.what() << '\n';
        return 1;
    }
}
