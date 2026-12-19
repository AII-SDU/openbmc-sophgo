// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#include "dbus.hpp"

#include <cerrno>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace sg2042
{
namespace
{
constexpr auto mapper = "xyz.openbmc_project.ObjectMapper";
constexpr auto mapperPath = "/xyz/openbmc_project/object_mapper";
constexpr auto propInterface = "org.freedesktop.DBus.Properties";
struct Message
{
    sd_bus_message* value = nullptr;
    ~Message() { sd_bus_message_unref(value); }
    operator sd_bus_message*() const { return value; }
};
void check(int result)
{
    if (result < 0)
        throw std::runtime_error(std::string("D-Bus: ") + std::strerror(-result));
}
void appendStrings(sd_bus_message* message, const std::vector<std::string>& strings)
{
    check(sd_bus_message_open_container(message, 'a', "s"));
    for (const auto& string : strings)
        check(sd_bus_message_append(message, "s", string.c_str()));
    check(sd_bus_message_close_container(message));
}
Properties readProperties(sd_bus_message* message)
{
    Properties values;
    check(sd_bus_message_enter_container(message, 'a', "{sv}"));
    int result;
    while ((result = sd_bus_message_enter_container(message, 'e', "sv")) > 0)
    {
        const char* name = nullptr;
        const char* contents = nullptr;
        char type;
        check(sd_bus_message_read(message, "s", &name));
        check(sd_bus_message_peek_type(message, &type, &contents));
        check(sd_bus_message_enter_container(message, 'v', contents));
        check(sd_bus_message_peek_type(message, &type, nullptr));
        if (type == 's')
        {
            const char* value = nullptr;
            check(sd_bus_message_read(message, "s", &value));
            values.emplace(name, std::string(value));
        }
        else if (type == 'b')
        {
            int value = 0;
            check(sd_bus_message_read(message, "b", &value));
            values.emplace(name, value != 0);
        }
        else if (type == 'd')
        {
            double value = 0;
            check(sd_bus_message_read(message, "d", &value));
            values.emplace(name, value);
        }
        else
            check(sd_bus_message_skip(message, contents));
        check(sd_bus_message_exit_container(message));
        check(sd_bus_message_exit_container(message));
    }
    check(result);
    check(sd_bus_message_exit_container(message));
    return values;
}
} // namespace

SystemBus::SystemBus()
{
    check(sd_bus_open_system(&bus));
    try
    {
        check(sd_bus_set_method_call_timeout(bus, 2000000));
        for (const auto& match : {
            "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path_namespace='/xyz/openbmc_project/sensors'",
            "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path='/xyz/openbmc_project/state/chassis0'"})
            check(sd_bus_add_match(bus, nullptr, match, changed, this));
    }
    catch (...)
    {
        sd_bus_unref(bus);
        bus = nullptr;
        throw;
    }
}

SystemBus::~SystemBus() { sd_bus_unref(bus); }

Tree SystemBus::tree(const std::string& root, const std::vector<std::string>& interfaces)
{
    Message request, reply;
    check(sd_bus_message_new_method_call(bus, &request.value, mapper, mapperPath,
                                         mapper, "GetSubTree"));
    check(sd_bus_message_append(request, "si", root.c_str(), 0));
    appendStrings(request, interfaces);
    check(sd_bus_call(bus, request, 0, nullptr, &reply.value));
    Tree tree;
    check(sd_bus_message_enter_container(reply, 'a', "{sa{sas}}"));
    int result;
    while ((result = sd_bus_message_enter_container(reply, 'e', "sa{sas}")) > 0)
    {
        const char* path = nullptr;
        check(sd_bus_message_read(reply, "s", &path));
        check(sd_bus_message_enter_container(reply, 'a', "{sas}"));
        int entry;
        while ((entry = sd_bus_message_enter_container(reply, 'e', "sas")) > 0)
        {
            const char* service = nullptr;
            check(sd_bus_message_read(reply, "s", &service));
            check(sd_bus_message_enter_container(reply, 'a', "s"));
            const char* interface = nullptr;
            int field;
            while ((field = sd_bus_message_read(reply, "s", &interface)) > 0)
                tree[path][service].emplace_back(interface);
            check(field);
            check(sd_bus_message_exit_container(reply));
            check(sd_bus_message_exit_container(reply));
        }
        check(entry);
        check(sd_bus_message_exit_container(reply));
        check(sd_bus_message_exit_container(reply));
    }
    check(result);
    check(sd_bus_message_exit_container(reply));
    return tree;
}

std::string SystemBus::owner(const std::string& path, const std::string& interface)
{
    Message request, reply;
    check(sd_bus_message_new_method_call(bus, &request.value, mapper, mapperPath,
                                         mapper, "GetObject"));
    check(sd_bus_message_append(request, "s", path.c_str()));
    appendStrings(request, {interface});
    check(sd_bus_call(bus, request, 0, nullptr, &reply.value));
    check(sd_bus_message_enter_container(reply, 'a', "{sas}"));
    if (sd_bus_message_enter_container(reply, 'e', "sas") <= 0)
        throw std::runtime_error("No D-Bus owner: " + path + " " + interface);
    const char* owner = nullptr;
    check(sd_bus_message_read(reply, "s", &owner));
    return owner;
}

Properties SystemBus::get(const std::string& path, const std::string& interface)
{
    Message reply;
    const auto service = owner(path, interface);
    check(sd_bus_call_method(bus, service.c_str(), path.c_str(), propInterface, "GetAll",
                            nullptr, &reply.value, "s", interface.c_str()));
    return readProperties(reply);
}

void SystemBus::set(const std::string& path, const std::string& interface,
                    const std::string& property, const Value& value)
{
    Message request, reply;
    const auto service = owner(path, interface);
    check(sd_bus_message_new_method_call(bus, &request.value, service.c_str(), path.c_str(),
                                         propInterface, "Set"));
    check(sd_bus_message_append(request, "ss", interface.c_str(), property.c_str()));
    std::visit([&](const auto& item) {
        using T = std::decay_t<decltype(item)>;
        if constexpr (std::is_same_v<T, std::string>)
        {
            check(sd_bus_message_open_container(request, 'v', "s"));
            check(sd_bus_message_append(request, "s", item.c_str()));
        }
        else if constexpr (std::is_same_v<T, bool>)
        {
            check(sd_bus_message_open_container(request, 'v', "b"));
            check(sd_bus_message_append(request, "b", static_cast<int>(item)));
        }
        else
            throw std::invalid_argument("Unsupported SNMP D-Bus write type");
    }, value);
    check(sd_bus_message_close_container(request));
    check(sd_bus_call(bus, request, 0, nullptr, &reply.value));
}

int SystemBus::changed(sd_bus_message* message, void* userdata, sd_bus_error*)
{
    auto* self = static_cast<SystemBus*>(userdata);
    try
    {
        const char* interface = nullptr;
        check(sd_bus_message_read(message, "s", &interface));
        const auto values = readProperties(message);
        const std::string path = sd_bus_message_get_path(message);
        for (const auto& [name, value] : values)
        {
            if (name == "CurrentPowerState" && std::string(interface) == chassisInterface)
            {
                if (const auto* state = std::get_if<std::string>(&value))
                    self->pending.push_back({path, name, *state});
            }
            else if (std::string(interface).find("xyz.openbmc_project.Sensor.Threshold.") == 0 &&
                     name.find("Alarm") != std::string::npos)
            {
                if (const auto* alarm = std::get_if<bool>(&value))
                    self->pending.push_back({path, name, *alarm ? "asserted" : "cleared"});
            }
        }
        // Bound memory during a faulty producer/event storm.
        if (self->pending.size() > 1024)
            self->pending.erase(self->pending.begin(), self->pending.begin() + 512);
    }
    catch (...) { return -EIO; }
    return 0;
}

std::vector<Event> SystemBus::events()
{
    int result;
    while ((result = sd_bus_process(bus, nullptr)) > 0) {}
    check(result);
    return std::exchange(pending, {});
}
} // namespace sg2042
