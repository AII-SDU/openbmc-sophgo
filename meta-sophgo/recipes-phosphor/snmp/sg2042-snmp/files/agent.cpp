// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#include "config.h"
#include "dbus.hpp"
#include "platform.hpp"

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <chrono>
#include <csignal>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <thread>
#include <utility>

namespace
{
using Oid = std::vector<oid>;
volatile std::sig_atomic_t running = 1;
void stop(int) { running = 0; }

struct Datum
{
    u_char type;
    std::variant<int32_t, uint32_t, std::string> value;
};

class Agent
{
  public:
    sg2042::SystemBus bus;
    Oid root;
    std::map<Oid, Datum> values;
    std::chrono::steady_clock::time_point sampled{};
    uint32_t eventCount = 0;

    Agent()
    {
        oid parsed[MAX_OID_LEN];
        size_t length = MAX_OID_LEN;
        if (!read_objid(SG2042_SNMP_OID_ROOT, parsed, &length))
            throw std::runtime_error("Invalid SG2042 SNMP OID root");
        root.assign(parsed, parsed + length);
    }

    Oid oidFor(std::initializer_list<oid> suffix) const
    {
        auto result = root;
        result.insert(result.end(), suffix);
        return result;
    }

    void integer(const Oid& oid, int32_t value) { values.insert_or_assign(oid, Datum{ASN_INTEGER, value}); }
    void string(const Oid& oid, const std::string& value) { values.insert_or_assign(oid, Datum{ASN_OCTET_STR, value}); }

    void refresh()
    {
        const auto now = std::chrono::steady_clock::now();
        if (now - sampled < std::chrono::seconds(2)) return;
        sampled = now;
        values.clear(); // Never present old telemetry after an owner disappears.
        integer(oidFor({1, 6, 0}), 1); // The action object is never the last commanded state.
        values.insert_or_assign(oidFor({1, 9, 0}), Datum{ASN_COUNTER, eventCount});
        std::ifstream release("/etc/os-release");
        std::string line;
        while (std::getline(release, line))
            if (line.find("VERSION_ID=") == 0)
            {
                auto version = line.substr(11);
                if (version.size() >= 2 && version.front() == '"' && version.back() == '"')
                    version = version.substr(1, version.size() - 2);
                string(oidFor({1, 4, 0}), version);
            }
        try { integer(oidFor({1, 5, 0}), sg2042::powerState(bus)); }
        catch (const std::exception& e) { std::cerr << "Power state: " << e.what() << '\n'; }
        try
        {
            const auto boot = sg2042::readBoot(bus);
            integer(oidFor({1, 7, 0}), sg2042::bootDevice(boot));
            integer(oidFor({1, 8, 0}), sg2042::bootPolicy(boot));
        }
        catch (const std::exception& e) { std::cerr << "Boot settings: " << e.what() << '\n'; }
        try
        {
            for (const auto& sensor : sg2042::readSensors(bus))
            {
                const oid index = sg2042::indexFor(sensor.path);
                string(oidFor({2, 1, 1, 2, index}), sensor.path);
                string(oidFor({2, 1, 1, 3, index}), sensor.name);
                string(oidFor({2, 1, 1, 4, index}), sensor.unit);
                if (sensor.reading)
                {
                    string(oidFor({2, 1, 1, 5, index}), sg2042::decimal(*sensor.reading));
                    if (const auto milli = sg2042::milliValue(*sensor.reading))
                        integer(oidFor({2, 1, 1, 6, index}), *milli);
                }
                integer(oidFor({2, 1, 1, 7, index}), -3);
                integer(oidFor({2, 1, 1, 8, index}), sensor.status);
            }
        }
        catch (const std::exception& e) { std::cerr << "Sensors: " << e.what() << '\n'; }
        try
        {
            for (const auto& item : sg2042::readInventory(bus))
            {
                const oid index = sg2042::indexFor(item.path);
                int column = 2;
                for (const auto& text : {item.path, item.kind, item.name, item.manufacturer,
                                         item.model, item.serial, item.part, item.tag})
                    string(oidFor({3, 1, 1, static_cast<oid>(column++), index}), text);
                integer(oidFor({3, 1, 1, 10, index}), item.present);
                integer(oidFor({3, 1, 1, 11, index}), item.functional);
                if (item.path == sg2042::boardPath)
                {
                    string(oidFor({1, 1, 0}), item.model);
                    string(oidFor({1, 2, 0}), item.serial);
                    string(oidFor({1, 3, 0}), item.tag);
                }
            }
        }
        catch (const std::exception& e) { std::cerr << "Inventory: " << e.what() << '\n'; }
    }

    static void encode(netsnmp_variable_list* var, const Datum& datum)
    {
        std::visit([&](const auto& item) {
            using T = std::decay_t<decltype(item)>;
            if constexpr (std::is_same_v<T, std::string>)
                snmp_set_var_typed_value(var, datum.type,
                    reinterpret_cast<const u_char*>(item.data()), item.size());
            else
                snmp_set_var_typed_integer(var, datum.type, item);
        }, datum.value);
    }

    int setObject(const netsnmp_variable_list* var) const
    {
        const Oid requested(var->name, var->name + var->name_length);
        for (const int object : {6, 7, 8})
            if (requested == oidFor({1, static_cast<oid>(object), 0})) return object;
        return 0;
    }

    static int handler(netsnmp_mib_handler*, netsnmp_handler_registration* registration,
                       netsnmp_agent_request_info* info, netsnmp_request_info* requests)
    {
        auto& self = *static_cast<Agent*>(registration->my_reg_void);
        try
        {
            if (info->mode == MODE_GET || info->mode == MODE_GETNEXT)
                self.refresh();
            for (auto* request = requests; request; request = request->next)
            {
                auto* var = request->requestvb;
                const Oid requested(var->name, var->name + var->name_length);
                const int object = self.setObject(var);
                if (info->mode == MODE_GET || info->mode == MODE_GETNEXT)
                {
                    const auto found = info->mode == MODE_GET ?
                        self.values.find(requested) : self.values.upper_bound(requested);
                    if (found == self.values.end())
                        netsnmp_set_request_error(info, request,
                            info->mode == MODE_GET ? SNMP_NOSUCHINSTANCE : SNMP_ENDOFMIBVIEW);
                    else
                    {
                        snmp_set_var_objid(var, found->first.data(), found->first.size());
                        encode(var, found->second);
                    }
                }
                else if (info->mode == MODE_SET_RESERVE1)
                {
                    // Power actions cannot be undone. Only single-varbind SETs are accepted,
                    // including for boot options, so no other field can fail after a power action.
                    size_t count = 0;
                    for (auto* v = info->asp->pdu->variables; v; v = v->next_variable) ++count;
                    int error = SNMP_ERR_NOERROR;
                    if (!object) error = SNMP_ERR_NOTWRITABLE;
                    else if (count != 1) error = SNMP_ERR_INCONSISTENTVALUE;
                    else if (var->type != ASN_INTEGER) error = SNMP_ERR_WRONGTYPE;
                    else if (!var->val.integer || !sg2042::validSet(object, *var->val.integer))
                        error = SNMP_ERR_WRONGVALUE;
                    if (error) netsnmp_set_request_error(info, request, error);
                }
                else if (info->mode == MODE_SET_ACTION)
                {
                    // AgentX COMMITSET maps to ACTION. Do fallible D-Bus work here,
                    // not during CLEANUPSET/COMMIT where errors cannot reach the client.
                    try
                    {
                        const int value = *var->val.integer;
                        if (object == 6) sg2042::powerAction(self.bus, value);
                        else sg2042::writeBoot(self.bus, object, value);
                        self.sampled = {};
                        std::cerr << "SNMP SET object=" << object << " value=" << value << '\n';
                    }
                    catch (const std::exception& e)
                    {
                        std::cerr << "SNMP SET failed: " << e.what() << '\n';
                        netsnmp_set_request_error(info, request, SNMP_ERR_GENERR);
                    }
                }
                // RESERVE2/COMMIT/FREE have no effects. Boot changes are rolled
                // back internally if any constituent D-Bus Set fails during ACTION.
            }
        }
        catch (const std::exception& e)
        {
            std::cerr << "SNMP request failed: " << e.what() << '\n';
            for (auto* request = requests; request; request = request->next)
                netsnmp_set_request_error(info, request, SNMP_ERR_GENERR);
        }
        return SNMP_ERR_NOERROR;
    }

    void notify(const sg2042::Event& event)
    {
        netsnmp_variable_list* variables = nullptr;
        const oid trapObject[] = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};
        const auto trap = oidFor({0, event.property == "CurrentPowerState" ? 2UL : 1UL});
        snmp_varlist_add_variable(&variables, trapObject, OID_LENGTH(trapObject),
                                  ASN_OBJECT_ID, reinterpret_cast<const u_char*>(trap.data()),
                                  trap.size() * sizeof(oid));
        int column = 1;
        for (const auto& value : {event.path, event.property, event.value})
        {
            const auto name = oidFor({4, static_cast<oid>(column++), 0});
            snmp_varlist_add_variable(&variables, name.data(), name.size(), ASN_OCTET_STR,
                                      reinterpret_cast<const u_char*>(value.data()), value.size());
        }
        send_v2trap(variables); // AgentX master applies the configured v1/v2c/v3 destinations.
        snmp_free_varbind(variables);
        ++eventCount;
        sampled = {};
    }
};
} // namespace

int main()
{
    try
    {
        std::signal(SIGTERM, stop);
        std::signal(SIGINT, stop);
        SOCK_STARTUP;
        netsnmp_enable_subagent();
        // Only the master owns USM engine/user persistence. A read-only AgentX
        // provider must not create a second state file under /var/lib/net-snmp.
        netsnmp_ds_set_boolean(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_DONT_PERSIST_STATE, 1);
        netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_X_SOCKET,
                              SG2042_SNMP_AGENTX_SOCKET);
        snmp_enable_stderrlog();
        init_agent("sg2042-snmp");
        Agent agent;
        auto* registration = netsnmp_create_handler_registration("sg2042", Agent::handler,
            agent.root.data(), agent.root.size(), HANDLER_CAN_RWRITE);
        if (!registration) throw std::runtime_error("SNMP handler allocation failed");
        registration->my_reg_void = &agent;
        if (netsnmp_register_handler(registration) != MIB_REGISTERED_OK)
            throw std::runtime_error("SNMP MIB registration failed");
        init_snmp("sg2042-snmp");
        std::cerr << "SG2042 D-Bus AgentX provider started at " << SG2042_SNMP_OID_ROOT << '\n';
        while (running)
        {
            agent_check_and_process(0);
            for (const auto& event : agent.bus.events()) agent.notify(event);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        snmp_shutdown("sg2042-snmp");
        shutdown_agent();
        SOCK_CLEANUP;
    }
    catch (const std::exception& e)
    {
        std::cerr << "SG2042 SNMP fatal error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
