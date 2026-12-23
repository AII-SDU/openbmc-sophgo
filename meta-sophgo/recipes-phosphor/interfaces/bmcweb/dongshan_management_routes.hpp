// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "DongshanSecurity.hpp"
#include "pcie.hpp"

namespace redfish
{
inline constexpr char auditUri[] = "/redfish/v1/Managers/bmc/LogServices/AuditLog";
inline constexpr char adapterUri[] = "/redfish/v1/Chassis/SG2042/NetworkAdapters";

inline void getDongshanAudit(crow::Response& res, const std::string& id,
                             const std::filesystem::path& directory =
                                 dongshan::security::auditDirectory)
{
    using namespace dongshan::security;
    const std::string base = std::string(auditUri) + "/Entries";
    Json members = Json::array();
    try
    {
        for (const auto& record : auditEntries(directory))
        {
            // Pre-upgrade entries without persistent IDs remain in the OEM log.
            if (!record.contains("Id")) { continue; }
            const auto key = record["Id"].get<std::string>();
            if (!id.empty() && id != key) { continue; }
            const auto time = record["Time"].get<std::string>();
            const auto user = record["UserName"].get<std::string>();
            const auto ip = record["ClientIP"].get<std::string>();
            const auto operation = record["Operation"].get<std::string>();
            const auto status = record["Status"].dump();
            Json entry = {
                {"@odata.type", "#LogEntry.v1_9_0.LogEntry"},
                {"@odata.id", base + "/" + key}, {"Id", key},
                {"Name", "Management audit entry"}, {"Created", time},
                {"EntryType", "Oem"}, {"OemRecordFormat", "DongShanAudit"},
                {"Message", time + " " + user + " from " + ip + " " +
                            operation + " HTTP " + status},
                {"MessageArgs", {user, ip, time, operation, status}}};
            if (!id.empty()) { res.jsonValue = std::move(entry); return; }
            members.push_back(std::move(entry));
        }
    }
    catch (const std::exception&)
    {
        messages::internalError(res);
        return;
    }
    if (!id.empty()) { messages::resourceNotFound(res, "LogEntry", id); return; }
    res.jsonValue = {{"@odata.type", "#LogEntryCollection.LogEntryCollection"},
                     {"@odata.id", base}, {"Name", "Management audit entries"},
                     {"Members@odata.count", members.size()},
                     {"Members", std::move(members)}};
}

inline void renderDongshanAdapters(crow::Response& res, const std::string& id,
                                   const dbus::utility::ManagedObjectType& objects)
{
    nlohmann::json members = nlohmann::json::array();
    for (const auto& [path, interfaces] : objects)
    {
        const std::string device = path.filename();
        if (!id.empty() && id != device) { continue; }
        for (const auto& [iface, properties] : interfaces)
        {
            if (iface != pcieDeviceInterface) { continue; }
            const std::string pci = "/redfish/v1/Systems/system/PCIeDevices/" + device;
            nlohmann::json functions = nlohmann::json::array();
            // No class codes in this inventory. Match both IDs on the same
            // function, grouping all I350 functions under their physical slot.
            for (unsigned i = 0; i < 8; ++i)
            {
                const auto prefix = "Function" + std::to_string(i);
                const auto* vendor = getPCIeFunctionProperty(properties, prefix + "VendorId");
                const auto* product = getPCIeFunctionProperty(properties, prefix + "DeviceId");
                if (vendor && product && *vendor == "0x8086" && *product == "0x1521")
                {
                    functions.push_back({{"@odata.id", pci + "/PCIeFunctions/" + std::to_string(i)}});
                }
            }
            if (functions.empty()) { continue; }
            const std::string uri = std::string(adapterUri) + "/" + device;
            if (id.empty()) { members.push_back({{"@odata.id", uri}}); continue; }
            nlohmann::json controller;
            controller["Links"]["PCIeDevices"] = {{{"@odata.id", pci}}};
            controller["Links"]["Oem"]["DongShan"]["PCIeFunctions"] = std::move(functions);
            res.jsonValue = {{"@odata.type", "#NetworkAdapter.v1_5_0.NetworkAdapter"},
                             {"@odata.id", uri}, {"Id", device},
                             {"Name", "Intel I350 Ethernet Controller"},
                             {"Manufacturer", "Intel"}, {"Model", "I350"},
                             {"Controllers", nlohmann::json::array({controller})}};
            return;
        }
    }
    if (!id.empty()) { messages::resourceNotFound(res, "NetworkAdapter", id); return; }
    res.jsonValue = {{"@odata.type", "#NetworkAdapterCollection.NetworkAdapterCollection"},
                     {"@odata.id", adapterUri}, {"Name", "Host network adapters"},
                     {"Members@odata.count", members.size()},
                     {"Members", std::move(members)}};
}

inline void getDongshanAdapters(const std::shared_ptr<bmcweb::AsyncResp>& resp,
                                const std::string& id)
{
    crow::connections::systemBus->async_method_call(
        [resp, id](const boost::system::error_code& ec,
                   const dbus::utility::ManagedObjectType& objects) {
            if (ec) { messages::internalError(resp->res); return; }
            renderDongshanAdapters(resp->res, id, objects);
        }, "xyz.openbmc_project.PCIeInventory", pcieInventoryRoot,
        "org.freedesktop.DBus.ObjectManager", "GetManagedObjects");
}

inline void requestRoutesDongshanManagement(App& app)
{
    using Resp = std::shared_ptr<bmcweb::AsyncResp>;
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/bmc/LogServices/AuditLog/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const Resp& resp) {
            if (!setUpRedfishRoute(app, req, resp)) { return; }
            resp->res.jsonValue = {
                {"@odata.type", "#LogService.v1_1_0.LogService"},
                {"@odata.id", auditUri}, {"Id", "AuditLog"},
                {"Name", "Management audit log"}, {"OverWritePolicy", "WrapsWhenFull"},
                {"MaxNumberOfRecords", dongshan::security::auditCount * dongshan::security::auditFiles},
                {"Entries", {{"@odata.id", std::string(auditUri) + "/Entries"}}}};
        });
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/bmc/LogServices/AuditLog/Entries/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const Resp& resp) {
            if (setUpRedfishRoute(app, req, resp)) { getDongshanAudit(resp->res, ""); }
        });
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/bmc/LogServices/AuditLog/Entries/<str>/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const Resp& resp, const std::string& id) {
            if (setUpRedfishRoute(app, req, resp)) { getDongshanAudit(resp->res, id); }
        });
    BMCWEB_ROUTE(app, "/redfish/v1/Chassis/SG2042/NetworkAdapters/")
        .privileges(privileges::getNetworkAdapterCollection)
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const Resp& resp) {
            if (setUpRedfishRoute(app, req, resp)) { getDongshanAdapters(resp, ""); }
        });
    BMCWEB_ROUTE(app, "/redfish/v1/Chassis/SG2042/NetworkAdapters/<str>/")
        .privileges(privileges::getNetworkAdapter)
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const Resp& resp, const std::string& id) {
            if (setUpRedfishRoute(app, req, resp)) { getDongshanAdapters(resp, id); }
        });
}
} // namespace redfish
