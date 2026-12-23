// SPDX-License-Identifier: Apache-2.0
// Build against the patched bmcweb headers and libbmcweblib with -UNDEBUG.
// Invoke twice with the same empty temporary directory, first write then read.
#include "app.hpp"
#include "login_routes.hpp"
#include "redfish_sessions.hpp"
#include "dongshan_security_http.hpp"
#include "dongshan_management_routes.hpp"
#include <cassert>
#include <iostream>

#ifdef NDEBUG
#error Enable assertions for offline tests
#endif

using namespace dongshan::security;
using boost::beast::http::verb;
// Dispatch in memory only. Empty passwords stop before any PAM call.
void routeTests(const fs::path& dir)
{
    crow::App app;
    redfish::requestRoutesDongshanManagement(app);
    crow::login_routes::requestRoutes(app);
    BMCWEB_ROUTE(app, "/redfish/v1/SessionService/Sessions/")
        .methods(verb::post)(std::bind_front(redfish::handleSessionCollectionPost, std::ref(app)));
    app.validate();
    auto dispatch = [&](verb method, const std::string& path, const std::string& body) {
        boost::beast::http::request<boost::beast::http::string_body> input(method, path, 11);
        input.set("Content-Type", "application/json");
        input.body() = body;
        std::error_code ec;
        crow::Request req(std::move(input), ec);
        assert(!ec);
        auto resp = std::make_shared<bmcweb::AsyncResp>();
        resp->res.setCompleteRequestHandler([](crow::Response&) {});
        app.handle(req, resp);
        if (method == verb::post)
        {
            assert(resp->res.resultInt() == 400 && req.audit->user == "alice");
            auditRequest(req, resp->res, dir);
        }
        return resp->res.jsonValue;
    };
    auto service = dispatch(verb::get, redfish::auditUri, "");
    assert(service["Id"] == "AuditLog" && service["MaxNumberOfRecords"] == 1024);
    dispatch(verb::post, "/login", R"({"username":"alice","password":""})");
    dispatch(verb::post, "/login", R"({"data":["alice",""]})");
    dispatch(verb::post, "/redfish/v1/SessionService/Sessions", R"({"UserName":"alice","Password":""})");
    auto logs = auditEntries(dir);
    assert(logs.size() == 3 && logs[2]["Operation"] == "Login POST /redfish/v1/SessionService/Sessions");
    std::cout << "PASS Crow service GET, web and Redfish login username capture\n";
}


void writeEvents(const fs::path& dir)
{
    assert(auditEntries(dir).empty());
    auto send = [&](verb method, const std::string& rule, unsigned status) {
        std::string target = rule;
        const auto pos = target.find("<str>");
        if (pos != std::string::npos) { target.replace(pos, 5, "SECRET-session"); }
        boost::beast::http::request<boost::beast::http::string_body> input(
            method, target + "?token=SECRET-query", 11);
        input.set("Authorization", "Bearer SECRET-auth");
        input.set("Cookie", "SESSION=SECRET-cookie");
        input.set("X-Auth-Token", "SECRET-token");
        input.body() = R"({"UserName":"alice","Password":"SECRET-password"})";
        std::error_code ec;
        crow::Request req(std::move(input), ec);
        assert(!ec);
        req.ipAddress = boost::asio::ip::make_address("::ffff:192.0.2.17");
        req.audit->route = rule;
        req.audit->method = req.methodString();
        crow::Request dispatched(std::move(req));
        dispatched.audit->user = "alice";
        crow::Response res;
        res.result(status);
        auditRequest(req, res, dir);
    };
    send(verb::post, "/login", 401);
    send(verb::post, "/redfish/v1/SessionService/Sessions/", 201);
    send(verb::post, "/logout", 200);
    send(verb::delete_, "/redfish/v1/SessionService/Sessions/<str>/", 204);
    send(verb::post, "/example", 202);
    send(verb::patch, "/example", 400);
    send(verb::put, "/example", 200);
    send(verb::delete_, "/example", 204);
    send(verb::get, "/example", 200);
    const auto text = readFile(auditPath(dir, 0), auditBytes);
    assert(text.find("SECRET") == std::string::npos);
    struct stat state{};
    assert(stat(auditPath(dir, 0).c_str(), &state) == 0 && (state.st_mode & 0777) == 0600);
    std::cout << "PASS request move, sensitive fields excluded, 0600\n";
}

void readEvents(const fs::path& dir)
{
    crow::Response res;
    redfish::getDongshanAudit(res, "", dir);
    assert(res.jsonValue["Members@odata.count"] == 8);
    const std::array<std::string, 8> actions = {
        "Login POST /login", "Login POST /redfish/v1/SessionService/Sessions",
        "Logout POST /logout", "Logout DELETE /redfish/v1/SessionService/Sessions/<str>",
        "POST /example", "PATCH /example", "PUT /example", "DELETE /example"};
    const std::array<unsigned, 8> codes = {401, 201, 200, 204, 202, 400, 200, 204};
    size_t i = 0;
    for (const auto& e : res.jsonValue["Members"])
    {
        const auto& args = e["MessageArgs"];
        assert(args[0] == "alice" && args[1] == "192.0.2.17");
        const auto time = e["Created"].get<std::string>();
        assert(time.size() == 20 && time[10] == 'T' && time[19] == 'Z' && args[2] == time);
        assert(args[3] == actions[i] && args[4] == std::to_string(codes[i]));
        for (const auto& field : args)
        {
            assert(e["Message"].get<std::string>().find(field.get<std::string>()) != std::string::npos);
        }
        crow::Response item;
        redfish::getDongshanAudit(item, e["Id"].get<std::string>(), dir);
        assert(item.jsonValue == e);
        ++i;
    }
    crow::Response missing;
    redfish::getDongshanAudit(missing, "absent", dir);
    assert(missing.resultInt() == 404 && missing.jsonValue.dump().find("ResourceNotFound") != std::string::npos);
    std::cout << "PASS restart, four fields, login/logout, mutations, collection, entries, 404\n";

    const auto countDir = dir / "count";
    for (size_t n = 0; n < auditCount * auditFiles + 1; ++n)
    {
        audit("tester", "::1", std::to_string(n), 200, countDir);
    }
    const auto rotated = auditEntries(countDir);
    assert(rotated.size() == 3 * auditCount + 1);
    assert(rotated.front()["Operation"] == "256" && rotated.back()["Operation"] == "1024");
    const auto byteDir = dir / "bytes";
    for (int n = 0; n < 220; ++n)
    {
        audit("tester", "::1", std::string(512, 'x'), 200, byteDir);
    }
    assert(fs::file_size(auditPath(byteDir, 1)) <= auditBytes);
    assert(auditEntries(byteDir).size() == 220);
    std::cout << "PASS count and byte rotation, archived records\n";
}

void adapters()
{
    dbus::utility::ManagedObjectType objects;
    auto add = [&](std::string name, std::string vendor, std::string product, unsigned count) {
        dbus::utility::DBusPropertiesMap props;
        for (unsigned i = 0; i < count; ++i)
        {
            const auto prefix = "Function" + std::to_string(i);
            props.emplace_back(prefix + "VendorId", vendor);
            props.emplace_back(prefix + "DeviceId", product);
        }
        objects.push_back({sdbusplus::message::object_path("/pcie/" + name),
                           {{redfish::pcieDeviceInterface, props}}});
    };
    const std::string id = "pcie_0004_03_00";
    add(id, "0x8086", "0x1521", 4);
    add("nvme", "0x144d", "0xa808", 1);
    add("bridge", "0x8086", "0x244e", 1);
    add("other", "0x1234", "0x1521", 1);
    crow::Response list, card, missing;
    redfish::renderDongshanAdapters(list, "", objects);
    redfish::renderDongshanAdapters(card, id, objects);
    redfish::renderDongshanAdapters(missing, "nvme", objects);
    assert(list.jsonValue["Members@odata.count"] == 1 && missing.resultInt() == 404);
    assert(card.jsonValue["Model"] == "I350");
    const auto& functions = card.jsonValue["Controllers"][0]["Links"]["Oem"]["DongShan"]["PCIeFunctions"];
    assert(functions.size() == 4);
    for (unsigned i = 0; i < 4; ++i)
    {
        assert(functions[i]["@odata.id"] == "/redfish/v1/Systems/system/PCIeDevices/" +
                                           id + "/PCIeFunctions/" + std::to_string(i));
    }
    std::cout << "PASS I350 four functions, NVMe, bridge and mismatched vendor excluded\n";
}

int main(int argc, char** argv)
{
    assert(argc == 3);
    if (std::string_view(argv[2]) == "write") { writeEvents(argv[1]); }
    else { readEvents(argv[1]); adapters(); routeTests(fs::path(argv[1]) / "routes"); }
}
