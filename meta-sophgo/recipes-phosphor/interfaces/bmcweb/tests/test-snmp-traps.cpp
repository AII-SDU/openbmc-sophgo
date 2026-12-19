// SPDX-License-Identifier: Apache-2.0
#include "DongshanSnmpTraps.hpp"

#include <functional>
#include <iostream>
#include <iterator>

using namespace dongshan::snmp;
unsigned checks = 0;
void check(bool value, const std::string& name)
{
    if (!value) { throw std::runtime_error("FAIL " + name); }
    std::cout << "PASS " << name << '\n';
    ++checks;
}
void rejects(const std::function<void()>& call, const std::string& name)
{
    bool rejected = false;
    try { call(); } catch (const std::exception&) { rejected = true; }
    check(rejected, name);
}
Json v3()
{
    return {{"Address", "192.0.2.10"}, {"Port", 162}, {"Version", "v3"},
            {"Enabled", true}, {"UserName", "monitor"},
            {"AuthenticationPassword", "Temporary-auth-1234"},
            {"PrivacyPassword", "Temporary-privacy-5678"}};
}
Json request(const Json& state, const Json& entries)
{
    return {{"Revision", state["Revision"]}, {"Destinations", entries}};
}
int main(int argc, char** argv)
{
    // Protocol test adapter: credentials arrive on stdin, never argv. Only a
    // synthetic fixture is rendered; this mode does not touch BMC paths.
    if (argc == 2 && std::string(argv[1]) == "--render")
    {
        try {
            const std::string input{std::istreambuf_iterator<char>(std::cin), {}};
            const Json value = Json::parse(input, nullptr, false);
            std::cout << render(merge(value, initialState()));
            return 0;
        } catch (const std::exception&) { return 1; }
    }
    std::string pattern = "/tmp/dongshan-traps-test-XXXXXX";
    if (!mkdtemp(pattern.data())) { return 1; }
    const fs::path temporary(pattern);
    try
    {
        const Json empty = load(temporary);
        check(empty["Destinations"].empty(), "no receiver or default credential is fabricated");
        check(dongshan::security::requiresReauthentication("PUT", "/redfish/v1/Managers/bmc/NetworkProtocol/Oem/DongShan/SNMPTraps"),
              "Trap configuration writes require secondary authentication");
        check(!dongshan::security::requiresReauthentication("GET", "/redfish/v1/Managers/bmc/NetworkProtocol/Oem/DongShan/SNMPTraps"),
              "Trap metadata reads use normal role authorization");
        const Json first = merge(request(empty, Json::array({v3()})), empty);
        check(first["Destinations"].size() == 1, "add a v3 destination");
        check(first["Revision"] != "0" && first["Destinations"][0]["Id"].get<std::string>().size() == 16,
              "random non-secret revision and stable ID");
        save(first, temporary);
        check(load(temporary) == first, "single-file configuration persists and validates");
        struct stat state{};
        stat((temporary / filename).c_str(), &state);
        check((state.st_mode & 0777) == 0600, "outbound credentials are mode 0600");
        stat(temporary.c_str(), &state);
        check((state.st_mode & 0777) == 0700, "configuration directory is mode 0700");
        const std::string publicData = publicState(first).dump();
        check(publicData.find("Temporary-auth") == std::string::npos &&
              publicData.find("Temporary-privacy") == std::string::npos, "GET metadata never contains passwords");
        check(publicData.find("AuthenticationConfigured") != std::string::npos, "only credential presence is exposed");
        check(render(first).find("trapsess -v 3 -l authPriv -u monitor -a SHA-256") != std::string::npos,
              "v3 directive uses real SHA-256/AES authPriv");
        check(render(first).find("\ncreateUser monitor SHA-256") != std::string::npos &&
              render(first).find("\ngroup ") == std::string::npos &&
              render(first).find("\nrouser ") == std::string::npos &&
              render(first).find("\nrwuser ") == std::string::npos,
              "dedicated notification user gets USM keys but no inbound access");
        Json second = v3(); second["Address"] = "192.0.2.11";
        const std::string shared = render(merge(request(empty, Json::array({v3(), second})), empty));
        check(shared.find("createUser monitor") == shared.rfind("createUser monitor"),
              "receivers sharing credentials create one local notification user");
        second["PrivacyPassword"] = "Different-privacy-1234";
        rejects([&] { merge(request(empty, Json::array({v3(), second})), empty); },
                "one username cannot silently use different receiver credentials");
        ensureDedicatedUsers(first, temporary);
        check(true, "own Web configuration does not conflict with its notification users");
        for (const std::string directive : {"group query usm monitor\n", "rouser monitor priv\n",
             "createUser monitor SHA-256 ignored AES ignored\n",
             "trapsess -v 3 -u monitor udp:192.0.2.50:162\n"})
        {
            dongshan::security::atomicWrite(temporary / "other.conf", directive);
            rejects([&] { ensureDedicatedUsers(first, temporary); },
                    "query and separately managed notification usernames cannot be overwritten");
            fs::remove(temporary / "other.conf");
        }
        Json edit = first["Destinations"][0];
        edit.erase("AuthenticationPassword");
        edit["PrivacyPassword"] = "";
        edit["Port"] = 2162;
        const Json updated = merge(request(first, Json::array({edit})), first);
        check(updated["Destinations"][0]["AuthenticationPassword"] == v3()["AuthenticationPassword"] &&
              updated["Destinations"][0]["PrivacyPassword"] == v3()["PrivacyPassword"], "blank edit credentials retain protected secrets");
        check(updated["Destinations"][0]["Id"] == first["Destinations"][0]["Id"], "editing preserves destination identity");
        rejects([&] { merge(request(empty, Json::array({v3()})), first); }, "stale revision cannot overwrite concurrent changes");
        const Json removed = merge(request(first, Json::array()), first);
        check(removed["Destinations"].empty() && render(removed).find("\ntrapsess") == std::string::npos,
              "deleting last destination removes outgoing sessions");
        Json disabled = v3();
        disabled["Enabled"] = false;
        check(render(merge(request(empty, Json::array({disabled})), empty)).find("\ntrapsess") == std::string::npos,
              "disabled destination does not emit a directive");
        Json ipv6 = v3();
        ipv6["Address"] = "2001:db8:0:0::10";
        check(render(merge(request(empty, Json::array({ipv6})), empty)).find("udp6:[2001:db8::10]:162") != std::string::npos,
              "IPv6 literal is canonicalized and bracketed");
        Json legacy{{"Address", "192.0.2.20"}, {"Port", 162}, {"Version", "v2c"},
                    {"Enabled", true}, {"Community", "Temporary-community-4567"}};
        rejects([&] { merge(request(empty, Json::array({legacy})), empty); }, "plaintext v2c requires explicit consent");
        Json legacyRequest = request(empty, Json::array({legacy}));
        legacyRequest["AllowInsecure"] = true;
        const auto legacyState = merge(legacyRequest, empty);
        check(render(legacyState).find("trapsess -v 2c -c") != std::string::npos, "explicit v2c is an outbound Trap session only");
        check(publicState(legacyState).dump().find("Temporary-community") == std::string::npos,
              "GET metadata never contains communities");
        for (const std::string bad : {"0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1", "fe80::1", "::ffff:192.0.2.1",
                                     "receiver.example", "https://192.0.2.1", "192.0.2.1\nrocommunity public"})
        {
            Json item = v3(); item["Address"] = bad;
            rejects([&] { merge(request(empty, Json::array({item})), empty); }, "invalid/unscoped/non-unicast address rejected: " + bad.substr(0, bad.find('\n')));
        }
        Json nul = v3(); nul["Address"] = std::string("192.0.2.1\0ignored", 17);
        rejects([&] { merge(request(empty, Json::array({nul})), empty); }, "embedded NUL cannot truncate an address");
        for (const Json& port : {Json(0), Json(-1), Json(65536), Json(1.5), Json("162"), Json(nullptr)})
        {
            Json item = v3(); item["Port"] = port;
            rejects([&] { merge(request(empty, Json::array({item})), empty); }, "invalid port rejected: " + port.dump());
        }
        for (const std::string field : {"AuthenticationPassword", "PrivacyPassword", "UserName"})
        {
            Json item = v3(); item[field] = "bad\"\nconfiguration";
            rejects([&] { merge(request(empty, Json::array({item})), empty); }, "directive injection rejected in " + field);
        }
        Json same = v3(); same["PrivacyPassword"] = same["AuthenticationPassword"];
        rejects([&] { merge(request(empty, Json::array({same})), empty); }, "identical authentication/privacy secrets rejected");
        Json missing = v3(); missing.erase("PrivacyPassword");
        rejects([&] { merge(request(empty, Json::array({missing})), empty); }, "new destination needs both passwords");
        Json changedUser = edit; changedUser["UserName"] = "another";
        rejects([&] { merge(request(first, Json::array({changedUser})), first); }, "new username cannot silently reuse old keys");
        Json unknown = v3(); unknown["ShellCommand"] = "forbidden";
        rejects([&] { merge(request(empty, Json::array({unknown})), empty); }, "unknown properties rejected");
        unknown = v3(); unknown["Id"] = "../../outside";
        rejects([&] { merge(request(empty, Json::array({unknown})), empty); }, "unregistered destination IDs rejected");
        rejects([&] { merge(request(empty, Json::array({v3(), v3()})), empty); }, "duplicate receiver endpoints rejected");
        Json many = Json::array();
        for (int index = 0; index < 9; ++index) { Json item = v3(); item["Port"] = 162 + index; many.push_back(item); }
        rejects([&] { merge(request(empty, many), empty); }, "destination count bounded");
        rejects([&] { merge(Json::array(), empty); }, "non-object request rejected without JSON abort");
        Json malformed = request(empty, Json::object());
        rejects([&] { merge(malformed, empty); }, "non-array destinations rejected without JSON abort");
        save(first, temporary);
        const std::string content = dongshan::security::readFile(temporary / filename, 32768);
        dongshan::security::atomicWrite(temporary / filename, content + "rocommunity injected\n");
        rejects([&] { load(temporary); }, "configuration metadata and directives must agree");
        dongshan::security::atomicWrite(temporary / filename, std::string(prefix) + "{}\n");
        rejects([&] { load(temporary); }, "missing persisted fields rejected without JSON abort");
        for (const Json& entry : {Json(nullptr), Json(2), Json::object()})
        {
            Json broken = first; broken["Destinations"] = Json::array({entry});
            dongshan::security::atomicWrite(temporary / filename, std::string(prefix) + broken.dump() + "\n");
            rejects([&] { load(temporary); }, "malformed persisted destination rejected without JSON abort");
        }
        save(first, temporary);
        chmod((temporary / filename).c_str(), 0644);
        rejects([&] { load(temporary); }, "world-readable credentials rejected");
        fs::remove(temporary / filename);
        fs::create_symlink(temporary / "elsewhere", temporary / filename);
        rejects([&] { load(temporary); }, "symlink configuration rejected");
        fs::remove_all(temporary);
        std::cout << checks << " checks passed\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        fs::remove_all(temporary);
        return 1;
    }
}
