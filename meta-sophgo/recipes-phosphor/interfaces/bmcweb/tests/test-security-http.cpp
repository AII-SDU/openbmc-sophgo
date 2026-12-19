// SPDX-License-Identifier: Apache-2.0
#include "app.hpp"
#include "dongshan_security_http.hpp"
#include "privileges.hpp"
#include <iostream>

using namespace dongshan::security;
unsigned passed = 0;
void check(bool value, const std::string& name)
{
    if (!value) { throw std::runtime_error("FAIL " + name); }
    std::cout << "PASS " << name << '\n';
    ++passed;
}
crow::Request request(boost::beast::http::verb method, const char* path,
                       const std::shared_ptr<persistent_data::UserSession>& session)
{
    boost::beast::http::request<boost::beast::http::string_body> input(method, path, 11);
    std::error_code ec;
    crow::Request req(std::move(input), ec);
    if (ec) { throw std::runtime_error("Request construction failed"); }
    req.session = session;
    return req;
}
bool allowed(crow::Request req, const fs::path& policies)
{
    crow::Response res;
    return checkRequest(req, res, policies);
}
int main()
{
    std::string pattern = "/tmp/dongshan-http-test-XXXXXX";
    if (!mkdtemp(pattern.data())) { return 1; }
    const fs::path temporary(pattern);
    try
    {
        auto session = std::make_shared<persistent_data::UserSession>();
        session->username = "alice";
        using boost::beast::http::verb;
        const char* account = "/redfish/v1/AccountService/Accounts/alice";
        check(!allowed(request(verb::patch, account, session), temporary), "login alone is not secondary authentication");
        session->securityVerifiedAt = std::chrono::steady_clock::now();
        check(allowed(request(verb::patch, account, session), temporary), "fresh verification permits security mutation");
        session->securityVerifiedAt = std::chrono::steady_clock::now() - std::chrono::minutes(6);
        check(!allowed(request(verb::patch, account, session), temporary), "expired verification rejected");
        check(allowed(request(verb::get, account, session), temporary), "ordinary read still permitted");
        auto directoryUser = std::make_shared<persistent_data::UserSession>();
        directoryUser->username = "alice@example.com";
        check(allowed(request(verb::get, account, directoryUser), temporary), "directory-service login is not blocked by local mask validation");
        check(allowed(request(verb::post, "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate", session), temporary), "reauthentication endpoint remains usable");
        check(!allowed(request(verb::patch, "/redfish/v1/%41ccountService/Accounts/alice", session), temporary), "encoded path cannot evade secondary authentication");
        session->securityVerifiedAt = std::chrono::steady_clock::now();
        auto other = std::make_shared<persistent_data::UserSession>();
        other->username = "alice";
        check(!allowed(request(verb::patch, account, other), temporary), "verification is isolated between sessions of same user");
        session->persistence = persistent_data::PersistenceType::SINGLE_REQUEST;
        check(!allowed(request(verb::patch, account, session), temporary), "Basic authentication cannot reuse step-up");
        session->persistence = persistent_data::PersistenceType::TIMEOUT;
        savePermissions("alice", Json::array({"Login", "ConfigureSelf"}), temporary);
        check(!allowed(request(verb::get, "/xyz/openbmc_project/user", session), temporary), "custom permissions block raw D-Bus");
        check(!allowed(request(verb::get, "/kvm/0", session), temporary), "custom permissions block KVM alternate access");
        check(allowed(request(verb::get, "/redfish/v1/Systems/system", session), temporary), "custom read-only user may query Redfish");
        auto privileges = redfish::getEffectiveUserPrivileges("priv-admin", "alice", temporary);
        check(privileges.isSupersetOf({"Login"}) && !privileges.isSupersetOf({"ConfigureUsers"}), "custom mask enforced on administrator base role");
        savePermissions("alice", Json::array({"Login", "ConfigureManager"}), temporary);
        privileges = redfish::getEffectiveUserPrivileges("priv-user", "alice", temporary);
        check(!privileges.isSupersetOf({"ConfigureManager"}), "custom mask cannot elevate base role");
        savePermissions("alice", Json::array(), temporary);
        check(!allowed(request(verb::get, "/redfish/v1/Systems/system", session), temporary), "empty custom mask revokes existing session access");
        check(allowed(request(verb::post, "/logout", session), temporary), "revoked user can still log out");
        atomicWrite(temporary / "alice.json", "bad json");
        privileges = redfish::getEffectiveUserPrivileges("priv-admin", "alice", temporary);
        check(!privileges.isSupersetOf({"Login"}), "malformed policy never restores administrator privileges");
        check(!allowed(request(verb::get, "/redfish/v1/Systems/system", session), temporary), "malformed policy blocks request");
        const Json restored{{"unique_id", "test"}, {"session_token", "test"},
            {"csrf_token", "test"}, {"username", "alice"}};
        const auto restoredSession = persistent_data::UserSession::fromJson(restored);
        check(restoredSession && !restoredSession->securityVerifiedAt, "restored session never inherits secondary verification");
        fs::remove_all(temporary);
        std::cout << passed << " checks passed\n";
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << e.what() << '\n';
        fs::remove_all(temporary);
        return 1;
    }
}
