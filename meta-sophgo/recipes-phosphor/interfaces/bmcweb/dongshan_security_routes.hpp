// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "DongshanSecurity.hpp"
#include "app.hpp"
#include "pam_authenticate.hpp"
#include "privileges.hpp"
#include "query.hpp"
#include "dongshan_security_http.hpp"

namespace redfish
{
inline void requestRoutesDongshanSecurity(App& app)
{
    using namespace dongshan::security;
    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/")
        .privileges({{"ConfigureSelf"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        resp->res.jsonValue = {
            {"@odata.id", "/redfish/v1/AccountService/Oem/DongShan/Security"},
            {"Name", "DongShan security policy"}, {"ReauthenticationMethod", "CurrentUserPassword"},
            {"ReauthenticationValiditySeconds", 300}, {"CustomPermissionsScope", "RedfishAndWeb"},
            {"AllowedPrivileges", {"Login", "ConfigureSelf", "ConfigureComponents", "ConfigureManager"}},
            {"UserAdministrationRequiresPredefinedRole", true}, {"BackupCipher", "AES-256-GCM"},
            {"BackupKDF", "PBKDF2-HMAC-SHA256"},
            {"Actions", {
                {"Reauthenticate", {{"target", "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate"}}},
                {"ExportConfiguration", {{"target", "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/ExportConfiguration"}}},
                {"ValidateConfiguration", {{"target", "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/ValidateConfiguration"}}}}}};
        sdbusplus::asio::getProperty<uint8_t>(*crow::connections::systemBus,
            "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
            "xyz.openbmc_project.User.AccountPolicy", "RememberOldPasswordTimes",
            [resp](const boost::system::error_code& ec, uint8_t count) {
                if (ec) { messages::internalError(resp->res); return; }
                resp->res.jsonValue["PasswordHistoryCount"] = count;
            });
        });

    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate/")
        .privileges({{"ConfigureSelf"}})
        .methods(boost::beast::http::verb::post)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        if (!req.session || req.session->persistence != persistent_data::PersistenceType::TIMEOUT)
        { error(resp->res, 403, "PersistentSessionRequired", "Use a cookie or Redfish token session"); return; }
        req.session->securityVerifiedAt.reset();
        std::string password;
        if (!json_util::readJsonAction(req, resp->res, "Password", password)) { return; }
        if (password.empty() || password.size() > 1024)
        { error(resp->res, 400, "InvalidPassword", "Invalid password length"); return; }
        const int rc = pamAuthenticateUser(req.session->username, password);
        OPENSSL_cleanse(password.data(), password.size());
        if (rc != PAM_SUCCESS && rc != PAM_NEW_AUTHTOK_REQD)
        { error(resp->res, 403, "ReauthenticationFailed", "Password verification failed"); return; }
        req.session->securityVerifiedAt = std::chrono::steady_clock::now();
        resp->res.jsonValue = {{"Verified", true}, {"ExpiresInSeconds", 300}};
        });

    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/Permissions/<str>/")
        .privileges({{"ConfigureUsers"}})
        .methods(boost::beast::http::verb::get, boost::beast::http::verb::put,
                 boost::beast::http::verb::delete_)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp,
               const std::string& username) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        if (!validUser(username)) { error(resp->res, 400, "InvalidUser", "Invalid username"); return; }
        if (req.method() == boost::beast::http::verb::get)
        {
            try {
                const auto value = loadPermissions(username);
                resp->res.jsonValue = {{"UserName", username}, {"Customized", value.has_value()},
                    {"AllowedPrivileges", value ? Json(*value) : Json(nullptr)}};
            } catch (const std::exception&) { messages::internalError(resp->res); }
            return;
        }
        if (username == req.session->username || username == "root")
        { error(resp->res, 403, "RecoveryAccountProtected", "Cannot restrict yourself or the local recovery administrator"); return; }
        if (req.method() == boost::beast::http::verb::delete_)
        {
            try {
                const fs::path path = fs::path(permissionDirectory) / (username + ".json");
                if (!fs::remove(path)) { error(resp->res, 404, "NotFound", "No custom policy for this user"); return; }
                Fd parent(open(permissionDirectory, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
                if (parent.get() < 0 || fsync(parent.get()) != 0) { throw std::runtime_error("sync failed"); }
                resp->res.result(boost::beast::http::status::no_content);
            } catch (const std::exception&) { messages::internalError(resp->res); }
            return;
        }
        Json privileges;
        if (!json_util::readJsonAction(req, resp->res, "AllowedPrivileges", privileges)) { return; }
        try {
            const auto requested = parsePrivileges(privileges);
            // User administration can create another full administrator and
            // therefore cannot safely be exposed as a restricted custom role.
            if (requested.contains("ConfigureUsers"))
            { throw std::invalid_argument("Use the predefined Administrator role for user administration"); }
        }
        catch (const std::exception&) { error(resp->res, 400, "InvalidPrivileges", "Unknown, duplicate or invalid privileges"); return; }
        // Only local web/redfish-only users may get a custom mask. Otherwise
        // IPMI/SSH's coarser roles would provide an alternate privilege path.
        crow::connections::systemBus->async_method_call(
            [resp, username, privileges](const boost::system::error_code& ec,
                const dbus::utility::DBusPropertiesMap& info) {
                if (ec) { error(resp->res, 404, "UserNotFound", "Local user does not exist"); return; }
                bool local = false;
                bool groupsSafe = false;
                for (const auto& [name, value] : info)
                {
                    if (name == "RemoteUser") {
                        const auto* remote = std::get_if<bool>(&value);
                        local = remote != nullptr && !*remote;
                    }
                    if (name == "UserGroups") {
                        const auto* groups = std::get_if<std::vector<std::string>>(&value);
                        groupsSafe = groups != nullptr && !groups->empty() &&
                            std::all_of(groups->begin(), groups->end(), [](const std::string& group) {
                                return group == "web" || group == "redfish";
                            });
                    }
                }
                if (!local || !groupsSafe)
                { error(resp->res, 409, "ProtocolScopeConflict", "Use a local account with only Redfish/Web AccountTypes before assigning custom permissions"); return; }
                try {
                    savePermissions(username, privileges);
                    resp->res.jsonValue = {{"UserName", username}, {"AllowedPrivileges", privileges},
                        {"Semantics", "IntersectionWithBaseRole"}};
                } catch (const std::exception&) { messages::internalError(resp->res); }
            }, "xyz.openbmc_project.User.Manager", "/xyz/openbmc_project/user",
               "xyz.openbmc_project.User.Manager", "GetUserInfo", username);
        });

    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/ExportConfiguration/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::post)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        std::string passphrase;
        if (!json_util::readJsonAction(req, resp->res, "Passphrase", passphrase)) { return; }
        try { resp->res.jsonValue = encryptBackup(collectConfiguration(), passphrase); }
        catch (const std::invalid_argument&) { error(resp->res, 400, "InvalidBackupRequest", "Use a 12-128 character passphrase; backup must fit size limits"); }
        catch (const std::exception&) { messages::internalError(resp->res); }
        OPENSSL_cleanse(passphrase.data(), passphrase.size());
        });

    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/ValidateConfiguration/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::post)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        std::string passphrase;
        Json backup;
        if (!json_util::readJsonAction(req, resp->res, "Passphrase", passphrase, "Backup", backup)) { return; }
        try {
            const auto configuration = decryptBackup(backup, passphrase);
            if (!configuration.is_object() || !configuration.contains("Version") ||
                configuration["Version"] != 1 || !configuration.contains("Platform") ||
                configuration["Platform"] != "ast2600-sophgo" || !configuration.contains("Files") ||
                !configuration["Files"].is_object() || !configuration.contains("Created") ||
                !configuration["Created"].is_string()) { throw std::invalid_argument("Invalid configuration"); }
            // Verification does not return decrypted configuration or write
            // files. Full credential restore is a separate Level 2 feature.
            resp->res.jsonValue = {{"Valid", true}, {"FileCount", configuration["Files"].size()},
                                  {"Created", configuration["Created"]}};
        } catch (const std::exception&) { error(resp->res, 400, "BackupValidationFailed", "Wrong passphrase, modified, or unsupported backup"); }
        OPENSSL_cleanse(passphrase.data(), passphrase.size());
        });

    BMCWEB_ROUTE(app, "/redfish/v1/AccountService/Oem/DongShan/Security/AuditLog/")
        .privileges({{"ConfigureManager", "ConfigureUsers"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
        if (!setUpRedfishRoute(app, req, resp)) { return; }
        try { resp->res.jsonValue = {{"Entries", auditEntries()}}; }
        catch (const std::exception&) { messages::internalError(resp->res); }
        });
}
} // namespace redfish
