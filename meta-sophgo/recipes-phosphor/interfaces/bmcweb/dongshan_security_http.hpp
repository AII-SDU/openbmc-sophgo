// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "DongshanSecurity.hpp"
#include "http_request.hpp"
#include "http_response.hpp"

namespace dongshan::security
{
inline std::string requestPath(const crow::Request& req)
{
    const auto decoded = req.urlView.path();
    std::string out(decoded.begin(), decoded.end());
    while (out.size() > 1 && out.back() == '/') { out.pop_back(); }
    return out;
}

inline void error(crow::Response& res, unsigned status, const std::string& code,
                  const std::string& message)
{
    res.result(status);
    res.jsonValue = {{"error", {{"code", "DongShan.Security." + code}, {"message", message}}}};
}

inline bool checkRequest(const crow::Request& req, crow::Response& res,
                         const fs::path& policyDirectory = permissionDirectory)
{
    if (!req.session) { return true; } // Normal authentication still applies.
    const std::string path = requestPath(req);
    try
    {
        const auto permissions = loadPermissions(req.session->username, policyDirectory);
        if (permissions && path != "/logout")
        {
            // OEM custom permissions are deliberately scoped to Redfish/Web.
            // Raw D-Bus, upload, KVM/SOL and legacy APIs cannot bypass them.
            if (!permissions->contains("Login") ||
                (!under(path, "/redfish/v1") && path != "/login" &&
                 !crow::authentication::isOnAllowlist(req.url, req.method())))
            {
                error(res, 403, "PermissionDenied", "Custom permissions do not allow this interface");
                return false;
            }
        }
    }
    catch (const std::exception&)
    {
        error(res, 503, "PolicyUnavailable", "Security policy could not be loaded");
        return false;
    }
    if (requiresReauthentication(req.methodString(), path) &&
        (req.session->persistence != persistent_data::PersistenceType::TIMEOUT ||
         !req.session->securityVerifiedAt ||
         std::chrono::steady_clock::now() - *req.session->securityVerifiedAt >= std::chrono::minutes(5)))
    {
        error(res, 403, "ReauthenticationRequired", "Reauthenticate this session before a security-sensitive operation");
        return false;
    }
    return true;
}

inline void auditRequest(const crow::Request& req, const crow::Response& res,
                         const fs::path& directory = auditDirectory)
{
    try
    {
        // Only server-defined templates are safe. Never use raw paths, query
        // strings, credentials, request headers or payloads as audit text.
        std::string path = req.audit->route;
        while (!path.empty() && path.back() == '/') { path.pop_back(); }
        if (path.empty())
        {
            // Authentication or policy may reject a request before routing.
            // Retain only an allowlisted resource prefix in that case.
            path = "/[unmatched or denied]";
            for (std::string_view prefix : {
                "/redfish/v1/AccountService", "/redfish/v1/SessionService",
                "/redfish/v1/CertificateService", "/redfish/v1/UpdateService",
                "/redfish/v1/Managers", "/redfish/v1/Systems", "/redfish/v1/Chassis"})
            {
                if (under(req.url, prefix))
                {
                    path = std::string(prefix) + "/[redacted]";
                    break;
                }
            }
        }
        std::string method = req.audit->method;
        if (method.empty() && req.method() != boost::beast::http::verb::unknown)
        { method = req.methodString(); }
        if (method.empty()) { method = "UNKNOWN"; }
        if (isReadOnlyMethod(method) && res.resultInt() < 400 &&
            !under(path, "/redfish/v1/AccountService") &&
            !under(path, "/redfish/v1/CertificateService")) { return; }

        std::string user = req.audit->user;
        if (user.empty() && req.session) { user = req.session->username; }
        if (user.empty()) { user = "unauthenticated"; }
        std::string ip = req.ipAddress.to_string();
        if (req.ipAddress.is_v6() && req.ipAddress.to_v6().is_v4_mapped())
        {
            ip = boost::asio::ip::make_address_v4(
                boost::asio::ip::v4_mapped, req.ipAddress.to_v6()).to_string();
        }
        std::string action;
        if (method == "POST" && (path == "/login" ||
            under(path, "/redfish/v1/SessionService/Sessions")))
        { action = "Login "; }
        else if (path == "/logout" || (method == "DELETE" &&
                 under(path, "/redfish/v1/SessionService/Sessions")))
        { action = "Logout "; }
        audit(user, ip, action + method + " " + path, res.resultInt(), directory);
    }
    catch (const std::exception&) { BMCWEB_LOG_ERROR << "Persistent management audit write failed"; }
}
} // namespace dongshan::security
