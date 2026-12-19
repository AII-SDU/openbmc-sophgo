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

inline void auditRequest(const crow::Request& req, const crow::Response& res)
{
    const std::string path = requestPath(req);
    // Do not persist periodic sensor polling or static asset reads to flash.
    // Audit every mutation, login/logout, denial, privileged security read,
    // audit export and configuration-backup operation. No body/header/query.
    if (isReadOnlyMethod(req.methodString()) && res.resultInt() < 400 &&
        !under(path, "/redfish/v1/AccountService") &&
        !under(path, "/redfish/v1/CertificateService")) { return; }
    std::string user = req.session ? req.session->username : "unauthenticated";
    if (!req.session && (path == "/login" ||
        path == "/redfish/v1/SessionService/Sessions"))
    {
        const Json body = Json::parse(req.body, nullptr, false);
        if (body.is_object())
        {
            const auto it = body.find("UserName");
            if (it != body.end() && it->is_string()) { user = it->get<std::string>(); }
            else if (body.contains("data") && body["data"].is_array() &&
                !body["data"].empty() && body["data"][0].is_string())
            { user = body["data"][0].get<std::string>(); }
        }
    }
    try { audit(user, req.ipAddress.to_string(), std::string(req.methodString()) + " " + path, res.resultInt()); }
    catch (const std::exception&) { BMCWEB_LOG_ERROR << "Persistent management audit write failed"; }
}
} // namespace dongshan::security
