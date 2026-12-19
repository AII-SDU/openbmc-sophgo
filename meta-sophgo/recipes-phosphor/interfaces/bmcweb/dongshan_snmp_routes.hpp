// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "DongshanSnmpTraps.hpp"
#include "app.hpp"
#include "dbus_singleton.hpp"
#include "dongshan_security_http.hpp"
#include "query.hpp"

#include <boost/asio/steady_timer.hpp>
#include <sdbusplus/asio/property.hpp>

#include <atomic>
#include <functional>
#include <memory>

namespace redfish
{
namespace dongshan_snmp
{
inline constexpr const char* uri =
    "/redfish/v1/Managers/bmc/NetworkProtocol/Oem/DongShan/SNMPTraps";
inline std::atomic_bool applying{false};

// Hold the cross-process CLI lock until systemd has finished applying or
// rolling back the configuration. No secret ever appears in an argv or log.
class Apply : public std::enable_shared_from_this<Apply>
{
  public:
    Apply(std::shared_ptr<bmcweb::AsyncResp> response, int fd,
          dongshan::security::Json before, dongshan::security::Json after,
          std::filesystem::path configurationDirectory = dongshan::snmp::directory) :
        resp(std::move(response)), lock(fd), previous(std::move(before)),
        next(std::move(after)), configDirectory(std::move(configurationDirectory)),
        timer(crow::connections::systemBus->get_io_context())
    { applying = true; }
    ~Apply() { applying = false; }

    void start()
    {
        try { dongshan::snmp::save(next, configDirectory); }
        catch (const std::exception&)
        {
            // Atomic rename may already have happened before a directory
            // fsync error. Restore the previous file even in that case.
            try { dongshan::snmp::save(previous, configDirectory); }
            catch (const std::exception&)
            { fail("Save failed; administrator recovery is required"); return; }
            fail("Configuration could not be saved; previous configuration was restored");
            return;
        }
        activate([self = shared_from_this()](bool success) {
            if (success)
            {
                self->resp->res.jsonValue = dongshan::snmp::publicState(self->next);
                self->resp->res.jsonValue["@odata.id"] = uri;
                self->resp->res.jsonValue["Applied"] = true;
                return;
            }
            try { dongshan::snmp::save(self->previous, self->configDirectory); }
            catch (const std::exception&)
            { self->fail("Apply and rollback failed; administrator recovery is required"); return; }
            self->activate([self](bool restored) {
                self->fail(restored ? "Apply failed; previous configuration was restored" :
                    "Apply failed; configuration was restored but the SNMP service requires recovery");
            });
        });
    }

  private:
    using Completion = std::function<void(bool)>;
    std::shared_ptr<bmcweb::AsyncResp> resp;
    dongshan::security::Fd lock;
    dongshan::security::Json previous;
    dongshan::security::Json next;
    std::filesystem::path configDirectory;
    boost::asio::steady_timer timer;
    std::chrono::steady_clock::time_point deadline;

    void fail(const char* message)
    {
        dongshan::security::error(resp->res, 500, "SNMPApplyFailed", message);
    }

    void activate(Completion complete)
    {
        unit("RestartUnit", "snmpd.service", [self = shared_from_this(), complete](bool success) {
            if (!success) { complete(false); return; }
            self->unit("StartUnit", "sg2042-snmp.service", complete);
        });
    }

    void unit(const char* method, const std::string& name, Completion complete)
    {
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        crow::connections::systemBus->async_method_call(
            [self = shared_from_this(), name, complete](const boost::system::error_code& ec,
                                                       const sdbusplus::message::object_path& job) {
                if (ec) { complete(false); return; }
                self->wait(job.str, name, complete);
            }, "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
               "org.freedesktop.systemd1.Manager", method, name, "replace");
    }

    void wait(const std::string& job, const std::string& name, Completion complete)
    {
        if (std::chrono::steady_clock::now() >= deadline) { complete(false); return; }
        sdbusplus::asio::getProperty<std::string>(
            *crow::connections::systemBus, "org.freedesktop.systemd1", job,
            "org.freedesktop.systemd1.Job", "State",
            [self = shared_from_this(), job, name, complete](const boost::system::error_code& ec,
                                                            const std::string&) {
                if (!ec)
                {
                    self->timer.expires_after(std::chrono::milliseconds(250));
                    self->timer.async_wait([self, job, name, complete](const boost::system::error_code& timerError) {
                        if (timerError) { complete(false); return; }
                        self->wait(job, name, complete);
                    });
                    return;
                }
                if (ec.value() != EBADR && ec.value() != ENOENT && ec.value() != ESRCH)
                { complete(false); return; }
                // A completed job disappears. Also verify the service itself;
                // accepting RestartUnit alone does not prove a successful start.
                crow::connections::systemBus->async_method_call(
                    [complete](const boost::system::error_code& unitError,
                               const sdbusplus::message::object_path& path) {
                        if (unitError) { complete(false); return; }
                        sdbusplus::asio::getProperty<std::string>(
                            *crow::connections::systemBus, "org.freedesktop.systemd1", path.str,
                            "org.freedesktop.systemd1.Unit", "ActiveState",
                            [complete](const boost::system::error_code& stateError, const std::string& state) {
                                complete(!stateError && state == "active");
                            });
                    }, "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                       "org.freedesktop.systemd1.Manager", "GetUnit", name);
            });
    }
};
} // namespace dongshan_snmp

inline void requestRoutesDongshanSnmp(App& app)
{
    BMCWEB_ROUTE(app, "/redfish/v1/Managers/bmc/NetworkProtocol/Oem/DongShan/SNMPTraps/")
        .privileges({{"ConfigureManager"}})
        .methods(boost::beast::http::verb::get)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
            if (!setUpRedfishRoute(app, req, resp)) { return; }
            try
            {
                resp->res.jsonValue = dongshan::snmp::publicState(dongshan::snmp::load());
                resp->res.jsonValue["@odata.id"] = dongshan_snmp::uri;
                resp->res.jsonValue["Name"] = "DongShan SNMP Trap destinations";
                resp->res.jsonValue["ApplyInProgress"] = dongshan_snmp::applying.load();
                resp->res.jsonValue["OtherTrapConfigurationPresent"] =
                    std::filesystem::exists(std::filesystem::path(dongshan::snmp::directory) / "traps.conf");
            }
            catch (const std::exception&)
            { dongshan::security::error(resp->res, 500, "SNMPConfigurationUnavailable", "Trap configuration is missing permissions or is malformed"); }
        });

    BMCWEB_ROUTE(app, "/redfish/v1/Managers/bmc/NetworkProtocol/Oem/DongShan/SNMPTraps/")
        .privileges({{"ConfigureManager"}})
        .methods(boost::beast::http::verb::put)(
        [&app](const crow::Request& req, const std::shared_ptr<bmcweb::AsyncResp>& resp) {
            if (!setUpRedfishRoute(app, req, resp)) { return; }
            // The global Managers write gate also requires session-bound
            // secondary authentication; the normal audit hook records this URI.
            const auto request = dongshan::security::Json::parse(req.body, nullptr, false);
            int descriptor = -1;
            try
            {
                descriptor = open("/run/sg2042-snmp-config.lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
                dongshan::security::Fd guard(descriptor);
                if (descriptor < 0) { throw std::runtime_error("Cannot lock configuration"); }
                if (flock(descriptor, LOCK_EX | LOCK_NB) != 0)
                {
                    dongshan::security::error(resp->res, 409, "SNMPConfigurationBusy", "Another SNMP configuration operation is running");
                    return;
                }
                const auto previous = dongshan::snmp::load();
                const auto next = dongshan::snmp::merge(request, previous);
                dongshan::snmp::ensureDedicatedUsers(next);
                // dup shares the held flock. Guard closes its reference only;
                // Apply keeps the lock for the entire asynchronous operation.
                const int owned = dup(descriptor);
                if (owned < 0) { throw std::runtime_error("Cannot retain configuration lock"); }
                std::make_shared<dongshan_snmp::Apply>(resp, owned, previous, next)->start();
            }
            catch (const dongshan::snmp::Conflict&)
            { dongshan::security::error(resp->res, 409, "SNMPConfigurationChanged", "Configuration changed; reload before saving"); }
            catch (const dongshan::snmp::UserConflict&)
            { dongshan::security::error(resp->res, 409, "SNMPUsernameInUse", "Use a dedicated Trap username, not an existing query or CLI notification user"); }
            catch (const std::invalid_argument&)
            { dongshan::security::error(resp->res, 400, "InvalidSNMPConfiguration", "Check receiver address, port, protocol, credentials and plaintext consent"); }
            catch (const std::exception&)
            { dongshan::security::error(resp->res, 500, "SNMPConfigurationUnavailable", "Configuration could not be read or saved safely"); }
        });
}
} // namespace redfish
