// SPDX-License-Identifier: Apache-2.0
#include "dongshan_snmp_routes.hpp"

#include <sdbusplus/asio/object_server.hpp>

#include <deque>
#include <iostream>
#include <map>

namespace
{
unsigned checks = 0;
void check(bool value, const std::string& name)
{
    if (!value) { throw std::runtime_error("FAIL " + name); }
    std::cout << "PASS " << name << '\n';
    ++checks;
}

std::shared_ptr<sdbusplus::asio::connection> connect(boost::asio::io_context& io,
                                                   const char* address)
{
    sd_bus* raw = nullptr;
    if (sd_bus_new(&raw) < 0 || sd_bus_set_address(raw, address) < 0 ||
        sd_bus_set_bus_client(raw, 1) < 0 || sd_bus_start(raw) < 0)
    { throw std::runtime_error("Cannot connect to private test bus"); }
    std::cout << "Private connection started; completing D-Bus handshake\n";
    auto connection = std::make_shared<sdbusplus::asio::connection>(io, raw);
    sd_bus_unref(raw); // connection has taken its own reference.
    return connection;
}

class SystemdFixture
{
  public:
    SystemdFixture(boost::asio::io_context& context,
                   std::shared_ptr<sdbusplus::asio::connection> connection) :
        io(context), bus(std::move(connection)), server(bus)
    {
        bus->request_name("org.freedesktop.systemd1");
        for (const auto& unit : {"snmpd.service", "sg2042-snmp.service"})
        {
            auto iface = server.add_interface(path(unit), "org.freedesktop.systemd1.Unit");
            iface->register_property("ActiveState", std::string("active"));
            iface->initialize();
            units.emplace(unit, iface);
        }
        manager = server.add_interface("/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager");
        manager->register_method("RestartUnit", [this](const std::string& name, const std::string&) {
            ++restarts;
            if (rejectRestart)
            {
                rejectRestart = false;
                throw std::runtime_error("Synthetic restart failure");
            }
            return job(name);
        });
        manager->register_method("StartUnit", [this](const std::string& name, const std::string&) {
            ++starts;
            return job(name);
        });
        manager->register_method("GetUnit", [this](const std::string& name) {
            if (!units.contains(name)) { throw std::runtime_error("Unknown test unit"); }
            return sdbusplus::message::object_path(path(name));
        });
        manager->initialize();
    }

    std::deque<bool> results;
    bool rejectRestart = false;
    unsigned restarts = 0;
    unsigned starts = 0;

  private:
    boost::asio::io_context& io;
    std::shared_ptr<sdbusplus::asio::connection> bus;
    sdbusplus::asio::object_server server;
    std::shared_ptr<sdbusplus::asio::dbus_interface> manager;
    std::map<std::string, std::shared_ptr<sdbusplus::asio::dbus_interface>> units;
    unsigned next = 0;

    static std::string path(const std::string& name)
    {
        return name == "snmpd.service" ? "/org/freedesktop/systemd1/unit/snmpd" :
                                         "/org/freedesktop/systemd1/unit/sg2042";
    }

    sdbusplus::message::object_path job(const std::string& name)
    {
        if (!units.contains(name) || results.empty()) { throw std::runtime_error("Unexpected unit job"); }
        const bool success = results.front();
        results.pop_front();
        const std::string jobPath = "/org/freedesktop/systemd1/job/" + std::to_string(++next);
        auto iface = server.add_interface(jobPath, "org.freedesktop.systemd1.Job");
        iface->register_property("State", std::string("running"));
        iface->initialize();
        units.at(name)->set_property("ActiveState", std::string("activating"));
        auto timer = std::make_shared<boost::asio::steady_timer>(io);
        timer->expires_after(std::chrono::milliseconds(30));
        timer->async_wait([this, timer, iface, name, success](const boost::system::error_code& ec) {
            if (ec) { return; }
            units.at(name)->set_property("ActiveState", std::string(success ? "active" : "failed"));
            server.remove_interface(iface);
        });
        return sdbusplus::message::object_path(jobPath);
    }
};
} // namespace

int main(int argc, char** argv)
{
    std::cout << std::unitbuf;
    // Must be a caller-created private bus under /tmp, never the system bus.
    if (argc != 2 || !std::string(argv[1]).starts_with("unix:path=/tmp/")) { return 2; }
    std::string pattern = "/tmp/dongshan-apply-test-XXXXXX";
    if (!mkdtemp(pattern.data())) { return 1; }
    const std::filesystem::path directory(pattern);
    try
    {
        boost::asio::io_context io;
        std::cout << "Connecting private mock systemd bus\n";
        auto serverBus = connect(io, argv[1]);
        std::cout << "Connecting private apply client bus\n";
        auto clientBus = connect(io, argv[1]);
        crow::connections::systemBus = clientBus.get();
        std::cout << "Registering mock systemd units\n";
        SystemdFixture systemd(io, serverBus);
        std::cout << "Starting apply and rollback scenarios\n";
        using dongshan::snmp::Json;
        const Json previous = dongshan::snmp::initialState();
        const Json next = dongshan::snmp::merge({{"Revision", "0"}, {"Destinations", Json::array({
            {{"Address", "192.0.2.10"}, {"Port", 162}, {"Version", "v3"},
             {"Enabled", true}, {"UserName", "fixture"},
             {"AuthenticationPassword", "Fixture-auth-1234"}, {"PrivacyPassword", "Fixture-privacy-5678"}}
        })}}, previous);
        const auto run = [&](const Json& before, const Json& after) {
            dongshan::snmp::save(before, directory);
            const auto lockPath = directory / "configuration.lock";
            const int lock = open(lockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
            if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) { throw std::runtime_error("Cannot acquire test lock"); }
            auto response = std::make_shared<bmcweb::AsyncResp>();
            auto operation = std::make_shared<redfish::dongshan_snmp::Apply>(response, lock, before, after, directory);
            operation->start();
            operation.reset();
            const int other = open(lockPath.c_str(), O_RDWR | O_CLOEXEC);
            check(other >= 0 && flock(other, LOCK_EX | LOCK_NB) != 0, "configuration lock is held throughout asynchronous apply");
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (redfish::dongshan_snmp::applying && std::chrono::steady_clock::now() < deadline)
            {
                io.restart();
                io.run_for(std::chrono::milliseconds(100));
            }
            check(!redfish::dongshan_snmp::applying, "application finishes without retaining a stuck busy state");
            check(flock(other, LOCK_EX | LOCK_NB) == 0, "configuration lock is released after apply or rollback");
            close(other);
            return response;
        };
        systemd.results = {true, true};
        auto response = run(previous, next);
        check(response->res.resultInt() == 200 && response->res.jsonValue["Applied"] == true,
              "success requires completed snmpd and AgentX service jobs");
        check(dongshan::snmp::load(directory) == next, "successful application retains the new configuration");
        check(response->res.jsonValue.dump().find("Fixture-auth") == std::string::npos,
              "successful response never returns credentials");
        response.reset();
        const unsigned beforeRestarts = systemd.restarts;
        systemd.results = {false, true, true};
        response = run(previous, next);
        check(response->res.resultInt() == 500, "a failed service start is not reported as success");
        check(dongshan::snmp::load(directory) == previous, "failed service application restores the old file");
        check(systemd.restarts == beforeRestarts + 2 && systemd.results.empty(),
              "rollback restarts snmpd and verifies the provider");
        response.reset();
        systemd.rejectRestart = true;
        systemd.results = {true, true};
        response = run(previous, next);
        check(response->res.resultInt() == 500 && dongshan::snmp::load(directory) == previous,
              "systemd method rejection also restores the old configuration");
        response.reset();
        systemd.results = {false, false};
        response = run(previous, next);
        check(response->res.resultInt() == 500 &&
              response->res.jsonValue["error"]["message"].get<std::string>().find("recovery") != std::string::npos,
              "failed rollback reports administrator recovery instead of false success");
        check(dongshan::snmp::load(directory) == previous, "even failed service rollback preserves the old on-disk settings");
        response.reset();
        crow::connections::systemBus = nullptr;
        std::filesystem::remove_all(directory);
        std::cout << checks << " checks passed\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << '\n';
        std::filesystem::remove_all(directory);
        return 1;
    }
}
