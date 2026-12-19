// SPDX-License-Identifier: Apache-2.0
// Instantiate the production PSUSensor and alarm engine on a private test bus.
// Only this fixture permits injecting a reading; firmware does not install it.
#include "PSUSensor.hpp"

#include <boost/asio/io_context.hpp>

#include <fstream>
#include <iostream>

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        return 2;
    }
    std::string directory(argv[1]);
    std::ofstream input(directory + "/power_input");
    input << "188125000\n";
    input.close();
    boost::asio::io_context io;
    auto bus = std::make_shared<sdbusplus::asio::connection>(io);
    bus->request_name("com.sophgo.TestPowerSensor");
    sdbusplus::asio::object_server server(bus);
    std::vector<thresholds::Threshold> limits;
    limits.emplace_back(thresholds::Level::WARNING, thresholds::Direction::HIGH,
                         1000.0);
    limits.emplace_back(thresholds::Level::CRITICAL, thresholds::Direction::HIGH,
                         1200.0);
    auto sensor = std::make_shared<PSUSensor>(
        directory + "/power_input", "pmbus", server, bus, io,
        "PSU2 Input Power", std::move(limits), "/inventory/PSU2/pmbus",
        PowerState::always, sensor_paths::unitWatts, 1000000, 3000, 0, 0,
        "pin", 2, 1.0, directory + "/limits");
    sensor->updateValue(188.125);
    auto fixture = server.add_interface("/com/sophgo/Test", "com.sophgo.Test");
    fixture->register_method("SetReading", [sensor](double reading) {
        sensor->updateValue(reading);
    });
    fixture->initialize();
    std::cout << "READY\n" << std::flush;
    io.run();
}
