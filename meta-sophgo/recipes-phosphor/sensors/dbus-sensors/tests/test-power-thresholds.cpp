// SPDX-License-Identifier: Apache-2.0
#include "PowerThresholds.hpp"

#include <sys/stat.h>

#include <iostream>
#include <limits>

namespace fs = std::filesystem;
using power_thresholds::Limits;
using power_thresholds::Store;
static unsigned checks = 0;

static void require(bool condition, const char* message)
{
    ++checks;
    if (!condition)
    {
        throw std::runtime_error(message);
    }
}

template <typename F>
static void rejected(F&& callback, const char* message)
{
    bool failed = false;
    try
    {
        callback();
    }
    catch (const std::exception&)
    {
        failed = true;
    }
    require(failed, message);
}

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "Usage: test-power-thresholds EMPTY_TEST_DIRECTORY\n";
        return 2;
    }
    const fs::path root(argv[1]);
    fs::create_directories(root);
    require(fs::is_empty(root), "Test directory must be empty");
    Store store(root / "limits", "PSU2_Input_Power", "/inventory/PSU2/pmbus",
                "pin", 0, 3000);
    require(!store.load(), "Defaults must be used without a saved override");
    require(power_thresholds::valid({1000, 1200}, 0, 3000), "Defaults valid");
    require(power_thresholds::valid({0, 1200}, 0, 3000), "Zero warning valid");
    require(power_thresholds::valid({3000, 3000}, 0, 3000), "Boundary valid");
    require(!power_thresholds::valid({0, 0}, 0, 3000), "Zero critical invalid");
    require(!power_thresholds::valid({5, 10}, 6, 3000), "Respect sensor minimum");
    require(!power_thresholds::valid({1, 2}, 0, NAN), "Invalid range rejected");
    store.save({175.25, 210.75});
    auto saved = store.load();
    require(saved && saved->warning == 175.25 && saved->critical == 210.75,
            "Fractional watts survive save/load");
    Store restarted(root / "limits", "PSU2_Input_Power", "/inventory/PSU2/pmbus",
                    "pin", 0, 3000);
    require(restarted.load()->critical == 210.75, "Recreation restores limits");
    struct stat status{};
    require(stat((root / "limits/PSU2_Input_Power.json").c_str(), &status) == 0 &&
                (status.st_mode & 0777) == 0600,
            "Saved configuration is private");
    const Limits bad[] = {{-1, 100}, {200, 100}, {100, 3001},
                          {NAN, 100}, {100, NAN}, {INFINITY, 100},
                          {100, INFINITY}, {0, 0}};
    for (const auto& limits : bad)
    {
        rejected([&] { store.save(limits); }, "Invalid pair must fail");
        require(store.load()->warning == 175.25 &&
                    store.load()->critical == 210.75,
                "Rejected edit cannot partially replace the saved pair");
    }
    store.save({1250, 1450});
    require(store.load()->warning == 1250 && store.load()->critical == 1450,
            "A whole pair may move above the old critical threshold");
    Store other(root / "limits", "PSU1_Input_Power", "/inventory/PSU1/pmbus",
                "pin", 0, 3000);
    other.save({540, 600});
    require(store.load()->warning == 1250 && other.load()->warning == 540,
            "Each sensor has independent settings");
    Store replaced(root / "limits", "PSU2_Input_Power", "/inventory/NEW_PSU2",
                   "pin", 0, 3000);
    rejected([&] { replaced.load(); }, "Do not reuse another PSU model's limits");
    Store wrongLabel(root / "limits", "PSU2_Input_Power", "/inventory/PSU2/pmbus",
                     "pout1", 0, 3000);
    rejected([&] { wrongLabel.load(); }, "Do not reuse another rail's limits");
    rejected([&] { Store invalid(root, "../escape", "/config", "pin", 0, 3000); },
             "Sensor name cannot escape storage directory");
    // Rename failure must retain the previous configuration and clean temp files.
    fs::create_directory(root / "limits/Blocked.json");
    Store blocked(root / "limits", "Blocked", "/config", "pin", 0, 3000);
    const auto before = std::distance(fs::directory_iterator(root / "limits"),
                                      fs::directory_iterator{});
    rejected([&] { blocked.save({50, 60}); }, "Storage failure is reported");
    require(std::distance(fs::directory_iterator(root / "limits"),
                           fs::directory_iterator{}) == before,
            "Failed save leaves no partial files");
    require(store.load()->critical == 1450,
            "Failed save leaves other sensors untouched");
    std::ofstream corrupt(root / "limits/Broken.json");
    corrupt << "not JSON";
    corrupt.close();
    Store broken(root / "limits", "Broken", "/config", "pin", 0, 3000);
    rejected([&] { broken.load(); }, "Corrupt configuration is not a zero limit");
    std::cout << "PASS: " << checks << " power threshold storage checks\n";
}
