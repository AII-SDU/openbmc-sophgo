// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <fcntl.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace power_thresholds
{
constexpr const char* interface = "com.sophgo.Sensor.PowerThresholds";

struct Limits
{
    double warning;
    double critical;
};

inline bool valid(const Limits& limits, double minimum, double maximum)
{
    return std::isfinite(limits.warning) && std::isfinite(limits.critical) &&
           std::isfinite(minimum) && std::isfinite(maximum) &&
           limits.warning >= std::max(0.0, minimum) && limits.critical > 0 &&
           limits.warning <= limits.critical && limits.critical <= maximum;
}

// One atomic file per sensor: a failed write cannot change the live thresholds
// or leave half of a warning/critical pair on disk. Inventory identity prevents
// applying another PSU model's limits after replacement.
class Store
{
  public:
    Store(std::filesystem::path directory, const std::string& sensorName,
          std::string configuration, std::string label, double minimum,
          double maximum) :
        directory(std::move(directory)),
        file(this->directory / (sensorName + ".json")),
        configuration(std::move(configuration)), label(std::move(label)),
        minimum(minimum), maximum(maximum)
    {
        if (sensorName.empty() ||
            sensorName.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") !=
                std::string::npos)
        {
            throw std::invalid_argument("Invalid power sensor name");
        }
    }

    std::optional<Limits> load() const
    {
        if (!std::filesystem::exists(file))
        {
            return std::nullopt;
        }
        std::ifstream input(file);
        auto data = nlohmann::json::parse(input);
        if (data.at("Version") != 1 ||
            data.at("Configuration") != configuration ||
            data.at("Label") != label)
        {
            throw std::invalid_argument("Power threshold identity mismatch");
        }
        Limits limits{data.at("WarningHigh").get<double>(),
                      data.at("CriticalHigh").get<double>()};
        check(limits);
        return limits;
    }

    void check(const Limits& limits) const
    {
        if (!valid(limits, minimum, maximum))
        {
            throw std::invalid_argument("Require 0 <= warning <= critical <= "
                                        "sensor maximum, critical > 0");
        }
    }

    void save(const Limits& limits) const
    {
        check(limits);
        const std::string data =
            nlohmann::json{{"Version", 1},
                           {"Configuration", configuration},
                           {"Label", label},
                           {"WarningHigh", limits.warning},
                           {"CriticalHigh", limits.critical}}
                .dump(2) + "\n";
        std::filesystem::create_directories(directory);
        std::string temporary = file.string() + ".XXXXXX";
        std::vector<char> name(temporary.begin(), temporary.end());
        name.push_back('\0');
        int fd = mkstemp(name.data());
        if (fd < 0)
        {
            throw std::system_error(errno, std::generic_category(), "mkstemp");
        }
        try
        {
            size_t offset = 0;
            while (offset < data.size())
            {
                ssize_t count = write(fd, data.data() + offset,
                                      data.size() - offset);
                if (count < 0 && errno == EINTR)
                {
                    continue;
                }
                if (count <= 0)
                {
                    throw std::system_error(count == 0 ? EIO : errno,
                                            std::generic_category(), "write");
                }
                offset += static_cast<size_t>(count);
            }
            if (fsync(fd) < 0)
            {
                throw std::system_error(errno, std::generic_category(), "fsync");
            }
            int closeResult = close(fd);
            fd = -1;
            if (closeResult < 0)
            {
                throw std::system_error(errno, std::generic_category(), "close");
            }
            std::filesystem::rename(name.data(), file);
        }
        catch (...)
        {
            if (fd >= 0)
            {
                close(fd);
            }
            unlink(name.data());
            throw;
        }
        // Commit point is rename. Do not report failure after it: disk and
        // live state must agree even if directory fsync is unsupported.
        int directoryFd = open(directory.c_str(), O_RDONLY | O_DIRECTORY);
        if (directoryFd >= 0)
        {
            fsync(directoryFd);
            close(directoryFd);
        }
    }

  private:
    std::filesystem::path directory;
    std::filesystem::path file;
    std::string configuration;
    std::string label;
    double minimum;
    double maximum;
};
} // namespace power_thresholds
