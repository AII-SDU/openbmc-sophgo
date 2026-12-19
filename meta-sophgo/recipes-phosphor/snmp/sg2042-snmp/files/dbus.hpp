// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 DongShan SG2042 contributors
#pragma once
#include "platform.hpp"
#include <systemd/sd-bus.h>

namespace sg2042
{
struct Event
{
    std::string path, property, value;
};

class SystemBus : public Bus
{
  public:
    SystemBus();
    ~SystemBus() override;
    SystemBus(const SystemBus&) = delete;
    SystemBus& operator=(const SystemBus&) = delete;
    Tree tree(const std::string& root, const std::vector<std::string>& interfaces) override;
    Properties get(const std::string& path, const std::string& interface) override;
    void set(const std::string& path, const std::string& interface,
             const std::string& property, const Value& value) override;
    std::vector<Event> events();

  private:
    sd_bus* bus = nullptr;
    std::vector<Event> pending;
    std::string owner(const std::string& path, const std::string& interface);
    static int changed(sd_bus_message* message, void* userdata, sd_bus_error*);
};
} // namespace sg2042
