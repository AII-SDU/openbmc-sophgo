// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "DongshanSecurity.hpp"

#include <arpa/inet.h>

#include <cerrno>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>

// Only fixed Net-SNMP directives are generated. No shell, command line secrets,
// arbitrary filenames, or untrusted Net-SNMP configuration fragments.
namespace dongshan::snmp
{
using security::Json;
namespace fs = std::filesystem;
inline constexpr const char* directory = "/etc/snmp/sg2042.d";
inline constexpr const char* filename = "web-traps.conf";
inline constexpr std::size_t maxDestinations = 8;
inline constexpr std::string_view prefix =
    "# DongShan Web SNMP Trap configuration; root-only credentials.\n# State: ";

class Conflict : public std::runtime_error
{
  public:
    Conflict() : std::runtime_error("Configuration changed; reload before saving") {}
};

class UserConflict : public std::runtime_error
{
  public:
    UserConflict() : std::runtime_error("Use a dedicated Trap username, not an existing query or CLI notification user") {}
};

inline Json initialState()
{
    return {{"Version", 1}, {"Revision", "0"}, {"Destinations", Json::array()}};
}

inline void fields(const Json& value, const std::set<std::string>& allowed)
{
    if (!value.is_object()) { throw std::invalid_argument("Expected an object"); }
    for (auto it = value.begin(); it != value.end(); ++it)
    {
        if (!allowed.contains(it.key())) { throw std::invalid_argument("Unsupported property"); }
    }
}

inline std::string text(const Json& value, const char* key)
{
    const auto it = value.find(key);
    if (it == value.end() || !it->is_string())
    { throw std::invalid_argument("Missing or invalid string property"); }
    return it->get<std::string>();
}

inline bool safeSecret(std::string_view value)
{
    constexpr std::string_view allowed =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%&*_=+:,./?-";
    return value.size() >= 12 && value.size() <= 64 &&
        value.find_first_not_of(allowed) == std::string_view::npos;
}

inline std::string address(const std::string& value)
{
    if (value.empty() || value.size() >= INET6_ADDRSTRLEN || value.find('\0') != std::string::npos)
    { throw std::invalid_argument("Invalid receiver address"); }
    in_addr v4{};
    in6_addr v6{};
    std::array<char, INET6_ADDRSTRLEN> buffer{};
    if (inet_pton(AF_INET, value.c_str(), &v4) == 1)
    {
        const auto host = ntohl(v4.s_addr);
        if ((host & 0xff000000U) == 0 || (host & 0xe0000000U) == 0xe0000000U)
        { throw std::invalid_argument("Use a unicast receiver address"); }
        if (inet_ntop(AF_INET, &v4, buffer.data(), static_cast<socklen_t>(buffer.size())) == nullptr)
        { throw std::runtime_error("Address conversion failed"); }
        return buffer.data();
    }
    if (inet_pton(AF_INET6, value.c_str(), &v6) == 1)
    {
        // IPv4-mapped and link-local addresses need additional routing/scope
        // semantics. Use a real IPv4 or a global/ULA IPv6 address instead.
        if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_MULTICAST(&v6) ||
            IN6_IS_ADDR_V4MAPPED(&v6) || IN6_IS_ADDR_LINKLOCAL(&v6))
        { throw std::invalid_argument("Use a unicast receiver address without a scope"); }
        if (inet_ntop(AF_INET6, &v6, buffer.data(), static_cast<socklen_t>(buffer.size())) == nullptr)
        { throw std::runtime_error("Address conversion failed"); }
        return buffer.data();
    }
    throw std::invalid_argument("Receiver must be an IPv4 or IPv6 literal");
}

inline std::string credential(const Json& input, const Json& previous, const char* key)
{
    const auto it = input.find(key);
    if (it != input.end() && !it->is_string())
    { throw std::invalid_argument("Invalid credential type"); }
    const std::string supplied = it == input.end() ? "" : it->get<std::string>();
    const std::string result = supplied.empty() ? text(previous, key) : supplied;
    if (!safeSecret(result)) { throw std::invalid_argument("Invalid credential format"); }
    return result;
}

inline Json merge(const Json& request, const Json& previous)
{
    fields(request, {"Revision", "Destinations", "AllowInsecure"});
    if (text(request, "Revision") != text(previous, "Revision")) { throw Conflict(); }
    const auto list = request.find("Destinations");
    if (list == request.end() || !list->is_array() || list->size() > maxDestinations)
    { throw std::invalid_argument("At most eight destinations are supported"); }
    bool insecure = false;
    if (request.contains("AllowInsecure"))
    {
        if (!request["AllowInsecure"].is_boolean()) { throw std::invalid_argument("Invalid consent"); }
        insecure = request["AllowInsecure"].get<bool>();
    }
    Json result = {{"Version", 1}, {"Revision", security::hexEncode(security::randomBytes(16))},
                   {"Destinations", Json::array()}};
    std::set<std::string> identifiers;
    std::set<std::string> endpoints;
    std::map<std::string, std::pair<std::string, std::string>> users;
    for (const auto& item : *list)
    {
        fields(item, {"Id", "Address", "Port", "Version", "Enabled", "UserName",
                      "AuthenticationPassword", "PrivacyPassword", "Community"});
        Json old = Json::object();
        std::string id;
        if (item.contains("Id"))
        {
            id = text(item, "Id");
            for (const auto& entry : previous["Destinations"])
            { if (entry["Id"] == id) { old = entry; break; } }
            if (old.empty()) { throw std::invalid_argument("Unknown destination ID"); }
        }
        else { id = security::hexEncode(security::randomBytes(8)); }
        if (!identifiers.insert(id).second) { throw std::invalid_argument("Duplicate destination ID"); }
        const auto port = item.find("Port");
        const auto enabled = item.find("Enabled");
        if (port == item.end() || !port->is_number_integer() || *port < 1 || *port > 65535 ||
            enabled == item.end() || !enabled->is_boolean())
        { throw std::invalid_argument("Invalid port or enabled state"); }
        const std::string host = address(text(item, "Address"));
        if (!endpoints.insert(host + "/" + port->dump()).second)
        { throw std::invalid_argument("Duplicate receiver endpoint"); }
        const std::string version = text(item, "Version");
        Json entry{{"Id", id}, {"Address", host}, {"Port", *port},
                   {"Version", version}, {"Enabled", *enabled}};
        if (version == "v3")
        {
            if (item.contains("Community")) { throw std::invalid_argument("Unexpected community"); }
            const std::string user = text(item, "UserName");
            if (!security::validUser(user) ||
                !((user[0] >= 'a' && user[0] <= 'z') || (user[0] >= 'A' && user[0] <= 'Z')))
            { throw std::invalid_argument("Invalid SNMPv3 username"); }
            if (!old.contains("Version") || old["Version"] != "v3" || old["UserName"] != user)
            { old = Json::object(); }
            entry["UserName"] = user;
            entry["AuthenticationPassword"] = credential(item, old, "AuthenticationPassword");
            entry["PrivacyPassword"] = credential(item, old, "PrivacyPassword");
            if (entry["AuthenticationPassword"] == entry["PrivacyPassword"])
            { throw std::invalid_argument("Use distinct authentication and privacy passwords"); }
            const std::pair<std::string, std::string> keys{
                text(entry, "AuthenticationPassword"), text(entry, "PrivacyPassword")};
            const auto [existing, inserted] = users.emplace(user, keys);
            if (!inserted && existing->second != keys)
            { throw std::invalid_argument("One SNMPv3 username cannot have different keys on the same BMC"); }
        }
        else if (version == "v2c")
        {
            if (item.contains("UserName") || item.contains("AuthenticationPassword") || item.contains("PrivacyPassword"))
            { throw std::invalid_argument("Unexpected SNMPv3 properties"); }
            if (enabled->get<bool>() && !insecure)
            { throw std::invalid_argument("Explicit plaintext-protocol consent is required"); }
            if (!old.contains("Version") || old["Version"] != "v2c") { old = Json::object(); }
            entry["Community"] = credential(item, old, "Community");
        }
        else { throw std::invalid_argument("Only SNMPv3 authPriv and explicit v2c are supported"); }
        result["Destinations"].push_back(std::move(entry));
    }
    return result;
}

// USM keys are indexed by authoritative engineID and username, not by remote
// receiver. Never let notification provisioning replace an inbound account's
// credentials, or compete with separately managed CLI notification sessions.
inline void ensureDedicatedUsers(const Json& state, const fs::path& parent = directory)
{
    std::set<std::string> users;
    for (const auto& entry : state["Destinations"])
    { if (entry["Version"] == "v3") { users.insert(text(entry, "UserName")); } }
    if (users.empty() || !fs::exists(parent)) { return; }
    for (const auto& file : fs::directory_iterator(parent))
    {
        if (file.path().filename() == filename || file.path().extension() != ".conf") { continue; }
        std::istringstream lines(security::readFile(file.path(), 64 * 1024));
        std::string line;
        while (std::getline(lines, line))
        {
            std::istringstream tokens(line);
            std::string directive, name, ignored;
            tokens >> directive;
            if (directive == "group")
            {
                std::string model;
                tokens >> ignored >> model >> name;
                if (model != "usm") { continue; }
            }
            else if (directive == "rouser" || directive == "rwuser" || directive == "createUser")
            {
                tokens >> name;
                if (name == "-e" || name == "-s") { tokens >> ignored >> name; }
            }
            else if (directive == "trapsess")
            {
                while (tokens >> ignored)
                { if (ignored == "-u") { tokens >> name; break; } }
            }
            if (name.size() >= 2 && name.front() == '"' && name.back() == '"')
            { name = name.substr(1, name.size() - 2); }
            if (users.contains(name)) { throw UserConflict(); }
        }
    }
}

inline std::string render(const Json& state)
{
    std::string out(prefix);
    out += state.dump() + "\n";
    std::set<std::string> users;
    for (const auto& entry : state["Destinations"])
    {
        if (!entry["Enabled"].get<bool>()) { continue; }
        const std::string host = text(entry, "Address");
        const std::string peer = host.find(':') == std::string::npos ?
            "udp:" + host : "udp6:[" + host + "]";
        if (entry["Version"] == "v3")
        {
            const std::string user = text(entry, "UserName");
            if (users.insert(user).second)
            {
                // Net-SNMP learns the authoritative engineID after creating
                // a trapsess. Without a local USM user, a distinct notification
                // username produces "USM unknown security name" instead of a
                // Trap. No group/access/rouser is granted to this outbound user.
                out += "createUser " + user + " SHA-256 \"" +
                    text(entry, "AuthenticationPassword") + "\" AES \"" +
                    text(entry, "PrivacyPassword") + "\"\n";
            }
            out += "trapsess -v 3 -l authPriv -u " + text(entry, "UserName") +
                " -a SHA-256 -A \"" + text(entry, "AuthenticationPassword") +
                "\" -x AES -X \"" + text(entry, "PrivacyPassword") + "\" ";
        }
        else { out += "trapsess -v 2c -c \"" + text(entry, "Community") + "\" "; }
        out += peer + ":" + entry["Port"].dump() + "\n";
    }
    return out;
}

inline Json load(const fs::path& parent = directory)
{
    const fs::path path = parent / filename;
    struct stat info{};
    if (lstat(path.c_str(), &info) != 0)
    {
        if (errno == ENOENT) { return initialState(); }
        throw std::runtime_error("Cannot access Trap configuration");
    }
    if (!S_ISREG(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & 0077) != 0)
    { throw std::runtime_error("Unsafe Trap configuration"); }
    const std::string content = security::readFile(path, 32 * 1024);
    if (!content.starts_with(prefix)) { throw std::runtime_error("Invalid configuration header"); }
    const auto end = content.find('\n', prefix.size());
    if (end == std::string::npos) { throw std::runtime_error("Invalid configuration state"); }
    Json state = Json::parse(content.substr(prefix.size(), end - prefix.size()), nullptr, false);
    fields(state, {"Version", "Revision", "Destinations"});
    if (!state.contains("Version") || state["Version"] != 1 ||
        !state.contains("Destinations") || !state["Destinations"].is_array() ||
        state["Destinations"].size() > maxDestinations ||
        text(state, "Revision").empty() || text(state, "Revision").size() > 32)
    { throw std::runtime_error("Invalid configuration state"); }
    for (const auto& entry : state["Destinations"])
    {
        if (!entry.is_object() || !entry.contains("Id") || !entry["Id"].is_string())
        { throw std::runtime_error("Invalid destination state"); }
        const std::string id = entry["Id"].get<std::string>();
        if (id.size() != 16 || id.find_first_not_of("0123456789abcdef") != std::string::npos)
        { throw std::runtime_error("Invalid destination ID"); }
    }
    // Re-validate credentials, IP/port, duplicates and every field before use.
    Json input{{"Revision", state["Revision"]}, {"Destinations", state["Destinations"]}, {"AllowInsecure", true}};
    const Json validated = merge(input, state);
    if (validated["Destinations"] != state["Destinations"] || render(state) != content)
    { throw std::runtime_error("Configuration state/directives do not match"); }
    return state;
}

inline void save(const Json& state, const fs::path& parent = directory)
{
    security::atomicWrite(parent / filename, render(state));
}

inline Json publicState(const Json& state)
{
    Json out{{"Revision", state["Revision"]}, {"Destinations", Json::array()},
             {"MaxDestinations", maxDestinations}, {"SupportedVersions", {"v3", "v2c"}}};
    for (const auto& entry : state["Destinations"])
    {
        Json item{{"Id", entry["Id"]}, {"Address", entry["Address"]},
                  {"Port", entry["Port"]}, {"Version", entry["Version"]},
                  {"Enabled", entry["Enabled"]}};
        if (entry["Version"] == "v3")
        {
            item["UserName"] = entry["UserName"];
            item["AuthenticationProtocol"] = "SHA-256";
            item["PrivacyProtocol"] = "AES";
            item["AuthenticationConfigured"] = true;
            item["PrivacyConfigured"] = true;
        }
        else { item["CommunityConfigured"] = true; }
        out["Destinations"].push_back(std::move(item));
    }
    return out;
}
} // namespace dongshan::snmp
