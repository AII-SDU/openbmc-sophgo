// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// Platform policy/crypto code deliberately independent of HTTP and D-Bus so it
// can be tested without a BMC, accounts, network access, or power operations.
namespace dongshan::security
{
using Json = nlohmann::json;
namespace fs = std::filesystem;
inline constexpr const char* permissionDirectory =
    "/var/lib/bmcweb/security-permissions";
inline constexpr const char* auditDirectory = "/var/lib/dongshan-audit";
inline constexpr std::size_t backupLimit = 512 * 1024;
inline constexpr int backupIterations = 210000;
inline constexpr std::array<std::string_view, 5> privilegeNames{
    "Login", "ConfigureSelf", "ConfigureComponents", "ConfigureManager",
    "ConfigureUsers"};

class Fd
{
  public:
    explicit Fd(int valueIn) : value(valueIn) {}
    ~Fd() { if (value >= 0) { close(value); } }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const { return value; }
  private:
    int value;
};

inline std::string utcNow()
{
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&now, &utc);
    std::array<char, 32> text{};
    std::strftime(text.data(), text.size(), "%FT%TZ", &utc);
    return text.data();
}

inline bool validUser(std::string_view name)
{
    return !name.empty() && name.size() <= 32 &&
        std::all_of(name.begin(), name.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-';
        });
}

inline void privateDirectory(const fs::path& path)
{
    fs::create_directories(path);
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || chmod(path.c_str(), 0700) != 0)
    {
        throw std::runtime_error("Unsafe security state directory");
    }
}

inline std::string readFile(const fs::path& path, std::size_t limit)
{
    Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    struct stat st{};
    if (fd.get() < 0 || fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) > limit)
    {
        throw std::runtime_error("Unsafe, missing or oversized file");
    }
    std::string out;
    std::array<char, 4096> buffer{};
    for (;;)
    {
        const ssize_t count = read(fd.get(), buffer.data(), buffer.size());
        if (count < 0) { throw std::runtime_error("Read failed"); }
        if (count == 0) { break; }
        out.append(buffer.data(), static_cast<std::size_t>(count));
        if (out.size() > limit) { throw std::runtime_error("File grew beyond limit"); }
    }
    return out;
}

inline void writeAll(int fd, std::string_view data)
{
    while (!data.empty())
    {
        const ssize_t count = write(fd, data.data(), data.size());
        if (count <= 0) { throw std::runtime_error("Write failed"); }
        data.remove_prefix(static_cast<std::size_t>(count));
    }
}

inline void atomicWrite(const fs::path& path, const std::string& data)
{
    privateDirectory(path.parent_path());
    std::string temporary = path.string() + ".XXXXXX";
    Fd fd(mkstemp(temporary.data()));
    if (fd.get() < 0) { throw std::runtime_error("Create failed"); }
    try
    {
        if (fchmod(fd.get(), 0600) != 0) { throw std::runtime_error("chmod failed"); }
        writeAll(fd.get(), data);
        if (fsync(fd.get()) != 0 || rename(temporary.c_str(), path.c_str()) != 0)
        { throw std::runtime_error("Commit failed"); }
        Fd parent(open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (parent.get() < 0 || fsync(parent.get()) != 0)
        { throw std::runtime_error("Directory sync failed"); }
    }
    catch (...)
    {
        unlink(temporary.c_str());
        throw;
    }
}

inline std::set<std::string> parsePrivileges(const Json& value)
{
    if (!value.is_array() || value.size() > privilegeNames.size())
    { throw std::invalid_argument("Expected unique privilege array"); }
    std::set<std::string> out;
    for (const auto& entry : value)
    {
        if (!entry.is_string()) { throw std::invalid_argument("Invalid privilege type"); }
        const std::string name = entry.get<std::string>();
        if (std::find(privilegeNames.begin(), privilegeNames.end(), name) == privilegeNames.end() ||
            !out.insert(name).second)
        { throw std::invalid_argument("Unknown or duplicate privilege"); }
    }
    return out;
}

inline std::optional<std::set<std::string>> loadPermissions(
    const std::string& user, const fs::path& directory = permissionDirectory)
{
    // Masks are local-account-only. Directory-service identities such as
    // user@example.com must retain their normal upstream authentication.
    // They cannot map to a policy filename or be customized by this API.
    if (!validUser(user)) { return std::nullopt; }
    const fs::path path = directory / (user + ".json");
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0)
    {
        if (errno == ENOENT) { return std::nullopt; }
        throw std::runtime_error("Permission state inaccessible");
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0)
    { throw std::runtime_error("Unsafe permission state"); }
    const Json value = Json::parse(readFile(path, 4096), nullptr, false);
    // bmcweb builds with JSON_NOEXCEPTION. Never use throwing parse/at/value
    // on untrusted data: those abort instead of reaching a catch handler.
    if (!value.is_object() || !value.contains("Version") || value["Version"] != 1 ||
        !value.contains("UserName") || value["UserName"] != user ||
        !value.contains("AllowedPrivileges"))
    { throw std::runtime_error("Invalid permission state"); }
    return parsePrivileges(value["AllowedPrivileges"]);
}

inline void savePermissions(const std::string& user, const Json& privileges,
                            const fs::path& directory = permissionDirectory)
{
    if (!validUser(user)) { throw std::invalid_argument("Invalid username"); }
    const auto parsed = parsePrivileges(privileges);
    const Json value{{"Version", 1}, {"UserName", user}, {"AllowedPrivileges", parsed}};
    atomicWrite(directory / (user + ".json"), value.dump());
}

inline bool isReadOnlyMethod(std::string_view method)
{
    return method == "GET" || method == "HEAD" || method == "OPTIONS";
}

// Compare parsed/canonical route paths, never query strings or substrings.
inline bool under(std::string_view path, std::string_view root)
{
    return path == root || (path.starts_with(root) && path.size() > root.size() &&
                            path[root.size()] == '/');
}

inline bool requiresReauthentication(std::string_view method, std::string_view path)
{
    if (isReadOnlyMethod(method)) { return false; }
    if (path == "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate" ||
        path == "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate/")
    { return false; }
    return under(path, "/redfish/v1/AccountService") ||
        under(path, "/redfish/v1/CertificateService") ||
        under(path, "/redfish/v1/UpdateService") ||
        under(path, "/redfish/v1/Managers") ||
        under(path, "/upload") || under(path, "/xyz") || under(path, "/org");
}

inline std::string hexEncode(std::string_view data)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const char raw : data)
    {
        const auto c = static_cast<unsigned char>(raw);
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

inline std::string hexDecode(const std::string& value, std::size_t maxBytes)
{
    if (value.size() % 2 != 0 || value.size() / 2 > maxBytes)
    { throw std::invalid_argument("Invalid encoded length"); }
    const auto nibble = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') { return static_cast<unsigned char>(c - '0'); }
        if (c >= 'a' && c <= 'f') { return static_cast<unsigned char>(c - 'a' + 10); }
        throw std::invalid_argument("Invalid encoding");
    };
    std::string out(value.size() / 2, '\0');
    for (std::size_t i = 0; i < out.size(); ++i)
    { out[i] = static_cast<char>((nibble(value[i * 2]) << 4) | nibble(value[i * 2 + 1])); }
    return out;
}

struct SecretKey
{
    std::array<unsigned char, 32> bytes{};
    ~SecretKey() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

inline void deriveKey(const std::string& password, const std::string& salt, SecretKey& key)
{
    if (password.size() < 12 || password.size() > 128 || salt.size() != 16)
    { throw std::invalid_argument("Use a 12-128 character backup passphrase"); }
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
        reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
        backupIterations, EVP_sha256(), static_cast<int>(key.bytes.size()), key.bytes.data()) != 1)
    { throw std::runtime_error("KDF failed"); }
}

inline std::string randomBytes(std::size_t count)
{
    std::string out(count, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(count)) != 1)
    { throw std::runtime_error("Random generator failed"); }
    return out;
}

inline Json encryptBackup(const Json& configuration, const std::string& password)
{
    std::string plain = configuration.dump();
    if (plain.size() > backupLimit) { throw std::invalid_argument("Backup too large"); }
    const std::string salt = randomBytes(16);
    const std::string nonce = randomBytes(12);
    SecretKey key;
    deriveKey(password, salt, key);
    const std::string aad = "DongShan-Configuration-v1";
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::string cipher(plain.size() + 16, '\0');
    std::string tag(16, '\0');
    int length = 0;
    int finalLength = 0;
    const auto* iv = reinterpret_cast<const unsigned char*>(nonce.data());
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.bytes.data(), iv) != 1 ||
        EVP_EncryptUpdate(ctx.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) != 1 ||
        EVP_EncryptUpdate(ctx.get(), reinterpret_cast<unsigned char*>(cipher.data()), &length,
            reinterpret_cast<const unsigned char*>(plain.data()), static_cast<int>(plain.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(cipher.data()) + length, &finalLength) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1)
    { throw std::runtime_error("Backup encryption failed"); }
    cipher.resize(static_cast<std::size_t>(length + finalLength));
    OPENSSL_cleanse(plain.data(), plain.size());
    return Json{{"Format", aad}, {"Cipher", "AES-256-GCM"},
        {"KDF", "PBKDF2-HMAC-SHA256"}, {"Iterations", backupIterations},
        {"Salt", hexEncode(salt)}, {"Nonce", hexEncode(nonce)},
        {"Tag", hexEncode(tag)}, {"Ciphertext", hexEncode(cipher)}};
}

inline Json decryptBackup(const Json& envelope, const std::string& password)
{
    if (!envelope.is_object() || envelope.size() != 8)
    { throw std::invalid_argument("Unsupported backup format"); }
    for (const auto* field : {"Format", "Cipher", "KDF", "Salt", "Nonce", "Tag", "Ciphertext"})
    {
        if (!envelope.contains(field) || !envelope[field].is_string())
        { throw std::invalid_argument("Invalid backup field"); }
    }
    if (!envelope.contains("Iterations") ||
        envelope["Format"] != "DongShan-Configuration-v1" ||
        envelope["Cipher"] != "AES-256-GCM" || envelope["KDF"] != "PBKDF2-HMAC-SHA256" ||
        envelope["Iterations"] != backupIterations)
    { throw std::invalid_argument("Unsupported backup format"); }
    const auto salt = hexDecode(envelope["Salt"].get<std::string>(), 16);
    const auto nonce = hexDecode(envelope["Nonce"].get<std::string>(), 12);
    auto tag = hexDecode(envelope["Tag"].get<std::string>(), 16);
    const auto cipher = hexDecode(envelope["Ciphertext"].get<std::string>(), backupLimit);
    if (nonce.size() != 12 || tag.size() != 16)
    { throw std::invalid_argument("Invalid nonce/tag"); }
    SecretKey key;
    deriveKey(password, salt, key);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    const std::string aad = "DongShan-Configuration-v1";
    std::string plain(cipher.size() + 16, '\0');
    int length = 0;
    int finalLength = 0;
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.bytes.data(),
            reinterpret_cast<const unsigned char*>(nonce.data())) != 1 ||
        EVP_DecryptUpdate(ctx.get(), nullptr, &length,
            reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) != 1 ||
        EVP_DecryptUpdate(ctx.get(), reinterpret_cast<unsigned char*>(plain.data()), &length,
            reinterpret_cast<const unsigned char*>(cipher.data()), static_cast<int>(cipher.size())) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(plain.data()) + length, &finalLength) != 1)
    {
        OPENSSL_cleanse(plain.data(), plain.size());
        throw std::invalid_argument("Backup authentication failed");
    }
    plain.resize(static_cast<std::size_t>(length + finalLength));
    Json result = Json::parse(plain, nullptr, false);
    OPENSSL_cleanse(plain.data(), plain.size());
    if (result.is_discarded()) { throw std::invalid_argument("Invalid backup content"); }
    return result;
}

inline Json collectConfiguration(const fs::path& root = "/")
{
    // No passwd/shadow, password history, TLS/SSH private keys, session tokens,
    // SNMP USM keys or arbitrary client-selected filesystem paths are exported.
    constexpr std::array<std::string_view, 7> sources{
        "etc/hostname", "etc/timezone", "etc/systemd/network",
        "var/lib/phosphor-settings-manager", "var/lib/dbus-sensors/power-thresholds",
        "var/lib/bmcweb/security-permissions", "etc/snmp/sg2042.d"};
    Json files = Json::object();
    std::size_t total = 0;
    const auto add = [&](const fs::path& path) {
        if (fs::is_symlink(fs::symlink_status(path)))
        { throw std::runtime_error("Symlink in backup source"); }
        if (!fs::is_regular_file(path)) { return; }
        std::string content = readFile(path, 65536);
        total += content.size();
        if (total > backupLimit / 3 || files.size() >= 128)
        { throw std::runtime_error("Configuration exceeds backup limit"); }
        files[path.lexically_relative(root).generic_string()] = hexEncode(content);
        OPENSSL_cleanse(content.data(), content.size());
    };
    for (const auto source : sources)
    {
        const fs::path path = root / source;
        if (fs::is_symlink(fs::symlink_status(path)))
        { throw std::runtime_error("Symlink in backup source"); }
        if (!fs::exists(path)) { continue; }
        if (fs::is_directory(path))
        {
            for (const auto& item : fs::recursive_directory_iterator(path)) { add(item.path()); }
        }
        else { add(path); }
    }
    return Json{{"Version", 1}, {"Platform", "ast2600-sophgo"},
                {"Created", utcNow()}, {"Files", files}};
}

inline constexpr size_t auditCount = 256;
inline constexpr size_t auditBytes = 128 * 1024;
inline constexpr size_t auditFiles = 4;
inline fs::path auditPath(const fs::path& directory, size_t index)
{
    return directory / (index == 0 ? "audit.jsonl" :
                        "audit." + std::to_string(index) + ".jsonl");
}

inline void audit(const std::string& user, const std::string& ip,
                  const std::string& operation, unsigned status,
                  const fs::path& directory = auditDirectory)
{
    const Json entry{{"Id", hexEncode(randomBytes(16))}, {"Time", utcNow()}, {"UserName", user.substr(0, 64)},
        {"ClientIP", ip.substr(0, 64)}, {"Operation", operation.substr(0, 512)},
        {"Status", status}};
    const std::string line = entry.dump(-1, ' ', false, Json::error_handler_t::replace) + "\n";
    // Send to the platform journal even if persistent storage is full.
    syslog(LOG_AUTHPRIV | LOG_INFO, "DONGSHAN_AUDIT %s", line.c_str());
    privateDirectory(directory);
    Fd lock(open((directory / ".lock").c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (lock.get() < 0 || flock(lock.get(), LOCK_EX) != 0)
    { throw std::runtime_error("Audit lock failed"); }
    const fs::path active = auditPath(directory, 0);
    if (fs::exists(active))
    {
        bool full = fs::file_size(active) + line.size() > auditBytes;
        if (!full)
        {
            const auto previous = readFile(active, auditBytes);
            full = std::count(previous.begin(), previous.end(), '\n') >=
                       static_cast<std::ptrdiff_t>(auditCount) ||
                   (!previous.empty() && previous.back() != '\n');
        }
        if (full)
        {
            for (size_t i = auditFiles - 1; i > 0; --i)
            {
                const auto source = auditPath(directory, i - 1);
                if (fs::exists(source)) { fs::rename(source, auditPath(directory, i)); }
            }
        }
    }
    Fd fd(open(active.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (fd.get() < 0 || fchmod(fd.get(), 0600) != 0)
    { throw std::runtime_error("Audit open failed"); }
    writeAll(fd.get(), line);
    if (fsync(fd.get()) != 0) { throw std::runtime_error("Audit sync failed"); }
}

inline Json auditEntries(const fs::path& directory = auditDirectory)
{
    Json entries = Json::array();
    if (!fs::exists(directory)) { return entries; }
    privateDirectory(directory);
    Fd lock(open((directory / ".lock").c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (lock.get() < 0 || flock(lock.get(), LOCK_SH) != 0)
    { throw std::runtime_error("Audit read lock failed"); }
    for (size_t index = auditFiles; index > 0; --index)
    {
        const auto file = auditPath(directory, index - 1);
        if (!fs::exists(file)) { continue; }
        // Previous firmware used 1 MiB files without stable IDs.
        const auto text = readFile(file, 1024 * 1024 + 4096);
        size_t start = 0;
        while (start < text.size())
        {
            const auto end = text.find('\n', start);
            if (end == std::string::npos) { break; }
            Json item = Json::parse(text.substr(start, end - start), nullptr, false);
            start = end + 1;
            if (!item.is_object() || !item["Time"].is_string() ||
                !item["UserName"].is_string() || !item["ClientIP"].is_string() ||
                !item["Operation"].is_string() || !item["Status"].is_number_unsigned())
            { continue; }
            if (!item["Id"].is_string())
            {
                // Old routes may contain unfiltered path parameters.
                item["Operation"] = "Legacy operation (redacted)";
                item.erase("Id");
            }
            entries.push_back(std::move(item));
        }
    }
    return entries;
}
} // namespace dongshan::security
