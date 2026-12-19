// SPDX-License-Identifier: Apache-2.0
#include "DongshanSecurity.hpp"
#include <iostream>
#include <functional>

using namespace dongshan::security;
static unsigned passed = 0;
void check(bool condition, const std::string& name)
{
    if (!condition) { throw std::runtime_error("FAIL: " + name); }
    ++passed;
    std::cout << "PASS " << name << '\n';
}
void rejects(const std::function<void()>& operation, const std::string& name)
{
    bool rejected = false;
    try { operation(); } catch (const std::exception&) { rejected = true; }
    check(rejected, name);
}
int main()
{
    std::string pattern = "/tmp/dongshan-security-test-XXXXXX";
    if (!mkdtemp(pattern.data())) { return 1; }
    const fs::path temporary(pattern);
    try
    {
        check(validUser("operator_1"), "valid username");
        check(!validUser("../root"), "username traversal rejected");
        check(!validUser("a/b"), "username separator rejected");
        check(!validUser(""), "empty username rejected");
        check(parsePrivileges(Json::array({"Login", "ConfigureSelf"})).size() == 2, "privilege subset");
        check(parsePrivileges(Json::array()).empty(), "explicit no-access mask");
        rejects([] { parsePrivileges(Json::array({"SuperUser"})); }, "unknown privilege rejected");
        rejects([] { parsePrivileges(Json::array({"Login", "Login"})); }, "duplicate privilege rejected");
        rejects([] { parsePrivileges(Json::array({true})); }, "invalid privilege type rejected");
        rejects([] { parsePrivileges(Json::object()); }, "non-array privileges rejected");
        const fs::path masks = temporary / "masks";
        check(!loadPermissions("alice", masks), "absent mask preserves base role");
        check(!loadPermissions("alice@example.com", masks), "directory-service identities retain upstream permissions");
        check(!loadPermissions("../root", masks), "unsupported identity never maps to a policy path");
        savePermissions("alice", Json::array({"Login"}), masks);
        check(loadPermissions("alice", masks)->contains("Login"), "mask persist and reload");
        struct stat state{};
        stat((masks / "alice.json").c_str(), &state);
        check((state.st_mode & 0777) == 0600, "mask mode 0600");
        stat(masks.c_str(), &state);
        check((state.st_mode & 0777) == 0700, "mask directory mode 0700");
        savePermissions("alice", Json::array({"ConfigureSelf"}), masks);
        check(!loadPermissions("alice", masks)->contains("Login"), "mask replacement takes effect");
        atomicWrite(masks / "alice.json", "{broken");
        rejects([&] { loadPermissions("alice", masks); }, "corrupt mask fails closed");
        atomicWrite(masks / "alice.json", Json({{"Version", 1}, {"UserName", "other"}, {"AllowedPrivileges", Json::array()}}).dump());
        rejects([&] { loadPermissions("alice", masks); }, "mask identity checked");
        fs::remove(masks / "alice.json");
        fs::create_symlink(temporary / "absent", masks / "alice.json");
        rejects([&] { loadPermissions("alice", masks); }, "mask symlink fails closed");
        check(requiresReauthentication("PATCH", "/redfish/v1/AccountService/Accounts/alice"), "account changes need step-up");
        check(requiresReauthentication("POST", "/redfish/v1/Managers/bmc/Actions/Manager.ResetToDefaults"), "factory reset needs step-up");
        check(requiresReauthentication("POST", "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate"), "certificate change needs step-up");
        check(requiresReauthentication("POST", "/xyz/openbmc_project/user/action/CreateUser"), "legacy D-Bus write needs step-up");
        check(!requiresReauthentication("POST", "/redfish/v1/AccountService/Oem/DongShan/Security/Actions/Reauthenticate"), "step-up endpoint no recursion");
        check(!requiresReauthentication("GET", "/redfish/v1/AccountService"), "normal GET no step-up");
        check(!requiresReauthentication("POST", "/redfish/v1/SessionService/Sessions"), "login not blocked");
        check(!under("/redfish/v1/AccountServiceEvil", "/redfish/v1/AccountService"), "route boundary comparison");
        const Json configuration{{"Version", 1}, {"Platform", "ast2600-sophgo"}, {"Files", {{"etc/hostname", "bmctest"}}}};
        const std::string password = "Unique-backup-secret-1234";
        const Json envelope = encryptBackup(configuration, password);
        check(decryptBackup(envelope, password) == configuration, "encrypted backup round trip");
        check(envelope.dump().find("bmctest") == std::string::npos, "backup plaintext not exposed");
        check(envelope.dump().find(password) == std::string::npos, "backup password not exported");
        check(encryptBackup(configuration, password)["Nonce"] != envelope["Nonce"], "fresh nonce for every backup");
        rejects([&] { decryptBackup(envelope, "Incorrect-password-1234"); }, "wrong password rejected");
        rejects([&] { decryptBackup(Json::object(), password); }, "empty backup rejected without abort");
        rejects([&] { decryptBackup(Json::array(), password); }, "backup array rejected without abort");
        Json wrongType = envelope;
        wrongType["Salt"] = 7;
        rejects([&] { decryptBackup(wrongType, password); }, "wrong field type rejected without abort");
        rejects([&] { encryptBackup(configuration, "short"); }, "short backup password rejected");
        for (const std::string field : {"Salt", "Nonce", "Tag", "Ciphertext"})
        {
            Json altered = envelope;
            std::string data = altered[field].get<std::string>();
            data[0] = data[0] == '0' ? '1' : '0';
            altered[field] = data;
            rejects([&] { decryptBackup(altered, password); }, "tamper detected: " + field);
        }
        Json altered = envelope;
        altered["Iterations"] = 1;
        rejects([&] { decryptBackup(altered, password); }, "KDF downgrade rejected");
        altered = envelope;
        altered["Cipher"] = "AES-256-CBC";
        rejects([&] { decryptBackup(altered, password); }, "cipher downgrade rejected");
        altered = envelope;
        altered["Nonce"] = "ff";
        rejects([&] { decryptBackup(altered, password); }, "short nonce rejected");
        rejects([] { hexDecode("gg", 4); }, "invalid encoding rejected");
        rejects([] { hexDecode("0000", 1); }, "encoding size bounded");
        rejects([&] { encryptBackup(Json(std::string(backupLimit + 1, 'x')), password); }, "oversized backup rejected");
        const fs::path source = temporary / "source";
        atomicWrite(source / "etc/hostname", "bmctest");
        atomicWrite(source / "etc/shadow", "DO-NOT-EXPORT");
        auto collected = collectConfiguration(source);
        check(collected["Files"].contains("etc/hostname"), "allowlisted configuration collected");
        check(!collected["Files"].contains("etc/shadow"), "password database excluded");
        fs::create_symlink(source / "etc/shadow", source / "etc/timezone");
        rejects([&] { collectConfiguration(source); }, "backup source symlink rejected");
        const fs::path log = temporary / "audit";
        audit("alice", "192.0.2.10", "PATCH /redfish/v1/AccountService", 403, log);
        const Json entries = auditEntries(log);
        check(entries.size() == 1 && entries[0]["UserName"] == "alice", "audit username");
        check(entries[0]["ClientIP"] == "192.0.2.10", "audit real source IP field");
        check(entries[0]["Operation"] == "PATCH /redfish/v1/AccountService", "audit operation");
        check(entries[0]["Status"] == 403 && entries[0]["Time"].get<std::string>().ends_with("Z"), "audit status and UTC time");
        audit("alice\nINJECTED", "192.0.2.10", "POST /example", 200, log);
        check(auditEntries(log).size() == 2, "audit newline escaped, not forged record");
        stat((log / "audit.jsonl").c_str(), &state);
        check((state.st_mode & 0777) == 0600, "audit mode 0600");
        atomicWrite(log / "audit.jsonl", std::string(1024 * 1024, 'x'));
        audit("alice", "192.0.2.10", "POST /example", 200, log);
        check(fs::exists(log / "audit.1.jsonl") && auditEntries(log).size() == 1, "bounded audit rotation");
        fs::remove_all(temporary);
        std::cout << passed << " checks passed\n";
    }
    catch (const std::exception& e)
    {
        std::cerr << e.what() << '\n';
        fs::remove_all(temporary);
        return 1;
    }
}
