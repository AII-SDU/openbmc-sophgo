#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-only protocol regression against a private D-Bus fixture, never a board.

Extract libsnmp-dev, libsystemd-dev, snmp and snmpd Debian packages to --tools.
Requires native C++ compiler and matching runtime libraries. Temporary files may
contain disposable test keys; the generated directory is root/user-only.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = "1.3.6.1.4.1.8072.9999.9999.2042"
BASE = Path(__file__).resolve().parent.parent
FILES = BASE / "files"
checks = 0


def expect(condition, message):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(message)
    print("PASS:", message, flush=True)


def run(command, env=None, ok=True):
    result = subprocess.run([str(item) for item in command], env=env,
                            capture_output=True, text=True, timeout=30)
    if ok and result.returncode:
        # Test passwords must never appear in error logs/argv.
        raise RuntimeError(f"{Path(command[0]).name} exited {result.returncode}: {result.stderr}")
    return result


def port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def index(path):
    value = 2166136261
    for byte in path.encode():
        value = ((value ^ byte) * 16777619) & 0xffffffff
    return (value & 0x7fffffff) or 1


def private_v3(packet):
    """Read only BER framing: require v3, authPriv flags and encrypted scoped PDU."""
    def field(data, offset=0):
        tag, size = data[offset], data[offset + 1]
        cursor = offset + 2
        if size & 0x80:
            count = size & 0x7f
            size = int.from_bytes(data[cursor:cursor + count], "big")
            cursor += count
        end = cursor + size
        if end > len(data):
            raise ValueError("Truncated BER")
        return tag, data[cursor:end], end
    try:
        _, body, _ = field(packet)
        _, version, cursor = field(body)
        _, header, cursor = field(body, cursor)
        _, _, hcursor = field(header)
        _, _, hcursor = field(header, hcursor)
        _, flags, _ = field(header, hcursor)
        _, _, cursor = field(body, cursor)  # USM security parameters
        pdu_tag, _, _ = field(body, cursor)
        return version == b"\x03" and bool(flags) and flags[0] & 3 == 3 and pdu_tag == 4
    except (IndexError, ValueError):
        return False


def verified_private_v3(packet, username, auth, privacy, event_path):
    """Independently check RFC 7860 SHA-256-192 and decrypt RFC 3826 AES-CFB."""
    def field(cursor):
        tag, size = packet[cursor], packet[cursor + 1]
        start = cursor + 2
        if size & 0x80:
            count = size & 0x7f
            if not count or count > 4:
                raise ValueError("Invalid BER length")
            size = int.from_bytes(packet[start:start + count], "big")
            start += count
        end = start + size
        if end > len(packet):
            raise ValueError("Truncated BER")
        return tag, start, end

    def localized(password, engine):
        encoded = password.encode()
        material = (encoded * (1048576 // len(encoded) + 1))[:1048576]
        key = hashlib.sha256(material).digest()
        return hashlib.sha256(key + engine + key).digest()

    try:
        if not private_v3(packet):
            return False
        _, body, _ = field(0)
        _, _, cursor = field(body)  # version
        _, _, cursor = field(cursor)  # message header
        _, security, cursor = field(cursor)
        pdu_tag, encrypted, encrypted_end = field(cursor)
        _, cursor, _ = field(security)  # USM sequence
        values = []
        for _ in range(6):
            _, start, cursor = field(cursor)
            values.append((start, cursor, packet[start:cursor]))
        engine, boots, stamp, user, mac, salt = [value[2] for value in values]
        if user != username.encode() or len(mac) != 24 or len(salt) != 8 or pdu_tag != 4:
            return False
        signed = bytearray(packet)
        signed[values[4][0]:values[4][1]] = bytes(len(mac))
        digest = hmac.new(localized(auth, engine), signed, hashlib.sha256).digest()[:24]
        if not hmac.compare_digest(digest, mac):
            return False
        iv = (int.from_bytes(boots, "big").to_bytes(4, "big") +
              int.from_bytes(stamp, "big").to_bytes(4, "big") + salt)
        decryptor = Cipher(algorithms.AES(localized(privacy, engine)[:16]), modes.CFB(iv)).decryptor()
        plain = decryptor.update(packet[encrypted:encrypted_end]) + decryptor.finalize()
        return event_path.encode() in plain and b"CriticalAlarmHigh" in plain
    except (IndexError, ValueError, OverflowError):
        return False


def wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise TimeoutError("Test service/readiness timeout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", required=True, type=Path)
    parser.add_argument("--web-trap-renderer", type=Path,
                        help="Exercise the production Web Trap configuration renderer (stdin fixture only)")
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="sg2042-snmp-integration-"))
    os.chmod(work, 0o700)
    print("Test artifacts (including disposable credentials, mode 0700):", work)
    processes = []
    logs = []
    env = os.environ.copy()
    native_libraries = args.tools / "usr/lib/x86_64-linux-gnu"
    env["LD_LIBRARY_PATH"] = str(native_libraries) + ":" + str(args.tools / "lib/x86_64-linux-gnu") + ":" + env.get("LD_LIBRARY_PATH", "")
    env["MIBS"] = ""
    env["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=" + str(work / "bus")
    env["SNMP_PERSISTENT_DIR"] = str(work / "persistent")
    # An explicit SNMPCONFPATH suppresses Net-SNMP's automatic persistent path
    # search. The daemon must search its USM state directory, not a client profile.
    env["SNMPCONFPATH"] = str(work / "persistent")
    for folder in ("persistent", "client", "readonly", "unauth", "legacy"):
        (work / folder).mkdir(mode=0o700)
    include = args.tools / "usr/include"
    (work / "config.h").write_text(f'#define SG2042_SNMP_OID_ROOT "{ROOT}"\n'
                                  f'#define SG2042_SNMP_AGENTX_SOCKET "unix:{work}/agentx"\n')
    compile_base = ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I" + str(include), "-I" + str(FILES), "-L" + str(native_libraries)]
    run(compile_base + [BASE / "tests/mock-bmc.cpp", "-l:libsystemd.so.0", "-o", work / "mock-bmc"])
    run(compile_base + ["-I" + str(work), FILES / "agent.cpp", FILES / "platform.cpp", FILES / "dbus.cpp",
                       "-l:libnetsnmpagent.so.40", "-l:libnetsnmpmibs.so.40", "-l:libnetsnmp.so.40",
                       "-l:libsystemd.so.0", "-pthread", "-o", work / "agent"])
    auth = secrets.token_hex(16)
    privacy = secrets.token_hex(16)
    user = "sg2042test"
    trap_user = "sg2042receiver" if args.web_trap_renderer else user
    readonly = "sg2042readonly"
    legacy = secrets.token_hex(12)
    config = (FILES / "sg2042-snmpd.conf.in").read_text().replace("@ROOT_DOTTED@", ROOT)
    listen, trap_port, v3_port = port(), port(), port()
    config = config.replace("agentaddress udp:161,udp6:161", f"agentaddress udp:127.0.0.1:{listen}")
    config = config.replace("unix:/run/sg2042-snmp/agentx", "unix:" + str(work / "agentx"))
    config = config.replace("persistentDir /var/lib/net-snmp", "persistentDir " + str(work / "persistent"))
    config = config.replace("includeDir /etc/snmp/sg2042.d", "")
    config += (f'\ngroup sg2042test usm {user}\n'
               'access sg2042test "" usm priv exact sg2042Read sg2042Write none\n'
               f'group sg2042readonly usm {readonly}\n'
               'access sg2042readonly "" usm priv exact sg2042Read none none\n')
    base_config = config
    if args.web_trap_renderer:
        payload = {"Revision": "0", "AllowInsecure": True, "Destinations": [
            {"Address": "127.0.0.1", "Port": trap_port, "Version": "v2c", "Enabled": True,
             "Community": legacy},
            {"Address": "127.0.0.1", "Port": v3_port, "Version": "v3", "Enabled": True,
             "UserName": trap_user, "AuthenticationPassword": auth, "PrivacyPassword": privacy},
        ]}
        rendered = subprocess.run([str(args.web_trap_renderer), "--render"],
                                  input=json.dumps(payload), text=True, capture_output=True,
                                  timeout=30, env=env)
        if rendered.returncode:
            raise RuntimeError("Web Trap renderer rejected the synthetic fixture")
        config += "\n" + rendered.stdout
    else:
        config += (f'trap2sink 127.0.0.1:{trap_port} {legacy}\n'
                   f'trapsess -v 3 -l authPriv -u {user} -a SHA-256 -A "{auth}" '
                   f'-x AES -X "{privacy}" udp:127.0.0.1:{v3_port}\n')
    (work / "snmpd.conf").write_text(config)
    (work / "persistent/snmpd.conf").write_text(
        f'createUser {user} SHA-256 "{auth}" AES "{privacy}"\n'
        f'createUser {readonly} SHA-256 "{auth}" AES "{privacy}"\n')
    client = (f"defVersion 3\ndefSecurityName {user}\ndefSecurityLevel authPriv\n"
              f"defAuthType SHA-256\ndefAuthPassphrase {auth}\ndefPrivType AES\ndefPrivPassphrase {privacy}\n")
    (work / "client/snmp.conf").write_text(client)
    (work / "readonly/snmp.conf").write_text(client.replace(user, readonly))
    (work / "unauth/snmp.conf").write_text(f"defVersion 3\ndefSecurityName {user}\ndefSecurityLevel noAuthNoPriv\n")
    (work / "legacy/snmp.conf").write_text(f"defVersion 2c\ndefCommunity {legacy}\n")
    for file in work.rglob("*.conf"):
        os.chmod(file, 0o600)

    def start(command):
        logfile = open(work / ("process-" + str(len(processes)) + ".log"), "w")
        logs.append(logfile)
        process = subprocess.Popen([str(item) for item in command], env=env, stdout=logfile, stderr=subprocess.STDOUT)
        processes.append(process)
        return process

    daemon = args.tools / "usr/sbin/snmpd"
    peer = f"udp:127.0.0.1:{listen}"

    def snmp(tool, *arguments, config_dir="client", ok=True):
        client_env = env.copy()
        client_env["SNMPCONFPATH"] = str(work / config_dir)
        return run([args.tools / "usr/bin" / tool, "-t", "2", "-r", "0", "-On", peer, *arguments], client_env, ok)

    def get(oid, **kwargs):
        return snmp("snmpget", oid, **kwargs)

    def set_value(number, value, datatype="i", **kwargs):
        return snmp("snmpset", f"{ROOT}.1.{number}.0", datatype, str(value), **kwargs)

    def dbus_set(path, interface, property, signature, value):
        run(["busctl", "--address=" + env["DBUS_SYSTEM_BUS_ADDRESS"], "set-property",
             "xyz.openbmc_project.ObjectMapper", path, interface, property, signature, value], env)

    def dbus_get(path, interface, property):
        return run(["busctl", "--address=" + env["DBUS_SYSTEM_BUS_ADDRESS"], "get-property",
                    "xyz.openbmc_project.ObjectMapper", path, interface, property], env).stdout

    trap_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    trap_socket.bind(("127.0.0.1", trap_port))
    trap_socket.settimeout(0.1)
    v3_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    v3_socket.bind(("127.0.0.1", v3_port))
    v3_socket.settimeout(0.1)
    try:
        start(["dbus-daemon", "--session", "--nofork", "--address=" + env["DBUS_SYSTEM_BUS_ADDRESS"]])
        wait_for(lambda: (work / "bus").exists())
        mock = start([work / "mock-bmc"])
        wait_for(lambda: "READY" in (work / "process-1.log").read_text())
        master = start([daemon, "-f", "-Lo", "-I", "-smux", "-c", work / "snmpd.conf"])
        wait_for(lambda: (work / "agentx").exists())
        wait_for(lambda: "DongShan SG2042" in get("1.3.6.1.2.1.1.1.0", ok=False).stdout)
        provider = start([work / "agent"])
        try:
            wait_for(lambda: "SG2042-test-fixture" in get(ROOT + ".1.1.0", ok=False).stdout)
        except TimeoutError:
            sample = get(ROOT + ".1.1.0", ok=False)
            print("Readiness response:", sample.returncode, sample.stdout, sample.stderr, flush=True)
            raise
        expect(all(p.poll() is None for p in processes), "master, provider and private D-Bus fixture started")
        expect("SG2042-test-fixture" in get(ROOT + ".1.1.0").stdout, "SNMPv3 SHA-256/AES authPriv GET")
        expect("TEST-SERIAL-ONLY" in get(ROOT + ".1.2.0").stdout and
               "TEST-ASSET-ONLY" in get(ROOT + ".1.3.0").stdout, "actual fixture serial/asset tag, not hardcoded provider strings")
        table = snmp("snmpbulkwalk", ROOT + ".2").stdout
        for path, reading in (("current/PSU2_Input_Current", 1205),
                              ("current/PSU2_Output_Current", 19937),
                              ("voltage/PSU2_Input_Voltage", 222500),
                              ("temperature/CPU0", 49125),
                              ("power/PSU2_Input_Power", 188000),
                              ("fan_tach/Fan0", 4000000)):
            sensor_id = index("/xyz/openbmc_project/sensors/" + path)
            expect(f"{ROOT}.2.1.1.6.{sensor_id} = INTEGER: {reading}" in table,
                   path + " numeric value/precision via GETBULK")
        expect("PowerSupply" in snmp("snmpwalk", ROOT + ".3").stdout, "PSU inventory type published")
        expect(set_value(7, 3).returncode == 0 and
               ".Sources.Network" in dbus_get("/xyz/openbmc_project/control/host0/boot",
                    "xyz.openbmc_project.Control.Boot.Source", "BootSource"), "boot SET updates the real root D-Bus source")
        set_value(8, 2)
        expect("true" in dbus_get("/xyz/openbmc_project/control/host0/boot/one_time",
                "xyz.openbmc_project.Object.Enable", "Enabled"), "one-time boot policy SET")
        expect(set_value(7, 7, ok=False).returncode != 0 and
               ".Sources.Network" in dbus_get("/xyz/openbmc_project/control/host0/boot",
                    "xyz.openbmc_project.Control.Boot.Source", "BootSource"), "D-Bus failure reaches SNMP client and partial boot write rolls back")
        expect(set_value(7, 99, ok=False).returncode != 0, "invalid enum rejected")
        expect(set_value(7, "network", datatype="s", ok=False).returncode != 0, "wrong ASN.1 type rejected")
        expect(set_value(7, 2, config_dir="readonly", ok=False).returncode != 0, "read-only v3 account cannot SET")
        expect(get(ROOT + ".1.1.0", config_dir="unauth", ok=False).returncode != 0, "noAuthNoPriv denied")
        expect(snmp("snmpset", ROOT + ".1.7.0", "i", "2", ROOT + ".1.8.0", "i", "3", ok=False).returncode != 0,
               "multi-varbind SET rejected before any write")
        expect(".Sources.Network" in dbus_get("/xyz/openbmc_project/control/host0/boot",
                "xyz.openbmc_project.Control.Boot.Source", "BootSource"), "rejected multi-varbind SET did not alter boot source")
        set_value(6, 2)
        expect(".Transition.On" in dbus_get("/xyz/openbmc_project/state/chassis0",
                "xyz.openbmc_project.State.Chassis", "RequestedPowerTransition"), "power-on SET targets chassis transition (mock only)")
        set_value(6, 3)
        expect(".Transition.Off" in dbus_get("/xyz/openbmc_project/state/chassis0",
                "xyz.openbmc_project.State.Chassis", "RequestedPowerTransition"), "power-off SET targets chassis transition (mock only)")
        set_value(6, 4)
        expect(".Transition.Reboot" in dbus_get("/xyz/openbmc_project/state/host0",
                "xyz.openbmc_project.State.Host", "RequestedHostTransition"), "reboot SET targets host transition (mock only)")
        path = "/xyz/openbmc_project/sensors/current/PSU2_Input_Current"
        dbus_set(path, "xyz.openbmc_project.State.Decorator.Availability", "Available", "b", "false")
        time.sleep(2.1)
        expect("No Such Instance" in get(f"{ROOT}.2.1.1.6.{index(path)}").stdout,
               "unavailable sensor never returns stale or fake-zero data")
        dbus_set(path, "xyz.openbmc_project.State.Decorator.Availability", "Available", "b", "true")
        # Ignore coldStart/authFailure messages; require the platform enterprise
        # root and real event path/property in a newly received datagram.
        while True:
            try: trap_socket.recvfrom(65535)
            except socket.timeout: break
        while True:
            try: v3_socket.recvfrom(65535)
            except socket.timeout: break
        dbus_set(path, "xyz.openbmc_project.Sensor.Threshold.Critical", "CriticalAlarmHigh", "b", "true")
        packets = []
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try: packets.append(trap_socket.recvfrom(65535)[0])
            except socket.timeout: pass
            if any(path.encode() in p and b"CriticalAlarmHigh" in p and b"asserted" in p for p in packets): break
        expect(any(path.encode() in p and b"CriticalAlarmHigh" in p and b"asserted" in p for p in packets),
               "real D-Bus threshold signal reaches configured Trap receiver through AgentX")
        encrypted = []
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try: encrypted.append(v3_socket.recvfrom(65535)[0])
            except socket.timeout: pass
            if any(private_v3(p) for p in encrypted): break
        expect(any(private_v3(p) and path.encode() not in p for p in encrypted),
               "configured SNMPv3 Trap has authPriv flags and an encrypted scoped PDU")
        expect(any(private_v3(p) and trap_user.encode() in p for p in encrypted),
               "outgoing SNMPv3 Trap uses the configured receiver username")
        expect(any(verified_private_v3(p, trap_user, auth, privacy, path) for p in encrypted),
               "receiver verifies the configured SHA-256 key and decrypts the actual alarm with its AES key")
        if args.web_trap_renderer:
            notification_client = client.replace(user, trap_user)
            (work / "unauth/snmp.conf").write_text(notification_client)
            os.chmod(work / "unauth/snmp.conf", 0o600)
            expect(get(ROOT + ".1.1.0", config_dir="unauth", ok=False).returncode != 0,
                   "outbound notification credentials do not grant inbound SNMP query access")
        dbus_set("/xyz/openbmc_project/state/chassis0", "xyz.openbmc_project.State.Chassis",
                 "CurrentPowerState", "s", "xyz.openbmc_project.State.Chassis.PowerState.Off")
        power_packets = []
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try: power_packets.append(trap_socket.recvfrom(65535)[0])
            except socket.timeout: pass
            if any(b"CurrentPowerState" in p and b"PowerState.Off" in p for p in power_packets): break
        expect(any(b"CurrentPowerState" in p and b"PowerState.Off" in p for p in power_packets),
               "actual chassis-state change generates a power Trap")
        expect(set_value(6, 4, ok=False).returncode != 0, "reboot on a powered-off host reports a real SNMP error")
        expect(get(ROOT + ".1.1.0", config_dir="legacy", ok=False).returncode != 0,
               "v1/v2c community access is disabled by default")
        # Explicit compatibility enabling, only on this private loopback daemon.
        provider.terminate(); provider.wait(timeout=5)
        master.terminate(); master.wait(timeout=5)
        config += f"\nrocommunity {legacy} 127.0.0.1 -V sg2042Read\n"
        (work / "snmpd.conf").write_text(config)
        master = start([daemon, "-f", "-Lo", "-I", "-smux", "-c", work / "snmpd.conf"])
        # Match systemd's After=snmpd readiness ordering, not a stale socket inode.
        wait_for(lambda: "DongShan SG2042" in get("1.3.6.1.2.1.1.1.0", ok=False).stdout)
        provider = start([work / "agent"])
        wait_for(lambda: "SG2042-test-fixture" in get(ROOT + ".1.1.0", config_dir="legacy", ok=False).stdout)
        expect("SG2042-test-fixture" in get(ROOT + ".1.1.0", config_dir="legacy").stdout,
               "explicitly enabled restricted SNMPv2c GET")
        legacy_env = env.copy(); legacy_env["SNMPCONFPATH"] = str(work / "legacy")
        v1 = run([args.tools / "usr/bin/snmpget", "-v1", "-t", "0.4", "-r", "0", "-On", peer, ROOT + ".1.1.0"], legacy_env)
        expect("SG2042-test-fixture" in v1.stdout, "explicitly enabled SNMPv1 GET")
        expect(set_value(6, 3, config_dir="legacy", ok=False).returncode != 0, "legacy communities cannot power off host")
        expect("SG2042-test-fixture" in get(ROOT + ".1.1.0").stdout,
               "v3 credentials and engine state survive snmpd restart")
        expect(not re.search(r"^createUser\s", (work / "persistent/snmpd.conf").read_text(), re.MULTILINE),
               "snmpd consumed plaintext user passphrases into localized persistent keys")
        if args.web_trap_renderer:
            # Reapply a new credential pair to the same notification username.
            # Persistent USM state must not override the newly supplied keys.
            provider.terminate(); provider.wait(timeout=5)
            master.terminate(); master.wait(timeout=5)
            new_auth, new_privacy = secrets.token_hex(16), secrets.token_hex(16)
            payload["Destinations"][1]["AuthenticationPassword"] = new_auth
            payload["Destinations"][1]["PrivacyPassword"] = new_privacy
            rendered = subprocess.run([str(args.web_trap_renderer), "--render"],
                                      input=json.dumps(payload), text=True, capture_output=True,
                                      timeout=30, env=env)
            if rendered.returncode:
                raise RuntimeError("Web Trap renderer rejected credential rotation")
            config = base_config + "\n" + rendered.stdout
            (work / "snmpd.conf").write_text(config)
            master = start([daemon, "-f", "-Lo", "-I", "-smux", "-c", work / "snmpd.conf"])
            wait_for(lambda: "DongShan SG2042" in get("1.3.6.1.2.1.1.1.0", ok=False).stdout)
            provider = start([work / "agent"])
            wait_for(lambda: "SG2042-test-fixture" in get(ROOT + ".1.1.0", ok=False).stdout)
            while True:
                try: v3_socket.recvfrom(65535)
                except socket.timeout: break
            dbus_set(path, "xyz.openbmc_project.Sensor.Threshold.Critical", "CriticalAlarmHigh", "b", "false")
            updated_packets = []
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try: updated_packets.append(v3_socket.recvfrom(65535)[0])
                except socket.timeout: pass
                if any(verified_private_v3(p, trap_user, new_auth, new_privacy, path) for p in updated_packets): break
            expect(any(verified_private_v3(p, trap_user, new_auth, new_privacy, path) for p in updated_packets),
                   "same-username Trap password rotation survives persisted USM state and authenticates/decrypts with new keys")
            expect(not any(verified_private_v3(p, trap_user, auth, privacy, path) for p in updated_packets),
                   "rotated Trap no longer uses the previous credential pair")
            expect("SG2042-test-fixture" in get(ROOT + ".1.1.0").stdout,
                   "notification credential rotation leaves the query user's credentials unchanged")
        expect(mock.poll() is None, "all power tests used a mock; no physical board was contacted")
        print(f"PASS: {checks} native SNMP/AgentX/D-Bus protocol checks")
    finally:
        trap_socket.close()
        v3_socket.close()
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
        for logfile in logs: logfile.close()
        # Only disposable files created under this test's own mkdtemp directory.
        # Keep diagnostic logs/binaries, not plaintext credentials or USM keys.
        for secret_file in work.rglob("*.conf"):
            secret_file.unlink()


if __name__ == "__main__":
    main()
