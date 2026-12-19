#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Test the real local provisioning script using only temporary files/mocks."""
import importlib.machinery
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import tempfile

source = Path(__file__).resolve().parent.parent / "files/sg2042-snmp-config"
loader = importlib.machinery.SourceFileLoader("sg2042_config_fixture", str(source))
spec = importlib.util.spec_from_loader(loader.name, loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
checks = 0


def check(value, name):
    global checks
    if not value:
        raise AssertionError(name)
    checks += 1
    print("PASS", name)


def rejects(call, name):
    try:
        call()
    except ValueError:
        check(True, name)
        return
    raise AssertionError(name)


with tempfile.TemporaryDirectory(prefix="sg2042-snmp-cli-test-") as directory:
    root = Path(directory)
    module.INCLUDES = root / "includes"
    module.INCLUDES.mkdir(mode=0o700)
    module.STATE = root / "persistent.conf"
    services = []
    module.service = lambda *args: services.append(args)
    credentials = iter(["Fixture-auth-1234", "Fixture-privacy-5678"] * 4)
    module.secret = lambda prompt: next(credentials)

    module.atomic_write(module.INCLUDES / "web-traps.conf",
                        '# State: {"do-not-parse":"metadata"}\n'
                        'createUser webnotify SHA-256 "Fixture-auth-1234" AES "Fixture-privacy-5678"\n'
                        'trapsess -v 3 -u webnotify udp:192.0.2.1:162\n')
    check(module.configured_users() == {"webnotify"}, "discover Web notification usernames without parsing secrets as account names")
    rejects(lambda: module.user(SimpleNamespace(name="webnotify", role="ro")),
            "CLI query user cannot overwrite a Web notification user's keys")
    rejects(lambda: module.trap(SimpleNamespace(name="webnotify", address="192.0.2.20", port=162)),
            "CLI notification cannot overwrite a Web notification user's keys")
    check(not services, "username conflicts do not invoke any service action")

    module.atomic_write(module.INCLUDES / "user-query.conf", "group sg2042_query usm query\n")
    rejects(lambda: module.trap(SimpleNamespace(name="query", address="192.0.2.20", port=162)),
            "CLI Trap rejects an existing query username")
    args = SimpleNamespace(name="clinotify", address="192.0.2.20", port=2162)
    module.trap(args)
    config = (module.INCLUDES / "traps.conf").read_text()
    check("createUser clinotify SHA-256" in config and "trapsess -v 3 -l authPriv -u clinotify" in config,
          "CLI Trap establishes its own USM user as well as its notification session")
    check("\ngroup " not in config and "\nrouser " not in config and "\nrwuser " not in config,
          "notification provisioning does not grant incoming access")
    check((module.INCLUDES / "traps.conf").stat().st_mode & 0o777 == 0o600,
          "CLI outbound credentials are root/user-only")
    module.trap(args)
    check(module.configured_users() == {"webnotify", "query", "clinotify"},
          "updating its own CLI destination is allowed without account collisions")
    rejects(lambda: module.user(SimpleNamespace(name="clinotify", role="rw")),
            "query provisioning also cannot repurpose a CLI notification user")
    check(services == [("restart", "snmpd.service"), ("start", "sg2042-snmp.service")] * 2,
          "service changes use only the mocked expected units")

print(f"{checks} checks passed; no real services were accessed")
