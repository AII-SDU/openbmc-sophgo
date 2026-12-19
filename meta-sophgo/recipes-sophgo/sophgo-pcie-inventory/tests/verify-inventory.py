#!/usr/bin/env python3
"""Exercise the image's ARM inventory service and mapper on a private bus."""
from pathlib import Path
import argparse
import contextlib
import subprocess as sp
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('rootfs', type=Path)
parser.add_argument('--compat', type=Path, help='ARM qemu-peercred-compat.so')
args = parser.parse_args()
root = args.rootfs.resolve(strict=True)
service = 'xyz.openbmc_project.PCIeInventory'
mapper = 'xyz.openbmc_project.ObjectMapper'
item = 'xyz.openbmc_project.Inventory.Item'
pci = item + '.PCIeDevice'
base = '/xyz/openbmc_project/inventory'
path = base + '/system/chassis/motherboard/pcie/pcie_0000_03_02'
header = b'PT\x01'


def record(bus, function, kind=3):
    return bytes([2, 16, 0, 0, 0, 0, bus, 16 + function, kind,
                  0x1c, 0x1f, 0xcd, 0xab, 4, 8, 0]) + b'test\0\0'


def stop(proc):
    proc.terminate()
    try:
        proc.wait(3)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait()


def expect(command, expected):
    for _ in range(80):
        result = sp.run(bus + command, capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip() == expected:
            return
        time.sleep(.05)
    raise AssertionError((command, expected, result.stdout, result.stderr))


def update(blob, valid=True):
    result = sp.run(bus + ['call', service, '/xyz/openbmc_project/pcie',
                           service + '.Manager', 'Update', 'ay', str(len(blob)),
                           *map(str, blob)], capture_output=True, timeout=10)
    assert (result.returncode == 0) == valid, result.stderr


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    address = 'unix:path=' + tmp + '/bus'
    bus = ['busctl', '--address=' + address, '--timeout=3s']
    stack.callback(stop, sp.Popen(['dbus-daemon', '--session', '--nofork',
                                  '--nopidfile', '--address=' + address]))
    expect(['call', 'org.freedesktop.DBus', '/org/freedesktop/DBus',
            'org.freedesktop.DBus', 'NameHasOwner', 's', service], 'b false')
    qemu = ['qemu-arm-static', '-L', str(root), '-E', 'STATE_DIRECTORY=' + tmp,
            '-E', 'DBUS_SYSTEM_BUS_ADDRESS=' + address,
            '-E', 'DBUS_SESSION_BUS_ADDRESS=' + address]
    if args.compat:
        qemu += ['-E', 'LD_PRELOAD=' + str(args.compat.resolve(strict=True))]

    def start(name):
        proc = sp.Popen(qemu + [str(root / 'usr/bin' / name)])
        stack.callback(stop, proc)
        return proc

    start('mapperx')
    query = ['call', mapper, '/xyz/openbmc_project/object_mapper', mapper,
             'GetSubTreePaths', 'sias', base, '0', '1', pci]
    # The inventory subtree does not exist until a provider owns it.
    expect(['call', 'org.freedesktop.DBus', '/org/freedesktop/DBus',
            'org.freedesktop.DBus', 'NameHasOwner', 's', mapper], 'b true')
    inventory = start('sophgo-pcie-inventory')
    owned = ['call', 'org.freedesktop.DBus', '/org/freedesktop/DBus',
             'org.freedesktop.DBus', 'NameHasOwner', 's', service]
    expect(owned, 'b true')
    report = header + record(1, 0, 1) + record(3, 0) + record(3, 1)
    update(report)
    expect(query, f'as 1 "{path}"')
    prop = ['get-property', service, path]
    expect(prop + [item, 'Present'], 'b true')
    expect(prop + [item, 'PrettyName'], 's "0xabcd"')
    expect(prop + [pci, 'Manufacturer'], 's "Sophgo"')
    expect(prop + [pci, 'LanesInUse'], 'u 8')
    expect(prop + [pci, 'GenerationInUse'], f's "{item}.PCIeSlot.Generations.Gen4"')
    expect(prop + [pci, 'DeviceType'], 's "MultiFunction"')
    expect(prop + [pci, 'Function1VendorId'], 's "0x1f1c"')
    for bad in (b'PT\x02', report[:-1], header + bytes([2, 4, 0, 0, 0, 0])):
        update(bad, False)
        expect(prop + [pci, 'Function1DeviceId'], 's "0xabcd"')
        assert Path(tmp, 'inventory').read_bytes() == report
    stop(inventory)
    expect(owned, 'b false')
    start('sophgo-pcie-inventory')
    expect(prop + [pci, 'Function1DeviceId'], 's "0xabcd"')
    update(header + record(3, 0))
    expect(prop + [pci, 'DeviceType'], 's "SingleFunction"')
    update(header)
    expect(query, 'as 0')
    print('PASS: ARM service, mapper, PT/v1, names, functions, invalid reports, restore, refresh, clear')
