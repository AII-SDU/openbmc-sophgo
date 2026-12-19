#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run the ARM production apply/rollback tests on a private bus, never systemd."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--binary", required=True, type=Path)
parser.add_argument("--sysroot", required=True, type=Path)
parser.add_argument("--qemu-compat", type=Path,
                    help="Test-only ARM peer credential shim for old qemu-user")
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix="dongshan-apply-bus-") as directory:
    address = "unix:path=" + directory + "/bus"
    process = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--nopidfile",
                                "--address=" + address], stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while not Path(directory, "bus").exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("Private test D-Bus could not start")
            time.sleep(0.02)
        command = ["/usr/bin/qemu-arm-static", "-L", str(args.sysroot)]
        if args.qemu_compat:
            command += ["-E", "LD_PRELOAD=" + str(args.qemu_compat.resolve(strict=True))]
        subprocess.run(command + [str(args.binary), address], check=True, timeout=30)
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
