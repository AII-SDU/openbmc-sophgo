#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Real PSUSensor D-Bus regression on a private bus; never contacts a BMC."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sensor', required=True, type=Path)
    args = parser.parse_args()
    directory = Path(tempfile.mkdtemp(prefix='sg2042-power-live-'))
    env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=f'unix:path={directory}/bus')
    processes = []
    logs = []
    checks = 0
    service = 'com.sophgo.TestPowerSensor'
    path = '/xyz/openbmc_project/sensors/power/PSU2_Input_Power'
    warning = 'xyz.openbmc_project.Sensor.Threshold.Warning'
    critical = 'xyz.openbmc_project.Sensor.Threshold.Critical'
    control = 'com.sophgo.Sensor.PowerThresholds'

    def run(*command, ok=True):
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=10)
        if ok and result.returncode:
            raise RuntimeError(result.stderr)
        return result

    def expect(condition, message):
        nonlocal checks
        checks += 1
        if not condition:
            raise AssertionError(message)
        print('PASS:', message, flush=True)

    def start(command, name):
        log = open(directory / f'{name}.log', 'w')
        logs.append(log)
        process = subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        return process

    def wait_ready(predicate):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        raise TimeoutError('Fixture readiness timeout')

    def get(interface, prop):
        output = run('busctl', '--system', 'get-property', service, path, interface, prop).stdout.split()
        return output[1] if output[0] == 'b' else float(output[1])

    def limits(warn, crit, ok=True):
        return run('busctl', '--system', 'call', service, path, control, 'SetThresholds',
                   'a{sd}', '2', 'WarningHigh', str(warn), 'CriticalHigh', str(crit), ok=ok)

    def reading(value):
        run('busctl', '--system', 'call', service, '/com/sophgo/Test', 'com.sophgo.Test', 'SetReading', 'd', str(value))

    try:
        start(['dbus-daemon', '--session', '--nofork', f'--address=unix:path={directory}/bus'], 'bus')
        wait_ready(lambda: (directory / 'bus').exists())
        sensor = start([str(args.sensor.resolve()), str(directory)], 'sensor')
        wait_ready(lambda: run('busctl', '--system', 'status', service, ok=False).returncode == 0)
        expect(get(warning, 'WarningHigh') == 1000, 'Configured defaults published')
        expect(get('xyz.openbmc_project.Sensor.Value', 'Value') == 188.125, 'Real fixture reading is not overwritten by configuration')
        limits(175.25, 210.75)
        expect(get(warning, 'WarningHigh') == 175.25 and get(critical, 'CriticalHigh') == 210.75, 'Atomic pair update with fractional watts')
        reading(188.125)
        expect(get(warning, 'WarningAlarmHigh') == 'true' and get(critical, 'CriticalAlarmHigh') == 'false', 'Normal engine asserts warning at 188.125 W')
        reading(250)
        expect(get(critical, 'CriticalAlarmHigh') == 'true', 'Critical alarm asserts on a real threshold crossing')
        reading(100)
        expect(get(warning, 'WarningAlarmHigh') == 'false' and get(critical, 'CriticalAlarmHigh') == 'false', 'Both alarms clear below hysteresis')
        for warn, crit in [(-1, 100), (250, 200), (100, 3001), ('nan', 200), (100, 'inf'), (0, 0)]:
            expect(limits(warn, crit, ok=False).returncode != 0, f'Invalid edit rejected: {warn}, {crit}')
            expect(get(warning, 'WarningHigh') == 175.25 and get(critical, 'CriticalHigh') == 210.75, 'Rejected edit leaves the live pair unchanged')
        limits(1250, 1450)
        expect(get(warning, 'WarningHigh') == 1250 and get(critical, 'CriticalHigh') == 1450, 'Both thresholds can move beyond the old critical value together')
        run('busctl', '--system', 'call', service, path, control, 'SetThresholds', 'a{sd}', '1', 'WarningHigh', '1300')
        expect(get(warning, 'WarningHigh') == 1300 and get(critical, 'CriticalHigh') == 1450, 'Omitted field retains the latest backend value')
        run('busctl', '--system', 'set-property', service, path, warning, 'WarningHigh', 'd', '1200')
        expect(get(warning, 'WarningHigh') == 1200, 'Legacy D-Bus property write uses the same persistent store')
        file = directory / 'limits/PSU2_Input_Power.json'
        expect(json.loads(file.read_text())['WarningHigh'] == 1200, 'Saved configuration matches live property')
        sensor.terminate()
        sensor.wait(timeout=5)
        sensor = start([str(args.sensor.resolve()), str(directory)], 'sensor-restarted')
        wait_ready(lambda: run('busctl', '--system', 'status', service, ok=False).returncode == 0)
        expect(get(warning, 'WarningHigh') == 1200 and get(critical, 'CriticalHigh') == 1450, 'Process restart restores the saved pair, not JSON defaults')
        # Force rename failure without relying on privileged/unprivileged modes.
        file.rename(file.with_suffix('.saved'))
        file.mkdir()
        expect(limits(100, 200, ok=False).returncode != 0, 'Storage failure is returned to the D-Bus caller')
        expect(get(warning, 'WarningHigh') == 1200 and get(critical, 'CriticalHigh') == 1450, 'Storage failure cannot change live thresholds')
        file.rmdir()
        file.with_suffix('.saved').rename(file)
        limits(5, 10)
        reading(15)
        expect(get(warning, 'WarningAlarmHigh') == 'true' and get(critical, 'CriticalAlarmHigh') == 'true', 'Small custom thresholds can assert')
        reading(1)
        expect(get(warning, 'WarningAlarmHigh') == 'false' and get(critical, 'CriticalAlarmHigh') == 'false', 'Small custom thresholds can recover; hysteresis does not exceed the threshold')
        print(f'PASS: {checks} production PSUSensor D-Bus/alarm checks; logs: {directory}')
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
        for log in logs:
            log.close()


if __name__ == '__main__':
    main()
