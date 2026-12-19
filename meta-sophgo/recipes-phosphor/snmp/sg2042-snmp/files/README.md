# DongShan SG2042 SNMP Agent

This package installs `snmpd`, an AgentX D-Bus provider, a product MIB and a local
provisioning tool. `phosphor-snmp` alone is a Trap configuration service, not a
Get/Set agent. All readings and actions use the same D-Bus objects as IPMI and
Redfish. There are no invented sensor values, asset identities or power states.

## Security and first use

SNMPv3 SHA-256 authentication plus AES privacy is the default. No default
community or default SNMP password is shipped. Agent services start at boot;
remote access remains denied until local root provisions credentials via SSH or
the console:

```sh
sg2042-snmp-config user monitor ro
sg2042-snmp-config user operator rw
sg2042-snmp-config trap-v3 192.0.2.10 notify
```

Each command prompts on a terminal; do not put passwords in scripts/argv/reports.
`rw` permits reads plus only the three boot/power objects, not USM/VACM,
EXTEND commands, sensor fabrication or arbitrary Linux settings. `ro` cannot SET.
SNMP user accounts are separate from Redfish/IPMI accounts. USM passwords are
consumed once and localized by Net-SNMP in `/var/lib/net-snmp/snmpd.conf` (0600).
Never delete that directory on reboot: engineID/engineBoots and user keys must
persist. Outbound Trap credentials in `sg2042.d/traps.conf` are root-only secrets;
Net-SNMP needs them to open outgoing authenticated sessions. They are not encrypted
at rest by this package; include them in the product's secret-storage policy.
The Trap receiver must provision the BMC engineID, username and matching keys.
Use a dedicated notification username, not an existing query account. The tool
creates the notification USM keys but grants no incoming query or write access.
Web and CLI provisioning reject conflicting usernames so one cannot replace the
other's credentials.

Administrators may also use **Settings → SNMP Trap destinations** in the WebUI.
The page manages the active Net-SNMP Agent, supports up to eight IPv4/global or
ULA IPv6 destinations, and offers SNMPv3 SHA-256/AES authPriv by default. Outbound
v2c requires explicit plaintext-risk confirmation; it does not enable incoming
v2c GET/SET. Saves require session password re-verification, wait for the service
to apply the change, and read back the resulting configuration. A failed apply
attempts to restore the previous file and services.

Web targets and protected credentials are held in `sg2042.d/web-traps.conf`
(0600, directory 0700); GET responses never return secrets. CLI `traps.conf`
remains separate and active; do not duplicate receivers in both. Other manual
configuration fragments are not imported into the page. Receivers sharing a v3
username must use the same key pair; rotating that shared pair requires updating
all same-name entries together via the OEM full-replacement PUT, or assigning
separate usernames. No destination, query user or default credential is created
automatically. Successful application confirms local services, not remote Trap
delivery. Root-only outbound keys are still not additionally encrypted at rest.

SNMPv1/v2c is implemented but deliberately disabled by default. Explicit,
read-only compatibility access can be enabled for a restricted client/subnet:

```sh
sg2042-snmp-config legacy 192.0.2.10/32
sg2042-snmp-config disable-legacy
```

This prints a plaintext-protocol risk warning and prompts for a dedicated
community. No `public`/`private` default is used. v1/v2c power writes are not
allowed. Additional v1/v2c Trap destinations may be configured with Net-SNMP
`trapsink`/`trap2sink` directives in a root-only file under `/etc/snmp/sg2042.d/`.
No receiver is assumed or contacted by default. Existing phosphor-snmp D-Bus
Trap targets are a separate configuration; they do not configure snmpd targets.

The platform base configuration is managed on service start. The first old
configuration is preserved as `/etc/snmp/snmpd.conf.pre-sg2042`, mode 0600. Move
reviewed custom directives into `sg2042.d/`, not into the managed base file. Old
upstream `public` sample communities are not kept active during migration.

## MIB and management interface

The installed MIB is `/usr/share/snmp/mibs/SG2042-BMC-MIB.txt`. This tree currently
uses **Net-SNMP's private testing playpen**, not a claimed manufacturer PEN:

`1.3.6.1.4.1.8072.9999.9999.2042`

Before a public product release obtain the allocated product subtree and override
`SG2042_SNMP_OID_ROOT` in the Yocto configuration. MIB, agent and ACLs are generated
from the same setting. Do not advertise the development OIDs as registered public
objects or assign an unverified manufacturer enterprise number.

Let `R` be that root. Useful OIDs:

| OID | Meaning |
|---|---|
| R.1.1.0 / R.1.2.0 / R.1.3.0 | Board product model / actual serial / asset tag |
| R.1.4.0 / R.1.5.0 | BMC firmware version / power state: unknown=1, off=2, on=3 |
| R.1.6.0 | SET action: no-op=1, on=2, **hard off=3**, reboot=4; GET always 1 |
| R.1.7.0 | Boot device: default=1, disk=2, network=3, external=4, removable=5, setup=6, safe=7, HTTP=8 |
| R.1.8.0 | Boot policy: disabled=1, one-time=2, continuous=3 |
| R.1.9.0 | Number of events handed to AgentX (not receiver acknowledgements) |
| R.2.1.1.{column}.{index} | Sensors: path=2, name=3, unit=4, decimal reading=5, milli-value=6, exponent=7, status=8 |
| R.3.1.1.{column}.{index} | Inventory: path=2, kind=3, name=4, manufacturer=5, model=6, serial=7, part=8, asset tag=9, present=10, functional=11 |
| R.0.1 / R.0.2 | Sensor alarm assertion/deassertion / actual power-state transition Trap |

Sensor decimal readings use the actual D-Bus base units, not IPMI encoded bytes.
For numeric consumers, multiply milli-value by `10^-3`. Examples: 1.205 A -> 1205,
19.937 A -> 19937, 222.5 V -> 222500. NaN, unavailable or failed sensors have no
reading instance and status=unavailable; they are never represented as fake 0.
Out-of-range Integer32 readings omit milli-value but retain a valid decimal value.
Indices are deterministic positive 31-bit path hashes, stable across discovery
order and reboots. A detected hash collision fails enumeration visibly rather
than merging two devices. Telemetry snapshots are refreshed at most every 2 s.
PSU input/output voltage/current/power and fan RPMs retain their original paths.

Boot configuration is shared with IPMI/Redfish. On this SG2042 branch source/mode
live on `/control/host0/boot`; `/boot/one_time` has only `Enabled`. Set a device,
then explicitly enable the desired policy in a separate SET. Only single-varbind
SETs are accepted, because power actions cannot be rolled back. Failed composite
boot property writes attempt to restore previous values. Successful power SET
means the D-Bus transition was requested, not that hardware has completed it.
The same host-firmware boot-device limitations as IPMI/Redfish apply.

System serial `N/A` and absent AssetTag are exposed as empty strings, not invented
values. This transport cannot supply missing EEPROM/factory data. Full 7.2-7
acceptance still requires the product's real asset tag and serial to be provisioned
into Inventory. Fan/PSU inventory fields likewise reflect only actual published
objects; RPM and PSU electrical readings are independently in the sensor table.

## Verification on the BMC

On first boot, check `systemctl status snmpd sg2042-snmp` and `ss -lunp` for UDP
161, then provision a v3 account. On the management host use a protected Net-SNMP
client configuration (0600) holding `defVersion 3`, `defSecurityName`,
`defSecurityLevel authPriv`, `defAuthType SHA-256`, `defPrivType AES` and the
individual passphrases. The examples deliberately do not put secrets in argv:

```sh
snmpget BMC_IP 1.3.6.1.2.1.1.1.0
snmpwalk BMC_IP 1.3.6.1.4.1.8072.9999.9999.2042
snmpbulkwalk BMC_IP 1.3.6.1.4.1.8072.9999.9999.2042.2
```

Acceptance checklist corresponding to the seven Level 1 items:

1. 7.2-1: GET/WALK/BULK work, allowed SET succeeds, invalid/read-only SET is
   rejected, and the configured receiver observes a real threshold/power Trap.
2. 7.2-2: v3 authPriv works; v1/v2c fail by default and succeed read-only only
   after explicit compatibility provisioning, then fail after disabling it.
3. 7.2-3: boot device and policy GET/SET agree with IPMI/Redfish; verify an actual
   boot only during an approved maintenance window.
4. 7.2-5: temperature and voltage readings agree with D-Bus/Redfish within the
   normal sampling interval; unavailable sensors must not look like real zero.
5. 7.2-6: during an approved maintenance window test on/off/reboot and read state;
   never run destructive power tests against an active production workload.
6. 7.2-7: query real product/serial/asset tag after factory data provisioning.
7. 7.2-8: compare PSU readings/assets and fan RPM/status with D-Bus/IPMI/Redfish.

Reboot the BMC and re-test the same v3 credentials and engineID to verify
persistence. Packet/Trap captures and board runtime results are required before
marking these items PASS; source implementation and a successful build alone do
not establish Level 1 compliance.

## Developer regression

`files/test-platform.cpp` exercises platform mapping, fractional readings, absent
data, enum validation and failed-write rollback; it also runs as an ARM binary
under the build's qemu-arm. `tests/test-config.py` tests safe local provisioning
without accessing real system paths or systemctl. `tests/test-integration.py`
builds native binaries and starts an isolated D-Bus fixture and loopback-only
snmpd. With `--web-trap-renderer` it uses the production Web configuration helper
and independently verifies SHA-256 authentication, AES alarm decryption, key
rotation, query-user isolation, VACM denial and USM persistence. Native tests
require Python's `cryptography` module in addition to the extracted tool packages.
It never
contacts the physical board. See its `--help` for native tool/header requirements.
