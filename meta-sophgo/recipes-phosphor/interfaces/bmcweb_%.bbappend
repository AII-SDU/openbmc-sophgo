FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"

EXTRA_OEMESON:append= " \
    -Dredfish-dbus-log=enabled \
    -Dredfish-dump-log=enabled \
    -Dhttp-body-limit=128 \
    "

SRC_URI:append = " \
    file://0001-virtual-media-websocket-buffer-overflw.patch \
    file://0002-Support-websocket-control-frame-callback.patch \
    file://0004-sophgo-add-cpld-info.patch \
    file://0005-sophgo-add-SOL-channel-switching.patch \
    file://0006-sophgo-add-cpld-firmware-management.patch \
    file://0007-sophgo-mask-user-asdbg.patch \
    file://0008-sophgo-fixed-IndicatorLed-management-bug.patch \
    file://0009-sophgo-add-fan-speed-management-function.patch \
    file://0010-sophgo-fixed-ethernet-management-bug.patch \
    file://0011-sophgo-add-SOL-log-export-function.patch \
    file://0012-sophgo-add-1684-board-temp-display-function.patch \
    file://0013-fix-redfish-psu-power-direction.patch \
    file://0014-add-standard-security-response-headers.patch \
    file://0015-set-strict-cache-control.patch \
    file://0016-configurable-power-alarm-thresholds.patch \
    file://0017-dongshan-level1-security.patch \
    file://0018-snmp-trap-configuration.patch \
    file://0019-sophgo-use-pcie-inventory.patch \
    file://0020-bmc-dump-attachment.patch \
    file://0021-missing-dump-entry-404.patch \
    file://0022-password-policy-400.patch \
    file://0023-chassis-asset-tag.patch \
    file://0024-dongshan-management.patch \
    file://0025-smbios-memory-summary.patch \
    file://dongshan_management_routes.hpp;subdir=git/redfish-core/lib \
    file://DongshanSnmpTraps.hpp;subdir=git/include \
    file://dongshan_snmp_routes.hpp;subdir=git/redfish-core/lib \
    file://DongshanSecurity.hpp;subdir=git/include \
    file://dongshan_security_http.hpp;subdir=git/include \
    file://dongshan_security_routes.hpp;subdir=git/redfish-core/lib \
    "

RDEPENDS:${PN}:append = " dongshan-security-state sg2042-snmp"


EXTRA_OEMESON:append = " \
    -Drest=enabled \
    "
