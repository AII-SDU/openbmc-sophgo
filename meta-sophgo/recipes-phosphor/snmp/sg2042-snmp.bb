SUMMARY = "DongShan SG2042 D-Bus SNMP management AgentX provider"
DESCRIPTION = "Real sensor/inventory data, boot configuration, power control and alarm notifications"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}/files:"

SRC_URI = "file://agent.cpp file://dbus.cpp file://dbus.hpp \
           file://platform.cpp file://platform.hpp file://test-platform.cpp \
           file://meson.build file://meson_options.txt \
           file://SG2042-BMC-MIB.txt.in file://sg2042-snmpd.conf.in \
           file://sg2042-snmp.service file://snmpd-platform.conf \
           file://sg2042-snmp-config file://README.md"
S = "${WORKDIR}"

inherit meson pkgconfig systemd
DEPENDS = "net-snmp systemd"
RDEPENDS:${PN} = "net-snmp-server-snmpd python3-core python3-unixadmin python3-fcntl python3-io python3-shell"
SYSTEMD_SERVICE:${PN} = "sg2042-snmp.service"

# A development namespace only, NOT an assigned SOPHGO/DongShan PEN.
# Override with the allocated product subtree before a public product release.
SG2042_SNMP_OID_ROOT ?= "1.3.6.1.4.1.8072.9999.9999.2042"
EXTRA_OEMESON = "-Doid_root=${SG2042_SNMP_OID_ROOT}"

do_install:append() {
    install -d ${D}${systemd_system_unitdir}/snmpd.service.d
    install -m 0644 ${WORKDIR}/sg2042-snmp.service ${D}${systemd_system_unitdir}/
    install -m 0644 ${WORKDIR}/snmpd-platform.conf ${D}${systemd_system_unitdir}/snmpd.service.d/sg2042.conf
    install -d ${D}${sbindir} ${D}${sysconfdir}/snmp/sg2042.d ${D}${docdir}/${PN}
    install -m 0755 ${WORKDIR}/sg2042-snmp-config ${D}${sbindir}/
    install -m 0644 ${WORKDIR}/README.md ${D}${docdir}/${PN}/
}

FILES:${PN} += "${datadir}/snmp/mibs/SG2042-BMC-MIB.txt \
               ${datadir}/sg2042-snmp ${systemd_system_unitdir}/snmpd.service.d \
               ${sysconfdir}/snmp/sg2042.d"
