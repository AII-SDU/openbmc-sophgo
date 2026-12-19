# SPDX-License-Identifier: Apache-2.0
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"
SRC_URI:append = " file://0001-enforce-history-and-custom-protocol-scope.patch"
SRC_URI:append = " file://20-dongshan-history.conf"
do_install:append() {
    install -d ${D}${systemd_system_unitdir}/xyz.openbmc_project.User.Manager.service.d
    install -m 0644 ${WORKDIR}/20-dongshan-history.conf ${D}${systemd_system_unitdir}/xyz.openbmc_project.User.Manager.service.d/
}
