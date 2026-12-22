# SPDX-License-Identifier: Apache-2.0
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"
SRC_URI:append = " file://0001-enforce-history-and-custom-protocol-scope.patch"
SRC_URI:append = " file://20-dongshan-history.conf"
SRC_URI:append = " file://dongshan-password-policy "

SRC_URI:append = " \
    file://0002-admin-journal-access.patch \
    file://30-dongshan-journal.conf \
    file://dongshan-journal-access \
    file://dongshan-journal-access.path \
    file://dongshan-journal-access.service \
"

do_install:append() {
    install -Dm 0755 ${WORKDIR}/dongshan-password-policy ${D}${libexecdir}/dongshan-password-policy
    install -d ${D}${systemd_system_unitdir}/xyz.openbmc_project.User.Manager.service.d
    install -m 0644 ${WORKDIR}/20-dongshan-history.conf ${D}${systemd_system_unitdir}/xyz.openbmc_project.User.Manager.service.d/
    install -Dm 0755 ${WORKDIR}/dongshan-journal-access ${D}${libexecdir}/dongshan-journal-access
    install -m 0644 ${WORKDIR}/30-dongshan-journal.conf ${D}${systemd_system_unitdir}/xyz.openbmc_project.User.Manager.service.d/
    install -m 0644 ${WORKDIR}/dongshan-journal-access.path ${WORKDIR}/dongshan-journal-access.service ${D}${systemd_system_unitdir}/
}
