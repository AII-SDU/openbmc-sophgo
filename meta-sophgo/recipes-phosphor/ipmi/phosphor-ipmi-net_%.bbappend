# SPDX-License-Identifier: Apache-2.0
ALT_RMCPP_IFACE = "eth1"
SYSTEMD_SERVICE:${PN}:append = " \
    ${PN}@${ALT_RMCPP_IFACE}.service \
    ${PN}@${ALT_RMCPP_IFACE}.socket \
    "

FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:${THISDIR}/../interfaces/bmcweb:"
SRC_URI:append = " file://0001-audit-ipmi-network-commands.patch file://DongshanSecurity.hpp;subdir=git"
DEPENDS:append = " nlohmann-json openssl"
RDEPENDS:${PN}:append = " dongshan-security-state"
