# SPDX-License-Identifier: Apache-2.0
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append = " file://obmc-shutdown.sh file://dongshan-security-whitelist"
do_install:append() {
    install -m 0755 ${WORKDIR}/obmc-shutdown.sh ${D}/shutdown
    # Preserve security state together with the retained account databases.
    # Do not preserve session tokens or secondary-verification timestamps.
    sed -i '$r ${WORKDIR}/dongshan-security-whitelist' ${D}/whitelist
}
