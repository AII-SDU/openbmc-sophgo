# SPDX-License-Identifier: Apache-2.0
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"
SRC_URI:append:ast2600-sophgo = " file://led-group-config.json"

# Provide the default layout before the manager falls back to IBM discovery.
do_install:append:ast2600-sophgo() {
    install -Dm 0644 ${WORKDIR}/led-group-config.json \
        ${D}${datadir}/${PN}/led-group-config.json
}
