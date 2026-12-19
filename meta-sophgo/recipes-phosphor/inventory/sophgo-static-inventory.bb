SUMMARY = "Static inventory objects for Sophgo platforms"
PR = "r1"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COREBASE}/meta/files/common-licenses/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"

inherit allarch
inherit phosphor-inventory-manager

S = "${WORKDIR}"

SRC_URI = "file://sg2042.yaml"

do_install() {
    install -m 0644 -D sg2042.yaml \
        ${D}${base_datadir}/events.d/sg2042.yaml
}

FILES:${PN} += "${base_datadir}/events.d/sg2042.yaml"
