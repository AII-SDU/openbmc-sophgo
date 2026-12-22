FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"

DEPENDS:append = " sg2042-yaml-config"

EXTRA_OEMESON:append= " \
    -Dsensor-yaml-gen=${STAGING_DIR_HOST}${datadir}/sg2042-yaml-config/ipmi-sensors.yaml \
    -Dinvsensor-yaml-gen=${STAGING_DIR_HOST}${datadir}/sg2042-yaml-config/ipmi-inventory-sensors.yaml \
    -Dfru-yaml-gen=${STAGING_DIR_HOST}${datadir}/sg2042-yaml-config/ipmi-fru-read.yaml \
    "

SRC_URI:append = " \
    file://0001-chassis-add-0x3052-and-0x3053-cmd.patch \
    file://0001-dcmi-power-reading-fields.patch \
    file://0002-add-pcie-topology-oem-cmd.patch \
    file://0003-dcmi-no-action.patch \
    file://0004-validate-device-id-version.patch \
    file://0005-map-sel-system-sensors.patch \
    file://0006-allow-ipmi-blob.patch \
"

# The upstream generator quotes its entire input as one filename. Merge the
# staged platform fragments and host list first, including unterminated lines.
WHITELIST_CONF = "${B}/sg2042-whitelist.conf"
do_configure:prepend() {
    awk '{print}' ${STAGING_DATADIR_NATIVE}/phosphor-ipmi-host/*.conf \
        ${S}/host-ipmid-whitelist.conf > ${WHITELIST_CONF}
}

do_configure:append() {
    grep -Eq '\{ *0x2E *, *0x80 *\}' ${S}/ipmiwhitelist.cpp || \
        bbfatal "Missing Blob Transfer in generated IPMI whitelist"
}
