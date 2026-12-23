PACKAGECONFIG:append = " smbios-ipmi-blob"

PACKAGECONFIG:remove = " cpuinfo"
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"
SRC_URI:append = " file://0001-sg2042-smbios-inventory.patch"
SRC_URI:append = " file://0002-dimm-metadata.patch"
