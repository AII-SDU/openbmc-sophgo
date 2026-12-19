SUMMARY = "DongShan protected security state directories"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"
SRC_URI = "file://dongshan-security.conf"
S = "${WORKDIR}"
do_install() {
    install -d ${D}${libdir}/tmpfiles.d
    install -m 0644 ${WORKDIR}/dongshan-security.conf ${D}${libdir}/tmpfiles.d/
}
FILES:${PN} = "${libdir}/tmpfiles.d/dongshan-security.conf"
