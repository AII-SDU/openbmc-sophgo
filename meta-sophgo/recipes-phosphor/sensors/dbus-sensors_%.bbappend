FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"

PACKAGECONFIG = " \
    adcsensor \
    intelcpusensor \
    exitairtempsensor \
    fansensor \
    hwmontempsensor \
    intrusionsensor \
    ipmbsensor \
    mcutempsensor \
    psusensor \
    nvmesensor \
    external \
    "

# PACKAGECONFIG += " \
#     nvmesensor \
#     "

SRC_URI:append = " file://0001-HwmonTemp-Add-tmp451-and-ct7451.patch "
SRC_URI:append = " file://0002-PSU-Delete-pwm.patch "
SRC_URI:append = " \
    file://0003-configurable-power-alarm-thresholds.patch \
    file://PowerThresholds.hpp;subdir=git/src \
    file://power-thresholds.conf \
"

do_install:append() {
    install -d ${D}${systemd_system_unitdir}/xyz.openbmc_project.psusensor.service.d
    install -m 0644 ${WORKDIR}/power-thresholds.conf \
        ${D}${systemd_system_unitdir}/xyz.openbmc_project.psusensor.service.d/power-thresholds.conf
}

FILES:${PN} += "${systemd_system_unitdir}/xyz.openbmc_project.psusensor.service.d"
