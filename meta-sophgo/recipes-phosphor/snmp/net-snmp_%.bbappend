# The upstream sample config exposes public v1/v2c reads. The platform provider
# owns the full configuration; its prepare step installs this before snmpd starts.
do_install:append() {
    if [ "${MACHINE}" = "ast2600-sophgo" ]; then
        printf '%s\n' '# SG2042: replaced by sg2042-snmp-config prepare before snmpd starts.' \
            > ${D}${sysconfdir}/snmp/snmpd.conf
    fi
}
