# SPDX-License-Identifier: Apache-2.0
# Product password policy. Linux-PAM 1.3.1 pam_cracklib supports minclass.
do_install:append() {
    sed -i -E \
        -e 's/remember=0/remember=5/' \
        -e 's/ debug / /g' \
        -e 's/minlen=8 difok=0 lcredit=0 ocredit=0 dcredit=0 ucredit=0/minlen=8 minclass=2 difok=0 lcredit=0 ocredit=0 dcredit=0 ucredit=0/' \
        ${D}${sysconfdir}/pam.d/common-password
}
