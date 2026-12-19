# SPDX-License-Identifier: Apache-2.0
# Product minimum: retain five previous password hashes, including for root.
do_install:append() {
    sed -i -e 's/remember=0/remember=5/' -e 's/ debug / /g' ${D}${sysconfdir}/pam.d/common-password
}
