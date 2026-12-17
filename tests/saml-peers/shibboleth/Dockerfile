# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# THE SHIBBOLETH SERVICE PROVIDER 3 AS AN INTEROPERABILITY PEER (#189).
#
# shibd and Apache httpd with mod_shib, from the Shibboleth Consortium's OWN
# package repository for Rocky Linux 9 — the packages the project publishes,
# at a pinned release — with a small control server beside them that the job
# hands the identity provider's metadata to (and, since #248, nothing else:
# the metadata carries the back channel's TLS certificate).
# Nothing in this image is a key: the SP's signing and encryption pairs are
# made by keygen.sh when the container STARTS (entrypoint.sh), so every run
# has its own and none is ever in git.
#
# The Consortium publishes no container image for the SP, so this one is the
# vendor's packages on the vendor's supported platform, which is as close to
# "official" as the SP comes. tests/CLAUDE.md, *THE SAML PEERS*, argues the
# rest.
# ===========================================================================
# THE dnf STAGE, IN-LINE OR FROM THE ghcr.io MIRROR (#2854, 2026-12-17): the
# default is the `peer-fetch` stage below, so a plain build installs from
# the Consortium's and Rocky's repositories; a test-stack launcher that has
# seen its published result passes the named context instead and the build
# talks to neither (tests/tools/dependency-images.sh,
# .github/fetch-images.txt; tests/CLAUDE.md, *THE fetch STAGES*). A `fetch`
# row, not a kind of its own: dnf is the one package manager of its kind
# here, and its stage hashes as an apt stage does — its text, the base's
# digest and the one file it copies.
ARG STS_FETCH_SAML_SHIBBOLETH=peer-fetch

FROM rockylinux/rockylinux:9 AS peer-fetch

# THE RELEASE UNDER TEST. The repository file is the Consortium's generator's
# output for this platform, kept beside this file (shibboleth.repo says
# why); its packages are signed with the Consortium's key, and dnf checks
# them (gpgcheck=1 in that file). THE KEY IS PINNED HERE (the merger's
# review of #2905): the published key file is kept beside this file, and
# the stage refuses it unless it is exactly one key whose fingerprint is
# SHIBBOLETH_KEY_FINGERPRINT, before dnf reads it. Retried: five tries per
# file inside dnf, four whole attempts outside it.
ARG SHIBBOLETH_SP_VERSION=3.6.0-1.el9
ARG SHIBBOLETH_KEY_FINGERPRINT=DCAA15007BED9DE690CD9523378B845402277962

COPY shibboleth.repo /etc/yum.repos.d/shibboleth.repo
COPY shibboleth-cantor.repomd.xml.key /etc/pki/rpm-gpg/RPM-GPG-KEY-shibboleth
RUN set -e; \
    GNUPGHOME="$(mktemp -d)"; \
    export GNUPGHOME; \
    trap 'rm -rf "${GNUPGHOME}"' EXIT; \
    fprs="$(gpg --batch --show-keys --with-colons \
      /etc/pki/rpm-gpg/RPM-GPG-KEY-shibboleth \
      | awk -F: '$1 == "pub" { p = 1; next } p && $1 == "fpr" { print $10; p = 0 }')"; \
    test "${fprs}" = "${SHIBBOLETH_KEY_FINGERPRINT}" || { \
      echo "The Shibboleth key is not ${SHIBBOLETH_KEY_FINGERPRINT}: ${fprs}" >&2; \
      exit 1; \
    }
RUN for i in 1 2 3 4; do \
      dnf -y --setopt=retries=5 install \
        "shibboleth-${SHIBBOLETH_SP_VERSION}" httpd python3 procps-ng \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    dnf clean all && \
    rm -f /etc/shibboleth/sp-*.pem /etc/httpd/conf.d/welcome.conf \
      /etc/httpd/conf.d/ssl.conf

FROM ${STS_FETCH_SAML_SHIBBOLETH}

COPY shibboleth2.xml attribute-map.xml /etc/shibboleth/
COPY peer.conf /etc/httpd/conf.d/peer.conf
COPY peer-env.py /var/www/cgi-bin/peer-env.py
COPY control.py entrypoint.sh /usr/local/sbin/
RUN chmod 0755 /var/www/cgi-bin/peer-env.py /usr/local/sbin/control.py \
      /usr/local/sbin/entrypoint.sh

EXPOSE 80 9090
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
