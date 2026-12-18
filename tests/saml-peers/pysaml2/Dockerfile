# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# PYSAML2 AS A SCRIPTED SAML 2.0 SERVICE PROVIDER (#190).
#
# pysaml2 from PyPI at a pinned release (IdentityPython, Apache-2.0), with
# the xmlsec1 it signs and encrypts through, under the Python project's
# official slim image. peer.py is the SP — a small server over pysaml2's
# Saml2Client that the job drives, including the negative cases. The SP's
# key pair is made when the container STARTS (entrypoint.sh); nothing here is
# a key. tests/CLAUDE.md, *THE SAML PEERS*, argues the rest.
# ===========================================================================
# THE apt STAGE, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09): the
# default is the `-apt` stage below, so a plain build installs in-line; a
# test-stack launcher that has seen its published result passes the named
# context instead and the build talks to no apt mirror (tests/tools/
# dependency-images.sh, .github/apt-images.txt; tests/CLAUDE.md, *THE apt
# STAGES*). pysaml2's install from PyPI is the `peer-fetch` stage's the same
# way (#2854, *THE fetch STAGES*), on the apt stage's image, every file
# pinned by its sha256 in requirements.txt.
ARG STS_APT_SAML_PYSAML2=peer-apt
ARG STS_FETCH_SAML_PYSAML2=peer-fetch

# Retried: five tries per file inside apt, four whole attempts outside it.
FROM python:3.12-slim-bookworm AS peer-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update && \
      apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        xmlsec1 openssl && \
      break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done && \
    rm -rf /var/lib/apt/lists/*

# Retried whole, four times a minute apart; pip skips what an earlier
# attempt installed.
FROM ${STS_APT_SAML_PYSAML2} AS peer-fetch
COPY requirements.txt /usr/src/pysaml2/requirements.txt
RUN for i in 1 2 3 4; do \
      pip install --no-cache-dir --require-hashes \
        -r /usr/src/pysaml2/requirements.txt && \
      break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done

FROM ${STS_FETCH_SAML_PYSAML2}

COPY peer.py entrypoint.sh /usr/local/sbin/
RUN chmod 0755 /usr/local/sbin/peer.py /usr/local/sbin/entrypoint.sh

EXPOSE 8000
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
