# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# tests/Dockerfile — THE TEST RUNNER AS A CONTAINER.
#
# This is the image `docker-compose-run-tests.yml` builds for the `tests`
# service: node, a Chrome, this whole repository, and both node_modules trees.
# It runs tests/run-tests-in-container.sh, which drives EVERY job
# (tests/protocol/MANIFEST.js is the count and no number is written here —
# one was, said twenty-three, and was wrong within a fortnight)
# against the `sts` service beside it on the compose network and writes the
# report to a bind mount. Nothing on the host is needed but docker.
#
# It is this repository's answer to ../id-proto-debugger/tests/Dockerfile, and
# it is about eight hundred lines shorter for one reason: that image is
# assembled COPY by COPY out of a repository whose tests, borrowed modules and
# vendored client files live in five directories, and it hit Docker's 125-layer
# limit doing it. Here the tests ARE this repository — tests/ and tests/protocol/
# are committed files of this checkout — so one `COPY . ./` is the whole of it.
#
# ---------------------------------------------------------------------------
# WHY THE WHOLE REPOSITORY AND NOT JUST tests/.
#
# Three of the four kinds of job in this image reach outside that directory:
#
#   * the IN-PROCESS jobs (tests/*.js) require the service's own modules —
#     common/crypto.js, common/realms.js, the two map renderers, the Kerberos
#     codecs — because asserting a module contract is what they are for;
#   * several of the VENDORED protocol jobs load service modules too, and
#     find them through MOCK_STS_DIR, which run-report.js sets to the
#     repository root;
#   * `npm install` at the root needs package.json, package-lock.json, .npmrc
#     AND the node-ldapjs SUBMODULE, since `"ldapjs": "file:node-ldapjs"`.
#
# So this image is the source tree plus a browser. What it is NOT is the SERVICE
# under test: that is the `sts` container, built from the repository root's own
# Dockerfile, and the two are deliberately separate images so that a job here
# cannot accidentally drive an in-process copy of the code it is meant to be
# testing over HTTP.
#
# ---------------------------------------------------------------------------
# THE IGNORE FILE IS THE ROOT'S, SHARED WITH THE SERVICE IMAGE, AND THAT IS
# WHY THE SERVICE IMAGE DELETES tests/ IN ITS OWN Dockerfile.
#
# One build context serves both images and a context has exactly one ignore
# file. BuildKit would allow two — it prefers <dockerfile>.dockerignore beside
# the Dockerfile — and that WAS the arrangement here for exactly one build: the
# legacy builder ignores such a file completely, so on a machine whose docker
# has no buildx plugin this image failed with `COPY failed: no source files
# were specified` on a directory sitting right there in the checkout. A message
# naming neither the builder nor the ignore file.
#
# So `tests` is in the context for both, and ../Dockerfile removes it from the
# service image with an `rm` that carries its own reason. The guard after the
# COPY below is what a context missing the suite says instead of failing later
# inside node.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# THE FIVE CERTIFICATE ENROLLMENT CLIENTS (#207-#211, 2026-09-26), BUILT IN
# STAGES OF THEIR OWN AND COPIED INTO THE RUNNER BELOW.
#
# The ACME, EST and SCEP servers were only ever driven by this suite's own
# clients (tests/protocol/acme_client.js, est_client.js, scep_client.js),
# second readings of the RFCs written here. These are the real ones, each
# the client an operator of that protocol actually runs, each at ONE pinned
# version and each checked before it is built:
#
#   certbot 5.8.0        EFF, Apache-2.0. pip, every package hash-pinned in
#                        tests/tools/certbot-requirements.txt; installed in
#                        the runner itself (it is Python, not one binary).
#   lego v5.5.2          go-acme, MIT. `go install`, verified against the Go
#                        checksum database (sum.golang.org) — GOFLAGS leaves
#                        GONOSUMDB and GOFLAGS=-insecure unset on purpose.
#   scepclient v2.3.0    micromdm/scep, MIT. The same.
#   estclient a464ba8    cisco/libest, BSD-3-Clause. The head of `main`
#                        (2022-09-22; there is no later release). It does NOT
#                        build against OpenSSL 3 — FIPS_mode() is gone — so it
#                        is linked statically against OpenSSL 1.1.1w, the last
#                        1.1.1 release, whose tarball is sha256-checked too.
#                        `--disable-safec` (safeclib is not packaged);
#                        `--with-uriparser-dir` because without uriparser it
#                        ignores `--path-seg`, the EST label; and
#                        `--allow-multiple-definition` because its example
#                        client and its library both define
#                        ossl_dump_ssl_errors().
#   sscep cb3e539        certnanny, BSD-style. The head of `master`
#                        (2024-08-14): v0.10.0 (2021) cannot GetCert or GetCRL
#                        from a CA with a separate RA, fixed upstream in
#                        354acb8 after the tag. Built against the base's
#                        OpenSSL 3.
#
# AND TWO MORE SCEP CLIENTS (#249, #250, 2026-09-26):
#
#   certmonger 0.79.21   Red Hat, GPL-2.0+. The certificate-tracking daemon
#                        and its scep-submit helper, from Ubuntu 26.04's own
#                        package (universe), fetched from the archive's pool
#                        and held to its sha256 before apt installs it and
#                        its dependencies. Run, never vendored. Installed in
#                        the runner, below, because the job starts the daemon
#                        itself on a private socket (no D-Bus).
#   jscep 3.0.1          MIT (its pom; the ticket said Apache-2.0). A Java
#                        LIBRARY, so tests/tools/jscep-driver is a thin
#                        command line over it, built in the `enroll-java`
#                        stage: Maven resolves the jars, build.sh holds each
#                        to jars.sha256 and compiles the driver, and jlink
#                        makes a runtime of only the modules it uses — the
#                        runner gets that, the jars and the licences, and
#                        no JDK or Maven.
#   keycloak-authz-client 26.0.12  Apache-2.0. Keycloak's UMA 2.0 client
#                        and resource-server LIBRARY, the independent peer
#                        of tests/protocol/sts_uma.js (#1196): a thin command
#                        line over it, tests/tools/keycloak-uma-driver, built
#                        in the `uma-java` stage exactly as jscep's is.
#   wss4j-ws-security-dom 4.0.3  Apache-2.0. Apache WSS4J's DOM
#                        WS-Security engine, the independent peer a WS-Trust
#                        message this service signs or encrypts is held to
#                        (#1917, #1918): tests/tools/wss4j-driver, built in
#                        the `wss4j-java` stage exactly as jscep's is.
#
# NOTHING OF THEIRS IS VENDORED: each is fetched from its publisher at build
# time, each archive is held to a sha256 here, and a GitHub archive of a
# commit is byte-stable. Their licences are copied beside the binaries, into
# /opt/enroll-clients/licenses, since the image redistributes them.
# STAGES rather than layers of the runner so that the compilers, OpenSSL 1.1
# and the Go toolchain stay out of it; the legacy builder (no BuildKit here)
# builds every stage every time the cache misses, and each is cached like
# any other layer. tests/CLAUDE.md, *THE CERTIFICATE ENROLLMENT CLIENTS*,
# argues why here rather than a compose profile.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# THE THIRD-PARTY TEST CORPORA, BY DIGEST (#253, 2026-09-26). Five corpora
# this image used to fetch on nearly every build — the schemas, x509-limbo,
# NIST PKITS, the W3C XML security interop cases and Wycheproof with ACVP —
# come out of ONE image built by tests/corpora/Dockerfile (the same fetch
# scripts, the same sha256 checks) and kept PRIVATE on GitHub Container
# Registry. A build needs `docker login ghcr.io` with read:packages; CI logs
# in with GITHUB_TOKEN. Pinned by DIGEST, so what a run reads is exactly
# what was verified when the image was built; tests/tools/build-corpora-image.sh
# rebuilds it after a pin changes and rewrites this line.
# ---------------------------------------------------------------------------
# THE MAVEN DRIVERS' DEPENDENCIES, FROM THE ghcr.io MIRROR (#2264,
# 2026-11-30). Which stage the three Maven stages below mount at /maven-deps:
#   maven-deps-none  (the default) an EMPTY stage, so build.sh resolves
#                    ONLINE, with retry and backoff (tests/tools/maven-resolve.sh);
#   maven-deps       a NAMED BUILD CONTEXT, docker-image://<IMAGE_MIRROR>/
#                    maven-deps:<hash>, whose /m2 holds every dependency and
#                    plugin they resolve, so they build with `mvn -o` and make
#                    no request to Maven Central.
# A launcher passes `maven-deps` only after tests/tools/maven-deps.sh has seen
# the image for this tree's hash; it is the hash script that names both the
# arg and the context (`build-flags`, `compose-env`). A context no FROM names
# is never resolved, so compose can always carry it — the arg decides.
ARG STS_MAVEN_DEPS=maven-deps-none
# ---------------------------------------------------------------------------
# THE apt STAGES, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09). Every
# `apt-get install` in this file is in a stage called `<name>-apt`, and the
# stage that needs the packages is `FROM` one of these ARGs. Each defaults to
# its `-apt` stage, so a plain `docker build` installs from the Ubuntu or
# Debian mirror in-line, as it always did. A launcher that has SEEN the
# stage's result published as ghcr.io/rcbj/iya-sts/mirror/apt/tests-<name>:
# <hash> passes `apt-tests-<name>`, a named context naming that image, and
# the build reaches no apt mirror — CI's builds kept dying on "Mirror sync
# in progress?". tests/tools/dependency-images.sh computes the hash and
# decides (`build-flags`, `compose-env`), .github/apt-images.txt lists the
# stages,
# tests/CLAUDE.md, *THE apt STAGES*, argues it. Each install is retried:
# five tries per file inside apt (Acquire::Retries), four whole attempts a
# minute apart outside it.
# ---------------------------------------------------------------------------
ARG STS_APT_TESTS_OID4VC_WALLET=oid4vc-wallet-apt
ARG STS_APT_TESTS_ENROLL_C=enroll-c-apt
ARG STS_APT_TESTS_SAMBA_KRB5=samba-krb5-apt
ARG STS_APT_TESTS_HEIMDAL=heimdal-apt
ARG STS_APT_TESTS_RUNNER=runner-apt
# ---------------------------------------------------------------------------
# AND THE npm STAGES, THE SAME WAY (#2854, 2026-12-17). Every `npm ci` and
# `npm install` this file runs against the registry is in a stage called
# `<name>-npm`, and what needs its result takes it from the stage one of
# these ARGs selects: the `-npm` stage itself by default (the registry,
# in-line, retried four times a minute apart), or
# ghcr.io/rcbj/iya-sts/mirror/npm/tests-<name>:<hash> when a launcher has
# seen it, under the `npm-tests-<name>` context. .github/npm-images.txt
# lists them; the hash covers each stage's lockfiles (or its pinned script
# and checksums) and its base, so a test edit moves none of them.
# ---------------------------------------------------------------------------
ARG STS_NPM_TESTS_RUNNER=runner-npm
ARG STS_NPM_TESTS_PKCS11JS=pkcs11js-npm
ARG STS_NPM_TESTS_VC_SUITES=vc-suites-npm
ARG STS_NPM_TESTS_BISCUIT_SAMPLES=biscuit-samples-npm
# ---------------------------------------------------------------------------
# AND EVERY OTHER DOWNLOAD, THE SAME WAY AGAIN (#2854, phase 2, 2026-12-17).
# Each stage below that fetches something that is neither an apt package
# nor an npm one — a tarball held to its sha256 and built (OpenSSL, libest,
# sscep, Samba, Heimdal and its curl, the two wallets), a Go module through
# the Go proxy (lego, scepclient, scim2/test-suite), node's release tarball,
# Chrome for Testing, the hash-pinned pip venvs and tlsfuzzer — is called
# `<name>-fetch`, and what needs its result takes it from the stage one of
# these ARGs selects: the `-fetch` stage itself by default (in-line, every
# fetch retried four times a minute apart), or
# ghcr.io/rcbj/iya-sts/mirror/fetch/tests-<name>:<hash> when a launcher has
# seen it, under the `fetch-tests-<name>` context. .github/fetch-images.txt
# lists them; the hash covers each stage's text (its versions, URLs and
# checksums), the files it copies, and its base: a mirrored image's digest,
# or the tag of the apt image it is built on. tests/fetch_images.js holds
# that no fetch in this file is outside a `-fetch`, `-apt` or `-npm` stage.
# ---------------------------------------------------------------------------
ARG STS_FETCH_TESTS_ENROLL_GO=enroll-go-fetch
ARG STS_FETCH_TESTS_EUDI_WALLET=eudi-wallet-fetch
ARG STS_FETCH_TESTS_OID4VC_WALLET=oid4vc-wallet-fetch
ARG STS_FETCH_TESTS_ENROLL_C=enroll-c-fetch
ARG STS_FETCH_TESTS_SCIM2_TEST_SUITE=scim2-test-suite-fetch
ARG STS_FETCH_TESTS_SAMBA_KRB5=samba-krb5-fetch
ARG STS_FETCH_TESTS_HEIMDAL=heimdal-fetch
ARG STS_FETCH_TESTS_NODE=node-fetch
ARG STS_FETCH_TESTS_CHROME=chrome-fetch
ARG STS_FETCH_TESTS_PYTHON=python-fetch
ARG STS_CORPORA_IMAGE=ghcr.io/rcbj/iya-sts-test-corpora@sha256:36f60adcffd341180f7a9185712b90e6cc2ac3eb9321e68ca79278db9a8f7d36
FROM ${STS_CORPORA_IMAGE} AS corpora

FROM golang:1.26.8-bookworm AS enroll-go-fetch
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
# RETRIED, AND WITH `direct` BEHIND THE PROXY (2026-11-14). Two of ten CI
# builds sampled died here on a stream error from proxy.golang.org or
# sum.golang.org (runs 41108435039, 40736293033), which is the network and
# not the tree. `direct` fetches from the module's own repository when the
# proxy will not answer; either way every module is still checked against
# sum.golang.org, which GONOSUMDB stays unset for. Five tries, the wait
# growing; a fifth failure fails the stage as it always did.
ENV GOPROXY=https://proxy.golang.org,direct
RUN for try in 1 2 3 4 5; do \
      go install github.com/go-acme/lego/v5@v5.5.2 \
      && go install github.com/micromdm/scep/v2/cmd/scepclient@v2.3.0 \
      && break; \
      echo "go install failed (try ${try} of 5)" >&2; \
      [ "${try}" -lt 5 ] || exit 1; \
      sleep $(( try * 15 )); \
    done \
 && mkdir -p /out/licenses \
 && cp /go/bin/lego /go/bin/scepclient /out/ \
 && cp /go/pkg/mod/github.com/go-acme/lego/v5@v5.5.2/LICENSE \
       /out/licenses/lego.LICENSE \
 && cp /go/pkg/mod/github.com/micromdm/scep/v2@v2.3.0/LICENSE \
       /out/licenses/micromdm-scep.LICENSE \
 && /out/lego --version
FROM ${STS_FETCH_TESTS_ENROLL_GO} AS enroll-go

# THE EUDI-DEV WALLET (#668): a real OpenID4VCI and OpenID4VP wallet with a
# web UI, which tests/protocol/sts_eudi_wallet_portal.js runs as a child
# process beside the browser and drives the user portal with. Built from
# rcbj's fork, rcbj/eudi-dev, at a commit on its `main` (the fork is the
# source; nothing is ever sent upstream), as its own Dockerfile builds it:
# the archive by sha256, a static binary, the version stamped in. A bump is
# the commit, its archive's sha256 and nothing else.
#
# Retried whole, four times a minute apart (#2854): `go build` fetches the
# modules through the Go proxy, which curl's own retries do not cover.
FROM golang:1.26.8-bookworm AS eudi-wallet-fetch
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
ENV EUDI_DEV_COMMIT=c48269ec315bd21aa0b8d3d121934b2d0d268f3e
ENV EUDI_DEV_SHA256=08008ea9a1e5083a0adc90c41e989bbedd2e9fe566695ed38da20463ebc97f93
RUN for i in 1 2 3 4; do \
      rm -rf /tmp/eudi-dev.tgz /usr/src/eudi-dev-${EUDI_DEV_COMMIT} /out; \
      curl -fsSL --retry 5 --retry-all-errors -o /tmp/eudi-dev.tgz \
        https://github.com/rcbj/eudi-dev/archive/${EUDI_DEV_COMMIT}.tar.gz \
      && echo "${EUDI_DEV_SHA256}  /tmp/eudi-dev.tgz" | sha256sum -c - \
      && mkdir -p /usr/src && tar xzf /tmp/eudi-dev.tgz -C /usr/src \
      && (cd /usr/src/eudi-dev-${EUDI_DEV_COMMIT} \
          && go build -ldflags "-s -w -X github.com/eudi-dev/eudi-dev/v3/cmd.Version=${EUDI_DEV_COMMIT}" \
               -o /out/eudi . \
          && mkdir -p /out/licenses \
          && cp LICENSE /out/licenses/eudi-dev.LICENSE) \
      && echo "${EUDI_DEV_COMMIT}" > /out/COMMIT \
      && /out/eudi wallet --help >/dev/null \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_FETCH_TESTS_EUDI_WALLET} AS eudi-wallet

# THE NATIVE OID4VC WALLET (#694): rcbj/oid4vc-wallet, a Linux desktop wallet
# whose command line (`accept`, `present --approve|--refuse`, `self-issued`,
# its #10) redeems an offer and answers OpenID4VP and SIOPv2 requests with no
# window, no session bus and no desktop key ring. tests/protocol/
# sts_oid4vc_wallet.js runs it as a child, with a throwaway HOME and its
# storage key in a file (OID4VC_WALLET_KEY_FILE). Built at a pinned commit of
# its `main`, the archive by sha256, as #668's stage above builds eudi-dev; a
# bump is the commit and its archive's sha256 and nothing else.
#   * libudev-dev and libpcsclite-dev are for the security-key code (FIDO2
#     over USB HID, PIV over PC/SC), linked whether or not a key is ever
#     used; the runner needs only libudev1 and libpcsclite1. D-Bus is
#     vendored by the crate, and the window's X11 and GL are opened at run
#     time, only by `--ui`, which no job passes.
#   * rust-toolchain.toml says `stable`, which rustup would go and download
#     over the 1.97 this image carries: it is removed, so the build is the
#     image's toolchain and nothing is fetched but the locked crates.
#   * GIT_COMMIT and BUILD_NUMBER are what build.rs stamps into `--version`
#     (an archive has no .git to read them from).
FROM rust:1.97-bookworm AS oid4vc-wallet-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           libudev-dev libpcsclite-dev pkg-config \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

# Its fetch stage is built on that apt stage's image (`apt:` in its row of
# .github/fetch-images.txt), and retried whole like every other: cargo
# fetches the locked crates from crates.io. The crates and the build tree
# are removed once the binary is out, so the published image is the apt
# image and /out.
FROM ${STS_APT_TESTS_OID4VC_WALLET} AS oid4vc-wallet-fetch
ENV OID4VC_WALLET_COMMIT=616d059cb0a6bb19b9a5e9cd64ccc9354286664d
ENV OID4VC_WALLET_SHA256=f34c36434f1510534a40c09242a345a57e4635b516d69a8a18b6f2c3fbb7bab8
RUN for i in 1 2 3 4; do \
      rm -rf /tmp/oid4vc-wallet.tgz \
        /usr/src/oid4vc-wallet-${OID4VC_WALLET_COMMIT} /out; \
      curl -fsSL --retry 5 --retry-all-errors -o /tmp/oid4vc-wallet.tgz \
        https://github.com/rcbj/oid4vc-wallet/archive/${OID4VC_WALLET_COMMIT}.tar.gz \
      && echo "${OID4VC_WALLET_SHA256}  /tmp/oid4vc-wallet.tgz" \
         | sha256sum -c - \
      && mkdir -p /usr/src && tar xzf /tmp/oid4vc-wallet.tgz -C /usr/src \
      && (cd /usr/src/oid4vc-wallet-${OID4VC_WALLET_COMMIT} \
          && rm -f rust-toolchain.toml \
          && GIT_COMMIT=${OID4VC_WALLET_COMMIT} \
             BUILD_NUMBER=${OID4VC_WALLET_COMMIT} \
             cargo build --release --locked --bin oid4vc-wallet \
          && mkdir -p /out/licenses \
          && cp target/release/oid4vc-wallet /out/ \
          && cp LICENSE /out/licenses/oid4vc-wallet.LICENSE) \
      && echo "${OID4VC_WALLET_COMMIT}" > /out/COMMIT \
      && /out/oid4vc-wallet --version \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /tmp/oid4vc-wallet.tgz \
      /usr/src/oid4vc-wallet-${OID4VC_WALLET_COMMIT} \
      /usr/local/cargo/registry
FROM ${STS_FETCH_TESTS_OID4VC_WALLET} AS oid4vc-wallet

FROM ubuntu:latest AS enroll-c-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           ca-certificates curl gcc make perl autoconf automake libtool \
           pkg-config libc6-dev liburiparser-dev libssl-dev \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

# The three C clients' fetch stage, on their apt stage's image; each
# download retried whole, four times a minute apart, from a clean tree.
FROM ${STS_APT_TESTS_ENROLL_C} AS enroll-c-fetch
WORKDIR /build
ENV OPENSSL_SHA256=cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8
ENV LIBEST_COMMIT=a464ba8a66717419ba71d289ef82c7b2315b2006
ENV LIBEST_SHA256=2e5c46610f6a3c12c1916c8a84de77421a88c9722e776e862a716f4a48220f2a
ENV SSCEP_COMMIT=cb3e539818fdab46bf3812f44730d0999d3cc9b3
ENV SSCEP_SHA256=98eeb34e1bba453f6457d1f716a8694f15e1b4bd353bbd54ad6e0a3125099026
RUN for i in 1 2 3 4; do \
      rm -rf /build/openssl.tgz /build/openssl-1.1.1w; \
      curl -fsSL --retry 5 --retry-all-errors -o openssl.tgz \
        https://www.openssl.org/source/openssl-1.1.1w.tar.gz \
      && echo "${OPENSSL_SHA256}  openssl.tgz" | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && tar xzf openssl.tgz && cd openssl-1.1.1w \
 && ./config --prefix=/opt/openssl11 no-shared no-tests \
 && make -j"$(nproc)" >/dev/null && make install_sw >/dev/null
RUN for i in 1 2 3 4; do \
      rm -rf /build/libest.tgz; \
      curl -fsSL --retry 5 --retry-all-errors -o libest.tgz \
        https://github.com/cisco/libest/archive/${LIBEST_COMMIT}.tar.gz \
      && echo "${LIBEST_SHA256}  libest.tgz" | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && tar xzf libest.tgz && cd libest-${LIBEST_COMMIT} \
 && ./configure --prefix=/opt/libest --with-ssl-dir=/opt/openssl11 \
      --disable-safec --with-uriparser-dir=/usr --enable-static \
      --disable-shared LDFLAGS="-Wl,--allow-multiple-definition" \
      LIBS="-ldl -lpthread" >/dev/null \
 && make -j"$(nproc)" >/dev/null && make install >/dev/null \
 && mkdir -p /out/licenses && cp /opt/libest/bin/estclient /out/ \
 && cp LICENSE /out/licenses/libest.LICENSE
RUN for i in 1 2 3 4; do \
      rm -rf /build/sscep.tgz; \
      curl -fsSL --retry 5 --retry-all-errors -o sscep.tgz \
        https://github.com/certnanny/sscep/archive/${SSCEP_COMMIT}.tar.gz \
      && echo "${SSCEP_SHA256}  sscep.tgz" | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && tar xzf sscep.tgz && cd sscep-${SSCEP_COMMIT} \
 && (./bootstrap.sh || autoreconf -fi) >/dev/null \
 && ./configure --prefix=/opt/sscep >/dev/null \
 && make -j"$(nproc)" >/dev/null && cp sscep /out/ \
 && cp COPYING /out/licenses/sscep.COPYING
FROM ${STS_FETCH_TESTS_ENROLL_C} AS enroll-c

# THE DEPS IMAGE OR NOTHING (#2264): STS_MAVEN_DEPS above. The empty stage
# is what a build gets when the deps image for these poms is not published
# yet — a pull request that changes one, or a bare `docker build` — and its
# mount is an empty directory, which tests/tools/maven-resolve.sh reads as
# "go online". It is never an error to be without it; it is only slower and
# exposed to Central's rate limit again.
FROM scratch AS maven-deps-none
FROM ${STS_MAVEN_DEPS} AS maven-m2

# jscep, THROUGH ITS DRIVER (#250): see the header and
# tests/tools/jscep-driver/build.sh, which argues every step. The Maven image
# is pinned by tag; what reaches the runner is pinned by sha256. The Maven
# image's tag is one input of the deps image's hash (tests/tools/maven-deps.sh),
# and all three stages must name the same one: tests/maven_deps_image.js.
# The mount is read-write with its writes discarded: Maven writes tracking
# files into a repository even offline.
FROM maven:3.9.16-eclipse-temurin-21-noble AS enroll-java
COPY tests/tools/maven-resolve.sh /usr/src/maven-resolve.sh
COPY tests/tools/jscep-driver /usr/src/jscep-driver
RUN --mount=type=bind,from=maven-m2,target=/maven-deps,rw \
    /usr/src/jscep-driver/build.sh /usr/src/jscep-driver /out/jscep

# KEYCLOAK'S UMA 2.0 CLIENT, THROUGH ITS DRIVER (#1196): see the header and
# tests/tools/keycloak-uma-driver/build.sh — jscep's arrangement, a stage of
# its own so that neither rebuilds the other.
FROM maven:3.9.16-eclipse-temurin-21-noble AS uma-java
COPY tests/tools/maven-resolve.sh /usr/src/maven-resolve.sh
COPY tests/tools/keycloak-uma-driver /usr/src/keycloak-uma-driver
RUN --mount=type=bind,from=maven-m2,target=/maven-deps,rw \
    /usr/src/keycloak-uma-driver/build.sh /usr/src/keycloak-uma-driver \
      /out/keycloak-uma

# APACHE WSS4J, THROUGH ITS DRIVER (#1917, #1918): see the header and
# tests/tools/wss4j-driver/build.sh — jscep's arrangement, a stage of its
# own so that neither rebuilds the other.
FROM maven:3.9.16-eclipse-temurin-21-noble AS wss4j-java
COPY tests/tools/maven-resolve.sh /usr/src/maven-resolve.sh
COPY tests/tools/wss4j-driver /usr/src/wss4j-driver
RUN --mount=type=bind,from=maven-m2,target=/maven-deps,rw \
    /usr/src/wss4j-driver/build.sh /usr/src/wss4j-driver /out/wss4j

# THE SECOND SCIM HARNESS, COMPILED IN A STAGE OF ITS OWN (#206).
# scim2/test-suite is Go, and a Go toolchain in the runner image would be
# ~600 MB for one binary; so it is fetched at a pinned commit, checked by
# sha256 and compiled here, and the runner below copies only the binary, its
# LICENSE and its COMMIT. tests/scim-conformance/build-test-suite.sh argues
# the pin; tests/CLAUDE.md, *The SCIM conformance harnesses*, is the
# provenance. The golang image is Debian, whose glibc is older than
# ubuntu:latest's, so the binary (cgo, for a store only its built-in server
# uses) runs in the runner unchanged.
# THE W3C VERIFIABLE CREDENTIALS AND DID TEST SUITES (#194-#199), each
# fetched at a pinned commit, checked by sha256 and installed from its own
# lockfile by tests/vc-suites/fetch-suites.sh (which argues the pins and why
# the suites' `pretest` is not run). A stage of their own, on the same node
# as the runner, because the install needs git (two lockfile dependencies
# are GitHub commits) and the runner has none; the runner copies only
# /opt/vc-suites. Several carry test PRIVATE keys, which is why they are
# fetched here and never committed. tests/CLAUDE.md, *The W3C VC and DID
# suites*, is the provenance.
#
# Retried whole, four times a minute apart (#2854): the script fetches with
# curl's own retries, but its seven `npm ci` had none, and it starts each
# suite afresh, so a second try over the first one's remains is clean.
FROM node:24.22.1-bookworm AS vc-suites-npm
COPY tests/vc-suites/fetch-suites.sh /usr/src/fetch-suites.sh
RUN for i in 1 2 3 4; do \
      rm -rf /opt/vc-suites; \
      /usr/src/fetch-suites.sh /opt/vc-suites && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_NPM_TESTS_VC_SUITES} AS vc-suites

# THE BISCUIT CONFORMANCE SAMPLES (#2413), biscuit-auth/biscuit's
# samples/current/ at a pinned commit, each file checked against
# tests/tools/biscuit-samples.sha256. Never committed: samples.json carries
# the samples' root private key. tests/biscuit_native_*.js read them.
# No npm in it: a download stage on the node image, taken with the npm
# stages because it is one more fetch every build of this file made (#2854),
# and retried whole like them.
FROM node:24.22.1-bookworm AS biscuit-samples-npm
COPY tests/tools/fetch-biscuit-samples.sh tests/tools/biscuit-samples.sha256 /usr/src/
RUN for i in 1 2 3 4; do \
      rm -rf /opt/biscuit-samples; \
      /usr/src/fetch-biscuit-samples.sh /usr/src/biscuit-samples.sha256 \
        /opt/biscuit-samples && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_NPM_TESTS_BISCUIT_SAMPLES} AS biscuit-samples

# Its fetch stage (#2854): the archive and `go test -c`'s modules, retried
# whole, four times a minute apart, from a clean destination.
FROM golang:1.26 AS scim2-test-suite-fetch
COPY tests/scim-conformance/build-test-suite.sh /usr/src/build-test-suite.sh
RUN for i in 1 2 3 4; do \
      rm -rf /opt/scim2-test-suite; \
      /usr/src/build-test-suite.sh /opt/scim2-test-suite && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_FETCH_TESTS_SCIM2_TEST_SUITE} AS scim2-test-suite

# THE KERBEROS INTEROPERABILITY HARNESSES (#204, #205), each built from a
# pinned upstream source in a stage of its own, on the runner's own base so
# the libraries and the Python they link against are the runner's.
#
#   * SAMBA 4.25.0 (GPL-3.0, NEVER VENDORED): the release tarball, checked by
#     sha256, built into /opt/samba for its raw Kerberos KDC tests,
#     python/samba/tests/krb5 — tests/protocol/sts_kerberos_samba.js runs them
#     through tests/kerberos-interop/samba_krb5_driver.py. The distribution's
#     python3-samba ships the bindings without that test tree, and the tree
#     must match the bindings it imports, so both come from one tarball. The
#     build deps are the subset of Samba's own bootstrap/generated-dists/
#     ubuntu2604 list a build without CUPS, PAM, GlusterFS, Ceph and gpgme
#     needs.
#   * HEIMDAL (BSD-3-Clause) at a pinned master commit — 7.8.0, the last
#     release, has no gss-token — and curl 8.16.0, the last curl that builds
#     against Heimdal's GSSAPI, into /opt/heimdal, for
#     tests/protocol/sts_kerberos_heimdal.js. Nothing of it goes on the PATH:
#     the runner's kinit is MIT's.
#
# tests/kerberos-interop/build-*.sh pin, check and build; tests/CLAUDE.md,
# *The Kerberos interoperability harnesses*, is the provenance. About twenty
# minutes on a cold build, cached after that.
FROM ubuntu:latest AS samba-krb5-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           ca-certificates curl gcc g++ make perl bison flex pkg-config python3 \
           python3-dev libparse-yapp-perl python3-cryptography python3-pyasn1 \
           python3-dnspython python3-markdown python3-iso8601 libgnutls28-dev \
           libjansson-dev libarchive-dev libacl1-dev libattr1-dev libblkid-dev \
           libbsd-dev libcap-dev libldap2-dev liblmdb-dev libpopt-dev \
           libreadline-dev libtasn1-dev libtasn1-bin libtirpc-dev uuid-dev \
           zlib1g-dev libicu-dev libdbus-1-dev libkeyutils-dev libutf8proc-dev \
           libcrypt-dev libevent-dev liburing-dev libncurses-dev \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

# The two builds are `-fetch` stages (#2854) on their apt stages' images,
# each retried whole, four times a minute apart: the scripts fetch first,
# so a download that fails costs a minute, and a second try starts from an
# empty prefix.
FROM ${STS_APT_TESTS_SAMBA_KRB5} AS samba-krb5-fetch
COPY tests/kerberos-interop/build-samba.sh /usr/src/build-samba.sh
RUN for i in 1 2 3 4; do \
      rm -rf /opt/samba; \
      /usr/src/build-samba.sh /opt/samba && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_FETCH_TESTS_SAMBA_KRB5} AS samba-krb5

FROM ubuntu:latest AS heimdal-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           ca-certificates curl gcc g++ make perl python3 autoconf automake \
           libtool pkg-config bison flex libssl-dev libdb-dev libncurses-dev \
           libedit-dev libsqlite3-dev libcap-ng-dev xz-utils texinfo \
           libjson-c-dev libjson-perl comerr-dev ss-dev zlib1g-dev \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

FROM ${STS_APT_TESTS_HEIMDAL} AS heimdal-fetch
COPY tests/kerberos-interop/build-heimdal.sh /usr/src/build-heimdal.sh
RUN for i in 1 2 3 4; do \
      rm -rf /opt/heimdal; \
      /usr/src/build-heimdal.sh /opt/heimdal && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_FETCH_TESTS_HEIMDAL} AS heimdal

# ---------------------------------------------------------------------------
# THE PKCS#11 BINDING (#1955 P8), for `tests/pkcs11_kek.js` and
# `tests/pkcs11_signing.js`'s SoftHSM2 halves. `pkcs11js` is a native addon
# (node-gyp) and the final stage below carries no compiler, so it is built
# here, on the node the service image runs, and copied in; N-API keeps the
# binary good on the final stage's node. It is NOT one of the tests' own
# dependencies (tests/package.json): the service treats it as an optional
# peer, loaded lazily, and so does the test — from /opt/pkcs11js, where the
# service's own require cannot reach it by accident.
# ---------------------------------------------------------------------------
#
# Its stage is `pkcs11js-npm` and its image npm/tests-pkcs11js (#2854), on
# that same node image: there is no lockfile, so its tag is the stage's
# text (the pinned version) and the image's digest.
FROM node:24.22.1-bookworm AS pkcs11js-npm
RUN mkdir -p /opt/pkcs11js && cd /opt/pkcs11js \
 && npm init -y >/dev/null \
 && for i in 1 2 3 4; do \
      npm install --omit=dev pkcs11js@2.1.7 && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && npm cache clean --force
FROM ${STS_NPM_TESTS_PKCS11JS} AS pkcs11js

# ---------------------------------------------------------------------------
# THE RUNNER'S TWO node_modules TREES, FROM THEIR LOCKFILES (#2854,
# 2026-12-17). The final stage below argues why there are two, and copies
# them from `runner-modules`: this stage in-line, or its image
# (npm/tests-runner) when a launcher has seen one. It copies only what the
# installs read — the two package.json and package-lock.json, .npmrc, and
# node-ldapjs whole, since the lockfile links ldapjs and five @ldapjs
# packages to its directories — so editing a test moves no tag.
#
# **ON THE SLIM NODE IMAGE, NOT ON THE RUNNER'S UBUNTU**, the same node
# (24.22.1) and npm as the runner's nvm install, because NOTHING IN EITHER
# INSTALL IS COMPILED: of the install scripts these two installs run,
# dtrace-provider's `node-gyp rebuild` has never built here (the runner has
# no `make`; this image has no Python), falling into its own suppressor as
# its README intends, protobufjs's prints a warning, esbuild's checks the
# binary its platform package brought, and @scarf/scarf's reports a
# download. So the files are the runner's own install's, less the Makefiles
# node-gyp left in dtrace-provider/build before it failed, and less the
# node headers it downloaded to do so. tests/npm_images.js holds each
# lockfile's install scripts to that list: a package that compiles must be
# built on the runner's base, and adding one fails there first.
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm-slim AS runner-npm
WORKDIR /usr/src/sts
COPY package.json package-lock.json .npmrc ./
COPY node-ldapjs ./node-ldapjs
RUN if [ ! -f node-ldapjs/package.json ]; then \
      echo "node-ldapjs/ is EMPTY in the build context. It is a git submodule," >&2; \
      echo "and this repository is itself one, so it needs:" >&2; \
      echo "    git submodule update --init --recursive" >&2; \
      echo "Without it npm installs a package with no main and the jobs that" >&2; \
      echo "load the directory die with Cannot find module 'ldapjs'." >&2; \
      exit 1; \
    fi
RUN for i in 1 2 3 4; do \
      npm ci --omit=dev && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && npm cache clean --force
COPY tests/package.json tests/package-lock.json ./tests/
RUN for i in 1 2 3 4; do \
      npm ci --prefix ./tests && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && npm cache clean --force
FROM ${STS_NPM_TESTS_RUNNER} AS runner-modules

# ---------------------------------------------------------------------------
# THE RUNNER'S PACKAGES, EVERY ONE, IN ONE STAGE BELOW ITS BASE (2026-12-09).
#
# The final stage used to install them in ten RUNs spread down the file, each
# placed so that adding it rebuilt no Chrome or npm layer. They are all here
# now, in the order they were installed, and the final stage is
# `FROM ${STS_APT_TESTS_RUNNER}`: this stage in-line by default, or its result
# from ghcr.io (the header's *THE apt STAGES*), so that a CI build of the
# runner talks to no Ubuntu mirror at all. The cost is the layer cache on a
# workstation: a changed package list now rebuilds everything below it,
# which the published image makes a pull rather than a rebuild in CI. What
# each group is for is said beside it, and where the files that use it are
# copied in the final stage.
#
# The Samba and Heimdal runtime libraries are the one group that is not a
# fixed list: each build stage writes the packages its prefix links into
# RUNTIME_PACKAGES, and only that file is copied here. So this stage's image
# depends on those two stages' text and scripts, which is why
# .github/apt-images.txt names them for its hash.
# ---------------------------------------------------------------------------
FROM ubuntu:latest AS runner-apt

# Replace the shell with bash, as it always was: the nvm install that needed
# it is gone (#2854), and the RUNs of the final stage are bash's still.
RUN rm /bin/sh && ln -s /bin/bash /bin/sh

# apt-get update and apt-get install are ONE RUN on purpose, and splitting them
# apart breaks this build on a schedule nothing in this repository controls. A
# `RUN apt-get update` of its own is a LAYER, and Docker reuses it for as long
# as every instruction above it is unchanged — so the package index baked into
# that layer goes on naming versions that archive.ubuntu.com has already
# dropped from the pool, and every -updates/-security package in the list 404s
# at once. The step that fails is the INSTALL, which reads as a broken mirror
# and is not one. Joined, the two cannot disagree.
#
# WHAT EACH GROUP IS FOR:
#
#   curl, wget, unzip   fetched nvm and Chrome until #2854 (both come from
#                       `-fetch` stages now); kept, since a job may shell out
#                       to them and removing one is a change of its own.
#   ca-certificates     TLS to the download hosts; ubuntu:latest has it, and
#                       naming it means a slimmer base later cannot silently
#                       take it away.
#   libnss3 … xdg-utils Chrome's own shared-library dependencies. Chrome for
#                       Testing is a ZIP rather than a .deb, so nothing pulls
#                       them in for us: without them the browser exits before
#                       it prints anything and selenium reports only that the
#                       session could not be created.
#   fonts-liberation    metric-compatible Arial. The console job asserts
#                       nothing about geometry today, but a headless Chrome
#                       with NO font package at all renders boxes, and a
#                       screenshot taken to read a failure is then unreadable.
#
# Not --no-install-recommends, as it never was: Chrome's libraries came with
# their recommends, and nothing has shown which of those it uses.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install \
           curl \
           wget \
           unzip \
           jq \
           ca-certificates \
           fonts-liberation \
           libatomic1 \
           libasound2t64 \
           libatk-bridge2.0-0 \
           libgtk-4-1 \
           libnss3 \
           xdg-utils \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done

# A C COMPILER FOR build-native.sh (#40, 2026-09-21). See the service
# Dockerfile. libssl-dev (#2413): tests/biscuit_native_sanitized.js builds the
# Biscuit engine again as a standalone program under AddressSanitizer and
# UBSan, with its fuzzer, and a program (unlike the addon, which resolves
# against node's own OpenSSL) links the system libcrypto. Only this image has
# it.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           gcc libc6-dev libssl-dev \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*
# MIT KERBEROS FOR sts_kerberos_keytab.js (#59, 2026-09-22): `kinit -k -t`
# and `klist -k` against a keytab the service handed out, so the file is used
# by the client every other Kerberos deployment uses rather than only by this
# suite's own. Noninteractive, because the package otherwise asks for a
# default realm. krb5-pkinit (#179) is MIT's PKINIT plugin, for `kinit -X
# X509_user_identity=` and `kinit -n` in sts_kerberos_pkinit.js.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           krb5-user krb5-pkinit \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*
# THE CERTIFICATE ENROLLMENT CLIENTS (#207-#211): python3 and its venv for
# certbot (and for the SCIM harness and schemathesis below), liburiparser1,
# estclient's one shared library beyond libc, and the `openssl` command the
# jobs make their keys and requests with at run time. sscep links the base's
# OpenSSL 3, which ca-certificates already brought in.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           python3 python3-venv liburiparser1 openssl \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*
# The native OID4VC wallet (#694): the two shared libraries it links beyond
# libc (its security-key code).
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           libudev1 libpcsclite1 \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*
# THE PUBLISHED XML SCHEMAS (#188): libxml2's `xmllint`.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           libxml2-utils \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*
# THE KERBEROS INTEROPERABILITY HARNESSES (#204, #205): the shared libraries
# the Samba and Heimdal prefixes link — the packages each build stage wrote
# into its prefix's RUNTIME_PACKAGES, so the list is what was linked on this
# base rather than a hand-kept one — with the three Python modules Samba's
# tests import. The prefixes themselves are copied in the final stage.
COPY --from=samba-krb5 /opt/samba/RUNTIME_PACKAGES /tmp/runtime-packages/samba
COPY --from=heimdal /opt/heimdal/RUNTIME_PACKAGES /tmp/runtime-packages/heimdal
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           $(cat /tmp/runtime-packages/samba /tmp/runtime-packages/heimdal \
             | sort -u) \
           python3-cryptography python3-pyasn1 python3-dnspython \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/* /tmp/runtime-packages
# THE LAST TWO SCEP CLIENTS (#249): certmonger is Ubuntu's own package,
# pinned by its archive path and sha256 and installed with apt so its
# libraries come from the same release; its postinst cannot start a service
# in a container and does not need to — the job runs the daemon.
ENV CERTMONGER_DEB=certmonger_0.79.21-1_amd64.deb
ENV CERTMONGER_SHA256=75180fdc2eef1d94f1dfe63703671ed599fe58b654257fb8a792153481ec842e
RUN curl -fsSL --retry 5 --retry-all-errors -o /tmp/${CERTMONGER_DEB} \
        http://archive.ubuntu.com/ubuntu/pool/universe/c/certmonger/${CERTMONGER_DEB} \
 && echo "${CERTMONGER_SHA256}  /tmp/${CERTMONGER_DEB}" | sha256sum -c - \
 && for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           /tmp/${CERTMONGER_DEB} \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/* /tmp/${CERTMONGER_DEB} \
 && certmonger -v && test -x /usr/lib/certmonger/scep-submit
# SOFTHSM2 (#1955 P8): a software PKCS#11 token, so the HSM key-encryption key
# and HSM signing keys are exercised against a real module as well as the
# fake one. The binding is copied in the final stage.
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           softhsm2 \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# THE RUNNER'S NODE, FROM NODE'S OWN RELEASE TARBALL (#2854, 2026-12-17).
#
# Until this day the final stage ran nvm's install script, fetched live from
# raw.githubusercontent.com, and `nvm install`, which downloads this same
# tarball and checks it against nodejs.org's SHASUMS256.txt. That is all nvm
# contributed: nothing in the repository sources nvm.sh or reads NVM_DIR's
# aliases. So the tarball is fetched here, held to the sha256 that
# SHASUMS256.txt publishes for it, and unpacked where nvm put it, every file
# as nvm left it (tests/CLAUDE.md, *THE fetch STAGES*, records the
# comparison); the runner loses nvm.sh, its alias directory and the two
# lines nvm wrote into /root/.bashrc. On the node image because it has curl
# and xz. A bump is NODE_VERSION, the sha256, and the final stage's
# NODE_VERSION, which the final stage checks against the binary.
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm AS node-fetch
ENV NODE_VERSION=24.22.1
ENV NODE_SHA256=6c172a9ab6718f7b801fb5a7bd486af2ee5e32758086a04b84fcce2aa77095e6
RUN for i in 1 2 3 4; do \
      rm -rf /tmp/node.txz /usr/local/nvm; \
      curl -fsSL --retry 5 --retry-all-errors -o /tmp/node.txz \
        https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz \
      && echo "${NODE_SHA256}  /tmp/node.txz" | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && mkdir -p /usr/local/nvm/versions/node/v${NODE_VERSION} \
 && tar -xJf /tmp/node.txz --strip-components 1 --no-same-owner \
      -C /usr/local/nvm/versions/node/v${NODE_VERSION} \
 && rm /tmp/node.txz \
 && /usr/local/nvm/versions/node/v${NODE_VERSION}/bin/node -v
FROM ${STS_FETCH_TESTS_NODE} AS node

# ---------------------------------------------------------------------------
# CHROME FOR TESTING AND ITS CHROMEDRIVER (#2854): the two archives, each
# held to a sha256 pinned here (Google publishes none beside them; each was
# checked against the MD5 the bucket reports for it when it was pinned),
# unpacked on the node image, which has curl and unzip. The final stage
# copies them in and argues the version.
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm AS chrome-fetch
ENV CHROME_VERSION=152.0.7977.64
ENV CHROME_SHA256=8b592f066af71f054aab2cc80fc26f73c775c6d44ebb99d16ade924b24756c2e
ENV CHROMEDRIVER_SHA256=2457e3d1e204ca712d650e1f13c2b524270682471e371b4750fdbe4f15c1f2dc
WORKDIR /build
RUN for i in 1 2 3 4; do \
      rm -f chrome-linux64.zip chromedriver-linux64.zip; \
      curl -fsSL --retry 5 --retry-all-errors -o chrome-linux64.zip \
        https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64/chrome-linux64.zip \
      && curl -fsSL --retry 5 --retry-all-errors -o chromedriver-linux64.zip \
        https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64/chromedriver-linux64.zip \
      && echo "${CHROME_SHA256}  chrome-linux64.zip" | sha256sum -c - \
      && echo "${CHROMEDRIVER_SHA256}  chromedriver-linux64.zip" \
         | sha256sum -c - \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && unzip -q chrome-linux64.zip \
 && mv chrome-linux64 /opt/chrome \
 && mkdir -p /opt/chromedriver \
 && unzip -q -j -d /opt/chromedriver chromedriver-linux64.zip \
      chromedriver-linux64/chromedriver \
 && rm chrome-linux64.zip chromedriver-linux64.zip
FROM ${STS_FETCH_TESTS_CHROME} AS chrome

# ---------------------------------------------------------------------------
# THE PYTHON HARNESSES' VENVS (#2854): certbot (#207), scim2-tester (#206),
# schemathesis (#1299) and tlsfuzzer with tlslite-ng (#212), each
# hash-pinned (--require-hashes) as before, built ON THE RUNNER'S OWN apt
# IMAGE — a venv points at the interpreter that made it (/usr/bin/python3,
# and its version in pyvenv.cfg), so it must be the runner's — and copied
# into the final stage at the same paths. Each install retried whole, four
# times a minute apart, from an empty venv. The final stage argues each.
# ---------------------------------------------------------------------------
FROM ${STS_APT_TESTS_RUNNER} AS python-fetch
COPY tests/tools/certbot-requirements.txt /usr/src/certbot/requirements.txt
COPY tests/scim-conformance/requirements.txt /usr/src/scim2-tester/requirements.txt
COPY tests/schemathesis/requirements.txt /usr/src/schemathesis/requirements.txt
COPY tests/tlsfuzzer/build-tlsfuzzer.sh tests/tlsfuzzer/requirements.txt \
     /usr/src/tlsfuzzer-build/
RUN for i in 1 2 3 4; do \
      rm -rf /opt/certbot; \
      python3 -m venv /opt/certbot \
      && /opt/certbot/bin/pip install --no-cache-dir --require-hashes \
           --no-deps -r /usr/src/certbot/requirements.txt \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
RUN for i in 1 2 3 4; do \
      rm -rf /opt/scim2-tester; \
      python3 -m venv /opt/scim2-tester \
      && /opt/scim2-tester/bin/pip install --no-cache-dir --require-hashes \
           -r /usr/src/scim2-tester/requirements.txt \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
RUN for i in 1 2 3 4; do \
      rm -rf /opt/schemathesis; \
      python3 -m venv /opt/schemathesis \
      && /opt/schemathesis/bin/pip install --no-cache-dir --require-hashes \
           -r /usr/src/schemathesis/requirements.txt \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
RUN for i in 1 2 3 4; do \
      rm -rf /opt/tlsfuzzer; \
      /usr/src/tlsfuzzer-build/build-tlsfuzzer.sh /opt/tlsfuzzer \
        /usr/src/tlsfuzzer-build/requirements.txt \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done
FROM ${STS_FETCH_TESTS_PYTHON} AS python

FROM ${STS_APT_TESTS_RUNNER}

# The same WORKDIR as the service image, so a path read out of a log here means
# the same thing as one read out of the `sts` container's log.
WORKDIR /usr/src/sts

# The SAME node the service image installs, from `node-fetch` above. That is
# the point of naming a version rather than taking a node: base image — a
# suite that runs on a different node from the service it drives can pass on
# a syntax the service cannot parse. NVM_DIR keeps the path nvm gave it, and
# NODE_PATH the value it always had.
ENV NVM_DIR /usr/local/nvm
ENV NODE_VERSION=24.22.1
COPY --from=node /usr/local/nvm/versions/node/ /usr/local/nvm/versions/node/
ENV NODE_PATH $NVM_DIR/v$NODE_VERSION/lib/node_modules
ENV PATH $NVM_DIR/versions/node/v$NODE_VERSION/bin:$PATH
RUN test "$(node -v)" = "v${NODE_VERSION}" && npm -v

# ---------------------------------------------------------------------------
# CHROME AND CHROMEDRIVER, PINNED, AND INSTALLED ABOVE THE SOURCE COPY.
#
# Above it because a layer's cache key includes its parent: with this below the
# COPY, editing one line of one test would re-download ~200 MB of browser.
#
# THE VERSION IS NOT THE PARENT PROJECT'S, AND THAT IS DELIBERATE. That image
# pins 121.0.6167.85, and its own comments explain what it works around there
# (Web Crypto Ed25519 behind a flag). The browser jobs here drive this
# service's console, and tests/protocol/sts_admin_console.js reads status codes
# and headers through WEBDRIVER BiDi (`network.responseCompleted`), because
# `default-src 'none'` on the console is the thing under test and blocks a
# `fetch()` from the page. BiDi network events are a recent Chrome, so this
# pins a current stable one instead.
# The version and the driver version are the SAME string on purpose: a
# chromedriver that does not match its browser fails at session creation with a
# message about a version, which is at least the truth, and a mismatch of one
# major is the commonest way a browser job "suddenly" stops working.
#
# The download host is Google's own Chrome-for-Testing bucket. The parent uses
# edgedl.me.gvt1.com, which redirects here. The version is `chrome-fetch`'s
# CHROME_VERSION (#2854), and the line below checks the browser and the
# driver are that version.
ENV CHROME_VERSION=152.0.7977.64
COPY --from=chrome /opt/chrome /opt/chrome
COPY --from=chrome /opt/chromedriver/chromedriver /usr/local/bin/chromedriver
RUN ln -s /opt/chrome/chrome /usr/local/bin/chrome \
 && ln -s /opt/chrome/chrome /usr/local/bin/google-chrome \
 && chrome --version | grep -q -F " ${CHROME_VERSION}" \
 && chromedriver --version | grep -q -F " ${CHROME_VERSION} " \
 && chrome --version && chromedriver --version

# ---------------------------------------------------------------------------
# THE TWO node_modules TREES, AND THEY ARE TWO FOR THE REASON tests/package.json
# ARGUES AT LENGTH.
#
# The root package carries `omit=dev` in .npmrc — it is what keeps ldapjs's ~200
# test packages out of the service image — so a devDependency added there for
# the suite would be SILENTLY not installed. The test dependencies (commander,
# selenium-webdriver, the @noble pins the vendored wallet modules verify
# against) therefore live in tests/package.json, one directory down, where
# `omit=dev` does not reach them.
#
# Both installs happen in `runner-npm` (above, #2854), whose result is copied
# in BEFORE the source copy so that editing a test does not reinstall either
# tree. node-ldapjs is copied there first for the same reason and because
# `"ldapjs": "file:node-ldapjs"` cannot resolve without it: an uninitialised
# submodule is an EMPTY DIRECTORY, npm installs a package with no `main`, and
# the failure arrives much later as `Cannot find module 'ldapjs'` — a message
# naming a package rather than a checkout. The guard after that copy is what
# turns that into a sentence.
# The C compiler for build-native.sh (#40) and MIT Kerberos (#59, #179) are
# installed in `runner-apt`, above.
# THE CERTIFICATE ENROLLMENT CLIENTS (#207-#211), from the two stages at the
# top of this file, and certbot, which is Python and is installed here into
# a venv of its own from the hash-pinned list. Their packages (python3,
# python3-venv, liburiparser1, openssl) are in `runner-apt`.
COPY --from=enroll-go /out/ /opt/enroll-clients/
COPY --from=enroll-c /out/ /opt/enroll-clients/
# The eudi-dev wallet (#668), from its stage at the top of this file.
COPY --from=eudi-wallet /out/ /opt/eudi-wallet/
ENV STS_EUDI_WALLET_BIN=/opt/eudi-wallet/eudi
# The native OID4VC wallet (#694), from its stage at the top of this file;
# the two shared libraries it links beyond libc are in `runner-apt`.
COPY --from=oid4vc-wallet /out/ /opt/oid4vc-wallet/
ENV STS_OID4VC_WALLET_BIN=/opt/oid4vc-wallet/oid4vc-wallet
# The venv is `python-fetch`'s (#2854).
COPY tests/tools/certbot-requirements.txt /opt/enroll-clients/certbot-requirements.txt
COPY --from=python /opt/certbot /opt/certbot
RUN ln -s /opt/certbot/bin/certbot /usr/local/bin/certbot \
 && for b in lego scepclient estclient sscep; do \
      ln -s /opt/enroll-clients/$b /usr/local/bin/$b; done \
 && certbot --version && lego --version && (sscep 2>&1 | head -2) \
 && ldd /opt/enroll-clients/estclient
# THE PUBLISHED XML SCHEMAS AND A VALIDATOR FOR THEM (#188, 2026-09-24):
# libxml2's `xmllint`, and every OASIS and W3C schema
# tests/protocol/sts_xml_schema_validation.js validates this service's SAML,
# WS-Trust and WS-Federation documents against — FETCHED here, each checked
# against the sha256 in tests/xml-schemas/SCHEMAS (the build fails on a
# single differing byte), with the catalogue that lets the job run
# `xmllint --nonet` so nothing is fetched while the suite runs. Nothing is
# vendored: the list, the catalogue and the driver schema are this
# repository's, the schemas are their publishers'. Its own layers below the
# compiler's, and above the source copy so that editing a test re-fetches
# nothing; only the two paths the fetch reads are copied first. `xmllint` is
# in `runner-apt`.
COPY --from=corpora /opt/xml-schemas /opt/xml-schemas
ENV STS_XML_SCHEMA_DIR=/opt/xml-schemas
# THE FIRST SCIM HARNESS (#206): python-scim's scim2-tester, into a virtual
# environment of its own, every package pinned to a version AND a sha256
# (--require-hashes; tests/scim-conformance/requirements.txt says how to
# re-pin). And the second, compiled in the stage at the top of this file.
# tests/protocol/sts_scim_conformance.js runs both. Above the source copy,
# for the schemas' reason. python3 and python3-venv are in `runner-apt`.
# The venv is `python-fetch`'s (#2854).
COPY tests/scim-conformance/requirements.txt /usr/src/scim2-tester/requirements.txt
COPY --from=python /opt/scim2-tester /opt/scim2-tester
ENV STS_SCIM2_TESTER_PYTHON=/opt/scim2-tester/bin/python
COPY --from=scim2-test-suite /opt/scim2-test-suite /opt/scim2-test-suite
ENV STS_SCIM2_TEST_SUITE=/opt/scim2-test-suite/scim-compliance
# SCHEMATHESIS (#1299): the API fuzzer, pinned and hash-checked into a venv of
# its own, run by tests/protocol/sts_schemathesis.js through the auth proxy in
# tests/schemathesis/. MIT; fetched from PyPI at build time, never vendored
# (REUSE.toml records it). python3 and python3-venv are already installed
# (`runner-apt`). The requirements were resolved on this base's Python — re-pin in the
# new image if it moves (tests/schemathesis/requirements.txt says how).
# The venv is `python-fetch`'s (#2854).
COPY tests/schemathesis/requirements.txt /usr/src/schemathesis/requirements.txt
COPY --from=python /opt/schemathesis /opt/schemathesis
ENV STS_SCHEMATHESIS_DIR=/opt/schemathesis
# THE KERBEROS INTEROPERABILITY HARNESSES (#204, #205), from the two stages
# at the top of this file. The shared libraries they link, and the three
# Python modules Samba's tests import, are in `runner-apt`, from the same
# stages' RUNTIME_PACKAGES; this checks that they load.
COPY --from=samba-krb5 /opt/samba /opt/samba
COPY --from=heimdal /opt/heimdal /opt/heimdal
RUN PYTHONPATH=$(ls -d /opt/samba/lib/python3*/site-packages) \
       python3 -c 'import samba.tests.krb5.kdc_base_test' \
    && /opt/heimdal/bin/kinit --version \
    && /opt/heimdal/bin/curl --version | grep -q SPNEGO
ENV STS_SAMBA_DIR=/opt/samba
ENV STS_HEIMDAL_DIR=/opt/heimdal
# TLSFUZZER (#212): tlsfuzzer (GPL-2.0) and tlslite-ng (LGPL-2.1) at pinned
# upstream commits, each tarball checked against a sha256, and their Python
# dependencies hash-pinned into a venv of their own. Run, never vendored;
# the upstream `tests/` directory with its private keys is not copied.
# tests/protocol/sts_tlsfuzzer.js and tests/tlsfuzzer_debugger.js drive it
# through tests/tlsfuzzer/sts_adapter.py. Above the source copy, for the
# schemas' reason: only the two files the fetch reads are copied first.
# Built in `python-fetch` (#2854); the two files stay where they were.
COPY tests/tlsfuzzer/build-tlsfuzzer.sh tests/tlsfuzzer/requirements.txt \
     /usr/src/tlsfuzzer-build/
COPY --from=python /opt/tlsfuzzer /opt/tlsfuzzer
ENV STS_TLSFUZZER_DIR=/opt/tlsfuzzer
COPY --from=runner-modules /usr/src/sts/ ./

# ---------------------------------------------------------------------------
# C2SP x509-LIMBO FOR tests/x509_limbo.js (#201), FETCHED HERE AND NEVER
# COMMITTED: about two hundred of its cases carry a leaf's private key, and
# this repository commits no key material. The script pins a commit and the
# SHA-256 of what it fetches, and fails the build on anything else. Its own
# layer above the source copy, so editing a test does not download forty
# megabytes again; outside /usr/src/sts, so neither copy of the tree holds it.
# ---------------------------------------------------------------------------
COPY --from=corpora /usr/src/corpora/x509-limbo /usr/src/corpora/x509-limbo
ENV STS_X509_LIMBO_DIR=/usr/src/corpora/x509-limbo
# NIST PKITS FOR tests/nist_pkits.js (#201), from csrc.nist.gov, with the test
# table BoringSSL transcribed from PKITS.pdf — each pinned by SHA-256, never
# committed (the data carries a PKCS #12 of every private key; only certs/
# and crls/ are unpacked).
COPY --from=corpora /usr/src/corpora/nist-pkits /usr/src/corpora/nist-pkits
ENV STS_NIST_PKITS_DIR=/usr/src/corpora/nist-pkits

# THE W3C XML SIGNATURE AND XML ENCRYPTION INTEROP CASES (#193), for
# tests/w3c_xmlsec.js. They carry PRIVATE KEYS, so they are never committed:
# the script downloads a fixed list, each file pinned by sha256, and FAILS
# THE BUILD on a mismatch. Above the source copy, with only its two inputs
# copied first, so that editing a test does not fetch ~340 paced requests
# again. tests/tools/W3C-XMLSEC-PROVENANCE.md says where they come from.
COPY --from=corpora /usr/src/corpora/w3c-xmlsec /usr/src/corpora/w3c-xmlsec
ENV STS_W3C_XMLSEC_DIR=/usr/src/corpora/w3c-xmlsec

# THE EXTERNAL TEST VECTORS (#202, #203): C2SP Wycheproof (Apache-2.0) and
# NIST ACVP (public domain), for tests/wycheproof.js and tests/acvp_pqc.js.
# Fetched HERE, at a pinned commit, each checked against
# tests/tools/vectors.sha256 — a mismatch fails the build — because both
# carry test keys and this repository commits no key material. Above the
# source copy so the ~130 MB is fetched once and cached until the script or
# the checksums change; tests/vectors is in .dockerignore, so `COPY . ./`
# below cannot replace it with a host copy. tests/CLAUDE.md, *The external
# test vectors*, is the provenance.
COPY --from=corpora /usr/src/sts/tests/vectors /usr/src/sts/tests/vectors

# The W3C VC and DID suites (#194-#199), from their stage above. Here, just
# above the source copy, rather than beside the other harnesses: this layer
# changes only when fetch-suites.sh does, and every layer above it stays the
# one other checkouts' builds of this file already cached.
COPY --from=vc-suites /opt/vc-suites /opt/vc-suites
ENV STS_VC_SUITES_DIR=/opt/vc-suites
COPY --from=biscuit-samples /opt/biscuit-samples /opt/biscuit-samples
ENV STS_BISCUIT_SAMPLES_DIR=/opt/biscuit-samples

# THE LAST TWO SCEP CLIENTS (#249, #250). certmonger is installed in
# `runner-apt`; jscep is its driver, runtime and licences from the
# `enroll-java` stage.
COPY --from=enroll-java /out/jscep /opt/enroll-clients/jscep
RUN ln -s /opt/enroll-clients/jscep/jscep-driver /usr/local/bin/jscep-driver \
 && (jscep-driver 2>&1 | head -1)
# Keycloak's UMA client (#1196): its driver, runtime and licences.
COPY --from=uma-java /out/keycloak-uma /opt/uma-clients/keycloak
RUN ln -s /opt/uma-clients/keycloak/keycloak-uma-driver \
      /usr/local/bin/keycloak-uma-driver \
 && (keycloak-uma-driver 2>&1 | head -1)
# Apache WSS4J (#1917, #1918): its driver, runtime and licences.
COPY --from=wss4j-java /out/wss4j /opt/wss-clients/wss4j
RUN ln -s /opt/wss-clients/wss4j/wss4j-driver /usr/local/bin/wss4j-driver \
 && (wss4j-driver 2>&1 | head -1)

# The repository. The root .dockerignore decides what is in it — see the header
# — and the guard is what a context missing the suite says instead of failing
# eighty lines later inside node with a message about a module.
# SOFTHSM2 AND THE BINDING (#1955 P8): a software PKCS#11 token (installed
# in `runner-apt`), so the HSM key-encryption key and HSM signing keys are
# exercised against a real module as well as the fake one. A token is
# initialised by the test itself, in a directory of its own (SOFTHSM2_CONF),
# so nothing here holds key material.
COPY --from=pkcs11js /opt/pkcs11js /opt/pkcs11js
ENV STS_TEST_PKCS11JS=/opt/pkcs11js/node_modules/pkcs11js
ENV STS_TEST_SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
COPY . ./
RUN if [ ! -f tests/tools/run-report.js ]; then \
      echo "tests/ is missing from the build context, so there is nothing" >&2; \
      echo "for this image to run. Something has put tests/ back into the" >&2; \
      echo "repository root's .dockerignore — it must NOT be there: that file" >&2; \
      echo "is shared with the service image, which removes the directory" >&2; \
      echo "itself instead (see ../Dockerfile's rm and .dockerignore's own" >&2; \
      echo "comment for the builder reason)." >&2; \
      exit 1; \
    fi

# ---------------------------------------------------------------------------
# THE TYPESCRIPT, COMPILED IN THIS IMAGE AND KEPT BESIDE ITS OUTPUT (#50).
#
# The jobs require the service's modules by path from /usr/src/sts, so the
# tree here is compiled in place — `build-typescript.sh` emits each `x.js`
# beside its `x.ts` — exactly as the service image's `typescript` stage does.
# Unlike that stage it does NOT strip the sources: this is a test harness, not
# the shipped image, and `tests/typecheck.js` has to read them.
#
# **IT READS A PRISTINE COPY, /usr/src/sts-source**, taken before compiling.
# In the compiled tree a `.ts` has a `.js` twin, which that test treats as a
# compiled artifact where none may be (the host rule), and which would itself
# be type-checked as a second copy of the module. The copy borrows this
# tree's two `node_modules` by link, for the types.
# ---------------------------------------------------------------------------
COPY . /usr/src/sts-source/
RUN ln -s /usr/src/sts/node_modules /usr/src/sts-source/node_modules \
 && ln -s /usr/src/sts/tests/node_modules \
          /usr/src/sts-source/tests/node_modules \
 && STS_IN_IMAGE_BUILD=1 ./build-typescript.sh \
 && STS_IN_IMAGE_BUILD=1 ./build-native.sh
ENV STS_TYPECHECK_ROOT=/usr/src/sts-source

# The report is written here and bind-mounted out by the compose file. Created
# in the image so that a run with NO mount still writes somewhere real rather
# than failing at the end of a passing suite.
RUN mkdir -p tests/report

# ---------------------------------------------------------------------------
# The jobs' own settings, as environment rather than as arguments, so that
# `docker compose run tests <anything>` still gets them.
#
# CONFIG_FILE is the appconfig layer the JOBS read for a log level, not the
# service's — run-report.js overrides it per protocol job to ./env/local.js
# relative to tests/protocol/. This one is for the runner itself.
ENV CONFIG_FILE=./env/local.js
# That file carries the shipped rate limits since #1482, and the suite signs in
# far more often than a person does: an appconfig layer, not the environment,
# so that a test's own setOverride() still decides.
ENV CONFIG_FILE=./env/npm-tests.js
# Where the in-process tests write the CA files they name (#1481).
ENV STS_SECURITY_FILE_ROOTS=/etc/ssl,/usr/share/ca-certificates,/run/secrets,/tmp
# Where the service is, on the compose network. run-tests-in-container.sh passes
# it to run-report.js as --service-url and waits for it first; the compose file
# sets it too, and this default is what makes a hand-run `docker run` on the
# same network work with nothing else said.
# https since 2026-08-30: the service's main port is TLS on every stack in this
# repository. The certificate is regenerated on every start of that service, so
# there is deliberately no anchor for it in this image — run-report.js fetches
# it once the service answers and hands it to each job as NODE_EXTRA_CA_CERTS
# and STS_SPKI_PIN (tests/tools/trust.js). Baking one in would be a truststore
# that is wrong for every run after the one that built it.
ENV STS_TEST_SERVICE_URL=https://sts:8081
# The directory's own socket, for sts_directory_bulk_load_ldap.js. It exists
# for the reason the line above does: a hand-run `docker run` on the same
# network needs no environment, and a rename needs one edit. Nothing is
# published anywhere in that stack — this container is on the bridge with the
# service and reaches 389 directly, which is why the local launcher, whose
# runner is a host process, has to layer a compose file to get the same thing.
ENV STS_LDAP_URL=ldap://sts:389

CMD [ "./tests/run-tests-in-container.sh" ]
