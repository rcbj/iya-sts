# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# iya-sts, IYA STS: every protocol family README.md lists, in one small Node
# service. See README.md.
#
# Pinned to Node 24.22.1. 24.22.1 is the 21 October 2026 security release of
# the 24 line. It fixes CVE-2026-111497, an out-of-bounds write in the bundled
# Brotli decoder (HTTP2Shell / Node2Shell), plus the other issues in that
# release. End-of-life Node lines get no fix, so the pin stays on 24.
#
# **THE SMALLEST IMAGE THAT RUNS THE SAME SERVICE (rcbj, 2026-11-14).** It was
# ubuntu:latest with node installed through nvm, npm run in the final stage,
# and 625 MB. Now every stage that builds anything is the official
# `node:24.22.1-bookworm-slim`, and the FINAL stage is `debian:bookworm-slim`
# (the same Debian release, the same glibc) carrying the node BINARY copied
# out of that image and nothing else of it: no npm, no corepack, no yarn, no
# C headers. `node_modules`, the secret-store SDKs and both SBOMs are made in
# the `dependencies` stage and copied in; the TypeScript, the native module
# and the removal of everything the image does not run happen in the
# `typescript` stage. So no layer of the final image ever held a file it does
# not ship: a `rm` in the final stage would have left them in the layer below
# it. Nothing in the final stage runs npm.

# ---------------------------------------------------------------------------
# THE EMBEDDED PROTOCOL DEBUGGER'S BUILT TREE (2026-09-13), TAKEN FROM AN IMAGE
# AND NEVER BUILT HERE.
#
# The debugger project builds its client and api for embedding with
# `embedded/Dockerfile`, into an image whose only content is `/debugger/ui`,
# `/debugger/api` (with its own node_modules) and `/debugger/common`. This
# build copies that tree to `debugger/embedded/` and nothing else, so this
# image's dependency tree and that one's never meet — `debugger/CLAUDE.md`
# argues why that is the whole of the design.
#
# **AN IMAGE AND NOT A SECOND BUILD CONTEXT OR A SUBMODULE.** This machine's
# docker has no BuildKit, so `--build-context` is not available; and this
# repository is already a submodule of the debugger project, so the reverse
# would be a cycle. `COPY --from` an image works with the classic builder.
#
# **DEFAULTS TO A TAGGED RELEASE OF THE DEBUGGER (#1717, 2026-11-14)**, the
# image the debugger project's Docker Image CI publishes from its master
# branch — public on ghcr.io, so a build needs no login for it. PINNED to an
# M.N.O, never `latest`: a release of this service ships the debugger build it
# was tested with. Moving the debugger forward is bumping this tag (and
# docker-compose.yml's, which repeats it). Override with
#   --build-arg DEBUGGER_IMAGE=rcbj/id-proto-debugger-embedded:<tag>
# for a local build of it, or
#   --build-arg DEBUGGER_IMAGE=debugger-none
# for an image with NO debugger: the stage below holds an empty tree, the
# listener then reports the debugger as not installed on /admin/debugger and
# the rest of the service is unaffected. The indirection through a stage name
# is what lets "nothing" work under the classic builder, which cannot make a
# COPY optional.
# ---------------------------------------------------------------------------
ARG DEBUGGER_IMAGE=ghcr.io/rcbj/id-proto-debugger-embedded:0.9.5
# ---------------------------------------------------------------------------
# THE TWO apt STAGES, IN-LINE OR FROM THE ghcr.io MIRROR (2026-12-09).
#
# Each stage below that installs Debian packages takes them from a stage of
# its own, `typescript-apt` and `runtime-apt`, selected by these two ARGs.
# Their defaults ARE those stages, so a plain `docker build` (and every
# release build: build-container.yml passes neither) installs from the
# Debian mirror in-line, exactly as it always did. A test-stack build whose
# launcher has seen the stage's result published under
# ghcr.io/rcbj/iya-sts/mirror/apt/sts-<name>:<hash> passes
# `apt-sts-<name>` and the named context of that image instead, and talks to
# no apt mirror: CI's builds kept failing whenever deb.debian.org was
# mid-sync. The packages, and every file of the final image, are the same
# either way; only where the apt layer comes from differs.
# tests/tools/dependency-images.sh and .github/apt-images.txt, and tests/CLAUDE.md,
# *THE apt STAGES*.
# ---------------------------------------------------------------------------
ARG STS_APT_STS_TYPESCRIPT=typescript-apt
ARG STS_APT_STS_RUNTIME=runtime-apt
# ---------------------------------------------------------------------------
# AND THE TWO npm STAGES, THE SAME WAY (#2854, 2026-12-17).
#
# Every `npm ci` this file runs against the registry is in one of two stages
# of its own, `modules-npm` (the service's tree and the tests' tree, from
# their lockfiles) and `sdk-npm` (the optional SDKs, from sdk/'s), and the
# stages that need the trees copy them out of `modules` and `sdk`, which are
# whichever of the two these ARGs select. By default the `-npm` stages
# themselves, so a plain `docker build` and every release build install
# from the registry in-line, retried, exactly as before; a test-stack build
# whose launcher has seen ghcr.io/rcbj/iya-sts/mirror/npm/sts-<name>:<hash>
# passes `npm-sts-<name>` and that image instead, and asks the registry
# nothing. The files the final stage ships are the same either way.
# .github/npm-images.txt and tests/tools/dependency-images.sh; tests/CLAUDE.md,
# *THE npm STAGES*.
# ---------------------------------------------------------------------------
ARG STS_NPM_STS=modules-npm
ARG STS_NPM_STS_SDK=sdk-npm
FROM debian:bookworm-slim AS debugger-none
RUN mkdir -p /debugger
FROM ${DEBUGGER_IMAGE} AS debugger

# ---------------------------------------------------------------------------
# THE TYPESCRIPT BUILD (#50, 2026-09-16): COMPILED HERE, SHIPPED WITHOUT ITS
# SOURCE.
#
# rcbj's three rules for the conversion: transpiling happens in a container
# build step, nothing compiled is ever written to the host, and the final image
# carries no `.ts`. So this stage takes the whole context, runs
# `build-typescript.sh --strip` — the type check, then `tsc` emitting each
# `x.js` beside its `x.ts`, then every `.ts`, `types/` and the tsconfig files
# deleted — and the final stage below copies THIS stage's tree where it used to
# copy the context. A layer of the final image therefore never held a `.ts`;
# deleting them in the final stage instead would have left them in an earlier
# layer of it.
#
# **THE OFFICIAL NODE IMAGE**, the one the final stage takes its node binary
# from, so the native module below is compiled against the headers of the very
# node that loads it. Nothing else from this stage runs: it only produces
# files.
#
# **AND SHIPPED WITHOUT ITS COMMENTS (#365, 2026-09-30)**: `--strip` also
# takes the comments out of every `.js` left in the tree, compiled or written
# in JavaScript, keeping every name and every line break
# (`tests/tools/strip-comments.js` argues it). V8 holds each script's source
# for the life of the process, and this repository's comments were 79 MB of
# every process's heap. Since #369 it also escapes the characters above
# U+00FF left in string and regular-expression literals, so V8 stores each
# script one-byte (another ~20 MB per isolate). The repository and the tests
# image keep both as written.
#
# The trees are the service's (for the types of what the service
# requires) and `tests/package.json`'s (the compiler, and the parser the
# comment stripper uses), installed in `modules-npm` below and copied in.
# Both `node_modules` are removed at the end; the final stage takes its own
# from the `dependencies` stage.
#
# A C COMPILER, IN THIS STAGE ONLY (#40, 2026-09-21): `build-native.sh`
# compiles the native modules — spiffe/native/peercred.c (SO_PEERCRED and a
# pidfd, for SPIFFE workload attestation) and, since #2413, the Biscuit
# engine in common/crypto_impl/biscuit/ (against the OpenSSL headers this
# node ships, so it signs with node's own libcrypto) — against this image's
# own Node headers. The final image copies the .node files out and carries
# no compiler. Installed in `typescript-apt` (STS_APT_STS_TYPESCRIPT above),
# retried: five tries per file inside apt, four whole attempts a minute
# apart outside it, for a mirror caught mid-sync.
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm-slim AS typescript-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
           gcc libc6-dev \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# THE TWO node_modules TREES THE BUILD NEEDS, FROM THEIR LOCKFILES AND NOTHING
# ELSE (#2854, 2026-12-17).
#
# The service's tree (`npm ci --omit=dev --ignore-scripts`) and the tests'
# (`npm ci --prefix ./tests`: the compiler, esbuild, and the parser the
# comment stripper uses) used to be installed in the `typescript` stage, and
# the service's a second time in `dependencies`. Both are installed HERE,
# once, and copied out: the service's into `typescript` and `dependencies`,
# the tests' into `typescript`. The two installs of the service's tree were
# the same command on the same lockfile on the same node, `--ignore-scripts`
# in both, so one tree is what both stages had. The final stage's
# node_modules is this install, file for file.
#
# **THIS STAGE COPIES ONLY WHAT THE INSTALLS READ**, which is what lets its
# result be an image keyed by a hash of exactly those files
# (.github/npm-images.txt): the two package.json and package-lock.json,
# .npmrc, and node-ldapjs, whole, because the lockfile links `ldapjs` and
# five `@ldapjs/*` packages to that submodule's directories and npm reads
# each one's package.json. Editing the service moves no tag; a lockfile, the
# submodule's pin or the node image does.
#
# **ON THE PLAIN NODE IMAGE, NOT ON `typescript-apt`**: nothing in either
# install compiles. The service's runs no install script at all, and of the
# tests' two that run, esbuild's checks the platform binary its optional
# package already brought and @scarf/scarf's reports a download; neither
# builds anything, so the compiler `typescript-apt` adds has nothing to do
# here. tests/npm_images.js holds every lockfile's install scripts to that
# list, so a package that starts compiling is noticed rather than built on
# a base the stage that loads it does not have.
#
# Retried as the apt stages are: npm retries each fetch itself, and the
# whole install is tried four times a minute apart around that (`npm ci`
# starts by removing node_modules, so each try begins clean).
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm-slim AS modules-npm
WORKDIR /usr/src/sts
COPY package.json package-lock.json .npmrc ./
COPY node-ldapjs ./node-ldapjs
RUN for i in 1 2 3 4; do \
      npm ci --omit=dev --ignore-scripts && break; \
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
FROM ${STS_NPM_STS} AS modules

FROM ${STS_APT_STS_TYPESCRIPT} AS typescript
WORKDIR /usr/src/sts
COPY --from=modules /usr/src/sts/ ./
COPY . ./
RUN STS_IN_IMAGE_BUILD=1 ./build-typescript.sh --strip \
 && STS_IN_IMAGE_BUILD=1 ./build-native.sh \
 && rm -rf ./node_modules ./tests/node_modules ./node-ldapjs/node_modules
# ---------------------------------------------------------------------------
# AND THE SUITE BACK OUT AGAIN, WHICH .dockerignore USED TO DO, IN THIS
# STAGE SINCE 2026-11-14, so the final stage's COPY never carries it (a `rm`
# there left every one of these files in the layer underneath it).
#
# `tests/` is in the build context since 2026-08-29 and it is not here by
# choice: ONE context serves two images — this one and the test runner
# (tests/Dockerfile, built by docker-compose-run-tests.yml), which is nothing
# BUT the suite and needs the whole source tree besides, because its
# in-process jobs require this service's own modules. A context has one ignore file, and
# the per-Dockerfile ignore file that would give it two is a BuildKit feature
# that the legacy builder silently ignores. See .dockerignore, where the
# failure that taught this is written down.
#
# So the exclusion moved here, where the reason sits beside the instruction.
# The tests assert this repository's MODULE CONTRACTS by requiring the modules
# directly — they are a property of the source tree rather than of the running
# service, this image exists to run `server.js`, and nothing in it would ever
# call them. `npm test` inside this image therefore does not work, exactly as
# deliberately as before; package.json is copied for its dependency list.
#
# **`xacml-pep` GOES THE SAME WAY, SINCE 2026-09-05, AND FOR THE SAME REASON
# ONE STEP FURTHER OUT.** That directory is a SECOND CONTAINER — a remote XACML
# Policy Enforcement Point with its own Dockerfile, its own package.json and
# its own thirty-line `common/helpers.js` shim. `server.js` requires none of
# it and nothing in this image ever could. It is in the context because THAT
# image is built from this same context (its Dockerfile copies the engine out
# of `xacml/` at build time, which is what keeps one copy of the evaluator in
# the tree), and a context has one ignore file — so the exclusion belongs here
# beside its reason rather than in `.dockerignore`, where it would break the
# very build it exists for.
#
# The shim is the specific thing worth not shipping: it is a file called
# `common/helpers.js` that exports two functions, and a copy of it inside an
# image whose real `common/helpers.js` is the identity service's is a trap
# laid for whoever next reads a stack trace.
#
# **AND THREE FILES AT THE PACKAGE ROOT, SINCE 2026-09-09, FOR THE SAME REASON
# A THIRD STEP OUT.** `README.md`, `docker-compose.yml` and this Dockerfile
# were excluded in `.dockerignore` until that day, on the true grounds that
# nothing reads them at runtime. What that overlooked is that they are the
# SUBJECT of in-process jobs — tests/readme_ports.js checks the README's ports
# table against config.js and against the EXPOSE lines below it,
# tests/readme_settings.js checks its settings tables, and
# tests/postgres_schema.js checks the application role in docker-compose.yml
# against postgres/schema.sql — and those jobs run in the TESTS image, built
# from this same context, where a file the context does not carry is an ENOENT
# reported as a failing test rather than a skip. So they are in the context and
# come out here, and this image carries exactly what it did before.
#
# **AND `.github/workflows/tests.yml` JOINED THEM ON 2026-09-10**, one step
# further out again: tests/teardown_bounds.js asserts that the CI job's own
# timeout sits above the sum of the two ./run-tests.sh reaches itself,
# so the workflow is the subject of a test and has to be in the context. The
# rest of `.github` is still excluded and nothing here reads any of it.
#
# **AND `docs` AND `docker-compose-run-tests.yml` ON 2026-09-14**, for the same
# reason again: tests/error_codes.js reads docs/v1.3.x/error-codes.md and
# docs/_config.yml, and tests/stack_network.js and tests/teardown_bounds.js
# read the test compose file. Excluded from the context, all three failed with
# ENOENT in the first ./run-tests.sh run that reached them.
# `deploy/` (2026-09-15) is Terraform and the schema-init image's files, run
# from a workstation or CI and never by the service.
# `rust/` (#444, 2026-10-05) is the Rust conversion: its own images build it,
# and this Node service runs none of it.
# `companion/` (#594, 2026-10-12) is the development-only companion, a second
# container built from its own directory: the click-through demonstrations
# the service ships none of. It is in the context because that directory is
# in the repository, and nothing of it may reach this image.
# The host's launchers and what only they read went the same way on
# 2026-11-14 — `run-tests.sh`, `run-coverage.sh`, `run-jsdoc.sh`,
# `docker-npm-test.sh`, `docker-compose-quick.yml`, `CONTRIBUTING.md` — and
# `icap-clamav/`, the adapter's own container (`docker-compose.yml` builds it
# from that directory). The service names some of them in a message and
# reads none of them.
# The Biscuit engine's C sources, headers, fuzzers and test program
# (#2413's security review) go too: the image carries the compiled
# `biscuit.node` and nothing it was built from. The tests image builds the
# engine again from the context, so they stay there. The final stage checks
# that this left exactly the addon.
# `sdk/` (#2141) is the optional SDKs' manifests and lockfile: the
# `dependencies` stage installs them into /opt/sts-sdk, which the final stage
# copies, so the tree needs no second copy.
RUN rm -rf ./tests ./xacml-pep ./README.md ./SECURITY.md ./docker-compose.yml ./Dockerfile \
           ./.github ./docs ./docker-compose-run-tests.yml ./deploy \
           ./build-typescript.sh ./rust ./companion \
           ./run-tests.sh ./run-coverage.sh ./run-jsdoc.sh \
           ./docker-npm-test.sh ./docker-compose-quick.yml ./CONTRIBUTING.md ./icap-clamav \
           ./sdk \
 && find ./common/crypto_impl/biscuit -mindepth 1 -maxdepth 1 ! -name biscuit.node \
         -exec rm -rf {} +

# ---------------------------------------------------------------------------
# THE SECRET-STORE SDK, AND WHY IT IS INSTALLED HERE RATHER THAN DECLARED AS A
# DEPENDENCY (2026-09-12).
#
# `common/secrets.js` reads the key-encryption key and the database password
# from one of five places, and four of them need somebody else's SDK. Those are
# OPTIONAL PEER dependencies on purpose — that file's header argues it at
# length: this package is installed by the debugger's suite and by CI, and
# carrying four cloud SDKs to use none of them would be a cost every one of
# those installs pays.
#
# **THE IMAGE IS THE OTHER CASE.** The stack this repository ships now brings up
# an OpenBao container and points the service at it, so the image REQUIRES the
# Vault SDK to start. It is installed here, into a prefix of its own, so that
# the container has it and a checkout still does not — which is exactly the
# split the peer declaration describes.
#
# The three cloud SDKs are deliberately NOT installed by default: nothing in
# this stack dials AWS, GCP or Azure, and a deployment that does passes them
# below. `secrets.js` names the package to install when one is missing.
# **AND IT GOES IN A PREFIX OF ITS OWN, WHICH IS npm's DOING.** `npm install
# node-vault` inside the service's tree does NOTHING and says "up to date": the
# package is declared there as an OPTIONAL PEER, and npm treats an absent
# optional peer as a satisfied one — an explicit install request included.
# Every spelling of `--include=optional`, `--no-save` and `--force` answers the
# same way. So the SDK is installed into a prefix that has no opinion about
# that package.json, and `NODE_PATH` (the final stage) is what makes
# `require('node-vault')` find it.
#
# **AND THAT PREFIX HAS A LOCKFILE OF ITS OWN SINCE #2141 (2026-11-24, ASVS
# 5.0.0 15.2.4).** Until then it was `npm init -y` and a bare `npm install
# node-vault`: whatever version the registry answered that day, with every
# package's install scripts run. It is now `sdk/` in the repository, named for
# the prefix it becomes, copied here whole: `sdk/package.json` declares one
# npm WORKSPACE per optional SDK (`sdk/packages/sts-sdk-<name>/`, each
# pinning its package to an exact version) and `sdk/package-lock.json` pins
# everything beneath them. ONE lockfile and a workspace each, rather than one
# lockfile per group, because a build names packages, not groups, and `npm
# ci --workspace=…` installs exactly the named workspaces' trees from the one
# lockfile and nothing else. `sdk/select.js` turns the names into those
# arguments, and refuses a name with no workspace or a version the lockfile
# does not hold, so an SDK that is not pinned is never installed.
#
# `--ignore-scripts` as in `modules-npm`: node-vault has no install
# script; of the pinned trees only pkcs11js (below), oracledb (a check that
# prints a message), protobufjs (a check of its own CLI) and usocket (dbus-
# next's optional native socket, which it falls back from) have one, and only
# pkcs11js's builds anything the service loads.
#
# To move a pin: edit the version in `sdk/packages/sts-sdk-<name>/package.json`
# and run `npm install --package-lock-only --ignore-scripts` in `sdk/`. A new
# optional SDK is a new workspace directory and the same command;
# tests/sdk_lockfile.js holds every optional peer of package.json to one.
# `sdk/package.json`'s `overrides` (#2159) lift what an SDK pulls in past its
# advisories: usocket 1.1.0 (node-gyp 13 instead of node-gyp 7's `request`
# and old `tar`) and xml2js 0.6.2, both under dbus-next. An override is taken
# into the lockfile by `npm update <name> --package-lock-only
# --ignore-scripts`; `npm install --package-lock-only` keeps an existing
# entry as it was. tests/tools/dependency-windows.js audits this lockfile.
#
# **IN A STAGE OF ITS OWN SINCE #2854 (2026-12-17)**, `sdk-npm`, which copies
# `sdk/` and nothing else, so that its result can be an image keyed by a hash
# of that directory and the SDK list (.github/npm-images.txt). It is FROM the
# same node image `dependencies` is, so pkcs11js, the one SDK that compiles,
# is still built on the base of the stage that ships it. The database CA and
# the SBOM stay in `dependencies`: the CA is a build argument's URL, fetched
# for that build, and the SBOM describes the tree as the image ships it.
FROM node:24.22.1-bookworm-slim AS sdk-npm
COPY sdk/ /opt/sts-sdk/
# ---------------------------------------------------------------------------
# A CLOUD SDK AND A DATABASE CA, FOR AN IMAGE THAT RUNS IN A CLOUD (2026-09-15).
#
# The paragraph above leaves the three cloud SDKs out, and for THIS stack that
# is still right. `deploy/aws/` (issue #51) runs the same image on ECS against
# AWS Secrets Manager and RDS, so it needs `@aws-sdk/client-secrets-manager`
# (and, since #391, `@aws-sdk/client-kms` for a key-encryption key in KMS,
# and, since #323, the elastic-load-balancing and ecs clients the SPIFFE
# target reconcile loads)
# and the RDS certificate bundle — and "a deployment runs one `npm install` in
# its own image" is exactly what these two build arguments are, spelt once
# here rather than in a second Dockerfile that would drift from this one.
#
# * `STS_CLOUD_SDKS` — space-separated package names, installed into the same
#   prefix as node-vault (npm's peer rule above applies to them too). Empty by
#   default, so the image every other launcher builds is unchanged. Each name
#   is a workspace in `sdk/` and is installed at the version its lockfile pins
#   (#2141); a `name@version` is accepted when the pinned version satisfies it,
#   and anything else fails the build.
# * `STS_DATABASE_CA_URL` — a PEM bundle fetched into
#   /opt/sts-sdk/database-ca.pem. Node reads it through `NODE_EXTRA_CA_CERTS`,
#   which the deployment sets; this service has no CA-file setting of its own
#   for the database (`persistence/CLAUDE.md`). Fetched at BUILD time, so a
#   container never needs the network to trust its own database. With node's
#   own `fetch` since 2026-11-14 (it was curl, which no stage carries now): a
#   non-2xx answer or a body with no certificate fails the build, as `curl -f`
#   and the grep after it did.
# ---------------------------------------------------------------------------
#
# * `pkcs11js` (#1955 P8) may be one of them, for keys.kekProvider=pkcs11 and
#   HSM signing keys. It is a NATIVE addon, built with node-gyp, and this
#   stage has no compiler — so when the list names it, python3, make and g++
#   are installed here first, in this stage only: the final stage takes the
#   built tree and none of the tools. The HSM's own PKCS#11 module
#   (yubihsm_pkcs11.so, libsofthsm2.so) is the deployment's to add to a
#   derived image; `docs/v1.3.x/hsm.md` shows one.
ARG STS_CLOUD_SDKS=
RUN if printf '%s\n' ${STS_CLOUD_SDKS} | grep -q '^pkcs11js\(@.*\)\?$'; \
    then \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends python3 make g++ \
      && rm -rf /var/lib/apt/lists/*; \
    fi \
    && cd /opt/sts-sdk \
    && workspaces="$(node select.js ${STS_CLOUD_SDKS})" \
    && for i in 1 2 3 4; do \
         npm ci --omit=dev --ignore-scripts ${workspaces} && break; \
         if [ "$i" = 4 ]; then exit 1; fi; \
         sleep 60; \
       done \
    && if printf '%s\n' ${STS_CLOUD_SDKS} | grep -q '^pkcs11js\(@.*\)\?$'; \
    then \
      npm rebuild pkcs11js; \
    fi \
    && npm cache clean --force \
    && node select.js --prune ${STS_CLOUD_SDKS} \
    && rm -f select.js \
    && echo ${STS_CLOUD_SDKS} > /sdk-selection.txt
FROM ${STS_NPM_STS_SDK} AS sdk

# ---------------------------------------------------------------------------
# THE SERVICE'S node_modules, THE SECRET-STORE SDKs AND BOTH SBOMs, GATHERED
# HERE AND COPIED INTO THE FINAL STAGE (2026-11-14).
#
# The final stage carries no npm, so every install happens before it, on the
# same node as the one the service runs on (its binary is copied from this
# image): the service's tree in `modules-npm`, the SDKs in `sdk-npm` (above,
# since #2854, each an image of its own in a test-stack build), and this
# stage takes both, writes the SBOMs and trims them. What follows argues the
# service's install, which is `modules-npm`'s first `npm ci`.
#
# **WITH INSTALL SCRIPTS OFF SINCE #2220 (2026-11-25, ASVS 5.0.0 15.2.4)**, as
# the `typescript` stage and the SDK install already were: a package's
# install script is code from the registry run with the build's network and
# its access to the context. Of the service's tree only two packages have one
# (the root lockfile's `hasInstallScript`), and neither builds anything the
# service loads, so NOTHING is rebuilt afterwards:
#
#   * bunyan's optional `dtrace-provider` runs `node-gyp rebuild || node
#     suppress-error.js`. `modules-npm` has no compiler, so it never built: the
#     script failed into its suppressor and the library falls back to its
#     stub, which is exactly what it does when the script never ran;
#   * `protobufjs` runs `scripts/postinstall`, which only prints a warning
#     when a parent names it with the wrong version scheme.
#
# (`@fastify/pre-commit` has one too, a devDependency of the node-ldapjs
# submodule, and `--omit=dev` keeps it out.) tests/sdk_lockfile.js holds the
# root lockfile to that list: a new package with an install script fails it,
# so whoever adds one decides here whether it needs an `npm rebuild <name>`,
# as pkcs11js does in the SDK install.
#
# The LDAP server's library is `"ldapjs": "file:node-ldapjs"` — the git
# SUBMODULE, not a registry package — so it has to be in the build context
# BEFORE npm runs or the install fails with EUNSUPPORTEDPROTOCOL/ENOENT naming a
# path rather than a submodule. npm installs it as a LINK to that directory and
# puts what ldapjs alone needs in `node-ldapjs/node_modules`, which is why the
# final stage copies that directory as well as `node_modules`.
#
# An UNINITIALISED SUBMODULE IS AN EMPTY DIRECTORY, and this is where that shows
# up: the COPY succeeds, npm installs a package with no main, and the failure
# arrives at runtime as `Cannot find module 'ldapjs'` from ldap_server.js. Run
# `git submodule update --init --recursive` — --recursive because this repository
# is itself a submodule of the parent project, and a plain --init there stops one
# level short of this one.
#
# .npmrc carries `omit=dev`, and it is load-bearing rather than tidiness: npm
# installs the devDependencies of a `file:` dependency, and ldapjs's are tap and
# eslint — some 200 packages and a dozen advisories that have nothing to do with
# this service. `modules-npm`'s flag says the same thing twice on purpose, so
# that a build which loses the .npmrc does not quietly start shipping them.
# ---------------------------------------------------------------------------
FROM node:24.22.1-bookworm-slim AS dependencies
WORKDIR /usr/src/sts
COPY --from=modules /usr/src/sts/package.json /usr/src/sts/package-lock.json \
     /usr/src/sts/.npmrc ./
COPY --from=modules /usr/src/sts/node-ldapjs ./node-ldapjs
COPY --from=modules /usr/src/sts/node_modules ./node_modules
RUN mkdir -p ./node-ldapjs/node_modules /out \
 && npm sbom --package-lock-only --omit=dev --sbom-format=cyclonedx \
      --sbom-type=application > /out/sbom.cdx.json
# The SDKs `sdk` selected, which must be the ones this build asks for: the
# published `sdk-npm` image is built for ONE value of STS_CLOUD_SDKS (the
# test stack's, .github/npm-images.txt), and a build that takes it while
# asking for another list would ship the wrong SDKs without a word. So the
# stage records the list it installed, and a mismatch stops the build here,
# naming the way out. In-line, the two are the same build's argument and
# always agree.
COPY --from=sdk /opt/sts-sdk /opt/sts-sdk/
COPY --from=sdk /sdk-selection.txt /tmp/sdk-selection.txt
ARG STS_CLOUD_SDKS=
ARG STS_DATABASE_CA_URL=
RUN if [ "$(cat /tmp/sdk-selection.txt)" != "$(echo ${STS_CLOUD_SDKS})" ]; \
    then \
      echo "STS_CLOUD_SDKS is '$(echo ${STS_CLOUD_SDKS})' but the SDK" \
           "stage installed '$(cat /tmp/sdk-selection.txt)': build without" \
           "--build-arg STS_NPM_STS_SDK, so that sdk-npm installs this" \
           "list in-line." >&2; \
      exit 1; \
    fi \
    && rm -f /tmp/sdk-selection.txt \
    && if [ -n "${STS_DATABASE_CA_URL}" ]; \
    then \
      node -e "fetch(process.argv[1]).then(function (r) { \
          if (!r.ok) { throw new Error('HTTP ' + r.status); } \
          return r.text(); }).then(function (pem) { \
          if (pem.indexOf('BEGIN CERTIFICATE') < 0) { \
            throw new Error('no certificate in the answer'); } \
          require('fs').writeFileSync('/opt/sts-sdk/database-ca.pem', pem); \
        }).catch(function (e) { \
          console.error('STS_DATABASE_CA_URL: ' + e.message); \
          process.exit(1); })" "${STS_DATABASE_CA_URL}"; \
    fi \
    && cd /opt/sts-sdk \
    && npm sbom --omit=dev --sbom-format=cyclonedx --sbom-type=application \
         > /out/sbom-sdks.cdx.json

# ---------------------------------------------------------------------------
# AND WHAT NO PACKAGE LOADS, OUT OF THE INSTALLED TREES (2026-11-14), AFTER
# BOTH SBOMs ARE WRITTEN — they are read from the lockfile and from the tree
# as npm installed it, so they still name every package and version.
#
# TypeScript declarations and sources (`.d.ts`, `.ts` and their module
# forms), source maps, and README, CHANGELOG and HISTORY files: about 21 MB of
# the 88. Node never loads a `.d.ts`; a package's `.ts` sources (zod's,
# grpc-js's, noble's) sit beside the JavaScript its `main` and `exports`
# name; nothing here starts node with `--enable-source-maps`. Licence files
# and every `.proto`, `.wasm` and `.json` stay. A `test` directory stays as
# well: a few packages keep runtime files under one, so it is not a pattern
# to delete by.
# ---------------------------------------------------------------------------
RUN find /usr/src/sts/node_modules /usr/src/sts/node-ldapjs/node_modules \
         /opt/sts-sdk/node_modules -type f \
         \( -name '*.ts' -o -name '*.mts' -o -name '*.cts' -o -name '*.map' \
            -o -name '*.tsbuildinfo' -o -iname 'README*' \
            -o -iname 'CHANGELOG*' -o -iname 'HISTORY*' \) -delete


# ---------------------------------------------------------------------------
# THE IMAGE: DEBIAN BOOKWORM SLIM, NODE'S BINARY, AND ONE PACKAGE (2026-11-14).
#
# The node binary is copied from the official image the other stages use, so
# it is the same 24.22.1 the native module was compiled against; it needs only
# glibc, libstdc++ and libgcc, which the base already carries. Of the seven
# packages the ubuntu image installed, the one anything here runs is iproute2:
# the compose files' `command` runs `ip`, `awk`, `head`, `find`, `chown` and
# `setpriv` (util-linux, part of the base), the spiffe-agent sidecar is `bash
# -c`, the health checks are `node -e`, and nothing in the service, its
# scripts or the documentation runs curl, jq, wget, unzip or a bsdextrautils
# tool inside the container. `/bin/sh` is the base's dash again: every `sh
# -c` the compose files and launchers pass is POSIX, and what needs bash names
# bash. Node carries its own root store and is not told to read the system's.
#
# CURL AND JQ ARE BACK (rcbj, 2026-11-14): operators' utility scripts run them
# inside the container. ca-certificates comes with them so curl can verify an
# https URL; the service itself still uses node's root store.
#
# THE PACKAGES ARE INSTALLED IN `runtime-apt` AND THE FINAL STAGE IS BUILT
# FROM IT (STS_APT_STS_RUNTIME, at the top: in-line by default, the same
# stage's published result in a test-stack build). The package lists are
# removed in the same layer: nothing reads them after the install. Retried as
# the `typescript-apt` stage is.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime-apt
RUN for i in 1 2 3 4; do \
      apt-get -o Acquire::Retries=5 update \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -y \
           install --no-install-recommends \
        # SECONDARY IP ADDRESSES FOR THE PER-REALM SPIFFE LISTENERS (2026-09-12).
        #
        # A realm with SPIFFE turned on binds a Workload API and a SPIRE
        # Server API of its own, and what keeps two realms apart is the
        # ADDRESS rather than the port — a SPIFFE client has nowhere else to
        # name a tenant, because the gRPC method name is fixed by the
        # specification. So a container running two realms needs two
        # addresses, and `ip addr add` is how it gets them.
        #
        # ONE PACKAGE, and it is in the image rather than installed at start
        # for the ordinary reason: a container that apt-gets on the way up
        # fails to start when the network it is being given is the thing that
        # is broken.
        iproute2 \
        curl \
        jq \
        ca-certificates \
      && break; \
      if [ "$i" = 4 ]; then exit 1; fi; \
      sleep 60; \
    done \
 && rm -rf /var/lib/apt/lists/*

FROM ${STS_APT_STS_RUNTIME}

ENV NODE_VERSION=24.22.1
COPY --from=dependencies /usr/local/bin/node /usr/local/bin/node

# Create app directory
WORKDIR /usr/src/sts

# THE WHOLE SOURCE TREE IN ONE LINE, and that is deliberate rather than lazy.
#
# The service is a shell: server.js requires the other modules and listens, so a
# module that never reaches the image is not a missing feature but a
# MODULE_NOT_FOUND before anything binds the port — the container never answers
# /healthcheck and every STS-backed job in the parent project's suite fails on a
# timeout that says nothing about the cause.
#
# This used to be `COPY *.js ./` plus one line each for contexts, protos and env,
# and the wildcard's comment said why: a per-file list would have to be edited
# every time a module was added, and forgetting is silent until the containerized
# run. The 2026-08-23 reorganisation moved every module into a subdirectory
# (common/, oauth-oidc/, kerberos/, ldap/, scim/, spiffe/, admin-ui/, mgmt-api/
# and the rest), which put that exact trap back one level up: a per-DIRECTORY
# list has the same failure, and a new protocol family is a likelier thing to add
# than a new sibling of server.js ever was.
#
# So the context is copied whole and .dockerignore decides what is in it. That is
# the only arrangement in which adding a directory cannot be forgotten. Three
# things ride along that are read AT REQUIRE TIME and whose absence is a service
# that does not start rather than a degraded feature, which is the reason to be
# sure they are here:
#
#   common/crypto_impl/contexts  the JSON-LD contexts bbs2023.js loads at module
#                             scope. They are a SIBLING of that module because it
#                             is a byte-identical copy of the parent project's
#                             and resolves path.join(__dirname, 'contexts') — so
#                             they move when it moves and the file is not edited.
#   spiffe/protos             the SPIFFE project's own workloadapi.proto and the
#                             spire-api-sdk's, read by spiffe/spiffe_grpc.ts at
#                             module scope. Verbatim: the wire matching what a
#                             real client expects is the entire reason
#                             @grpc/grpc-js is a dependency here.
#   env                       the appconfig files. CONFIG_FILE selects one.
#
# node_modules, .git, the documentation and the CI definitions are excluded in
# .dockerignore; the tree's `node_modules` come from the `dependencies` stage,
# just below.
#
# **FROM THE `typescript` STAGE, NOT FROM THE CONTEXT, SINCE #50
# (2026-09-16)**: the same tree, with every `.ts` compiled and then removed —
# see that stage. Everything said above about what rides along still holds.
# The suite, the remote PEP and the rest that never ran here are already gone
# from that tree (the end of that stage), so they are in no layer of this one.
COPY --from=typescript /usr/src/sts/ ./
COPY --from=dependencies /usr/src/sts/node_modules ./node_modules
COPY --from=dependencies /usr/src/sts/node-ldapjs/node_modules \
     ./node-ldapjs/node_modules
COPY --from=dependencies /opt/sts-sdk /opt/sts-sdk
COPY --from=dependencies /out/sbom.cdx.json /out/sbom-sdks.cdx.json ./
ENV NODE_PATH=/opt/sts-sdk/node_modules
RUN node -v \
 && dpkg-query -W -f='${Package} ${Version}\n' > /usr/src/sts/os-packages.txt
# THE BISCUIT ENGINE IS IN THE IMAGE AND ITS SOURCES ARE NOT (#2413's
# reviews, 2026-12-01): build-native.sh fails without the addon, and the
# `typescript` stage removes everything else from its directory. Checked
# here, on what this image actually holds, so a later change to either
# fails the build rather than shipping.
RUN test -f common/crypto_impl/biscuit/biscuit.node \
 && test -z "$(find common/crypto_impl/biscuit -mindepth 1 \
                    ! -name biscuit.node -print -quit)" \
 || { echo "the image must hold common/crypto_impl/biscuit/biscuit.node" \
           "and nothing else in that directory" >&2; exit 1; }

# The debugger's built tree — see the stage at the top of this file. After the
# tree and before the version stamp, and into the directory
# `debugger.uiDirectory` and `debugger.apiDirectory` default to.
COPY --from=debugger /debugger/ ./debugger/embedded/
# ---------------------------------------------------------------------------
# RECORD WHICH BUILD THIS IMAGE IS, AND ITS BUILD NUMBER, IN version.json.
#
# The version is M.N.O.<build> (#1317): the repo-root VERSION file's
# release, then the build number this line decides — the UTC build instant
# as YYYYMMDDHHMMSS by default, or, for a RELEASE build, the number the build
# names:
#
#   docker build --build-arg STS_RELEASE=true --build-arg BUILD_NUMBER=0 .
#
# is 1.0.0.0. STS_RELEASE=true without a valid BUILD_NUMBER FAILS THIS RUN
# (STS-CORE-0164, naming both), so no image is made; WITHOUT STS_RELEASE,
# BUILD_NUMBER is ignored, so a CI system's own variable of that name cannot
# make an ordinary build look like a release. Beside the number go the commit
# and the instant, at image build time rather than at startup. That is the
# whole reason
# this line exists: a service that recorded its build when the process
# started would report a different one every time the container restarted,
# which makes "which build is this" unanswerable in exactly the situation
# where it is asked. See common/version.js.
#
# It runs AFTER the tree's COPY because it needs the VERSION file and the
# module, neither of which the typescript stage's `rm` removes.
# It is the LAST layer that touches the source, so a rebuild of an unchanged
# tree still records a new build instant — which is correct: that is a
# different artifact, of the same release.
#
# GIT_COMMIT is a build argument because .dockerignore excludes .git, so there
# is no history in the build context for `git rev-parse` to read. Pass it and
# the build names a commit; leave it and the commit is simply absent, which is
# a missing tooltip and nothing else. STS_RELEASE and BUILD_NUMBER default
# to empty, which is an ordinary (date and time) build.
#
# STS_VERSION_RELEASE (2026-11-11) is the release to stamp in place of
# VERSION's text: a build of main passes the next patch, which
# .github/workflows/build-container.yml works out from the git tags
# (tests/tools/release-number.js). It must be M.N.O exactly or this RUN fails
# (STS-CORE-0175); empty, the default, the release is VERSION's as before.
#
# STS_BUILD_KEY (#2142) is sixteen random bytes drawn here, once per build:
# the opaque key the static surfaces' cached files are addressed by
# (`version.buildKey()`), the same on every node and worker of this image and
# different in the next one, which — unlike the build identifier it replaces
# there — names neither the commit nor the build instant to whoever fetches
# a page.
#
# `cat` afterwards so the record is in the build log: when somebody asks which
# build an image is, the answer is in the log of the build that made it as well
# as in the image.
ARG GIT_COMMIT=
ARG STS_RELEASE=
ARG BUILD_NUMBER=
ARG STS_VERSION_RELEASE=
RUN GIT_COMMIT="${GIT_COMMIT}" STS_RELEASE="${STS_RELEASE}" \
    BUILD_NUMBER="${BUILD_NUMBER}" \
    STS_VERSION_RELEASE="${STS_VERSION_RELEASE}" \
    STS_BUILD_KEY="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" \
    node common/version.js --stamp . && cat version.json
# OCI metadata, read by ghcr.io and Docker Hub (2026-10-02). `source` is what
# LINKS the published package (ghcr.io/rcbj/iya-sts, pushed by
# .github/workflows/build-container.yml) to this repository, so it lists under
# the repository's Packages; `revision` is the commit the image was built
# from, beside the build instant version.json carries. The parent project's
# api and client images carry the same five. A LABEL is metadata, not a layer.
# The io.artifacthub.* labels are what artifacthub.io reads when it indexes
# the published image; readme-url is the one it refuses the package without.
LABEL org.opencontainers.image.source="https://github.com/rcbj/iya-sts" \
      org.opencontainers.image.title="iya-sts" \
      org.opencontainers.image.description="IYA STS: an identity service speaking OAuth 2.0 / OpenID Connect, SAML, WS-Trust, WS-Federation, Kerberos, LDAP, SCIM, SPIFFE and more (port 8081)" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.revision="${GIT_COMMIT}" \
      io.artifacthub.package.readme-url="https://raw.githubusercontent.com/rcbj/iya-sts/main/README.md" \
      io.artifacthub.package.logo-url="https://raw.githubusercontent.com/rcbj/iya-sts/main/docs/logo.png" \
      io.artifacthub.package.license="BUSL-1.1" \
      io.artifacthub.package.keywords="identity,sts,oauth2,oidc,saml,ws-trust,ws-federation,kerberos,ldap,scim,spiffe,xacml,gnap"
# The service selects its configuration (log level) with CONFIG_FILE, the same
# way api and client do. The compose files override this per stack.
#
# The path is RELATIVE and it is resolved against the package root rather than
# against the directory of whichever module read it — see common/config_file.js.
# Before the reorganisation every reader sat in the package root and that was
# true by accident; it is now true on purpose, and this string did not have to
# change.
ENV CONFIG_FILE=./env/local.js
# NODE_ENV=production, IN EVERY MODE (#355, 2026-09-29), and it is NOT this
# service's development/product switch — that is `global.mode`
# (common/mode.js), and nothing here reads NODE_ENV. Of every package in the
# image only express and its finalhandler do: outside production, an error
# that reaches Express's final handler is answered with its STACK TRACE in the
# page. With it set, the page says "Internal Server Error" and the stack stays
# in the log. Its other effect, express's `view cache`, touches nothing: no
# route calls res.render(). The embedded debugger's api child does not
# inherit it — its environment is an allow-list (debugger_api_process.ts).
ENV NODE_ENV=production

# 8081 is the HTTP service. Most of the rest are the listeners that are NOT HTTP
# and so are not on it: 88 is the KDC (TCP and UDP), 389 the LDAP directory and
# 636 the same directory over TLS. The
# two other HTTP listeners (8082, 8444) and the SPIFFE gRPC ones are explained
# beside their own lines below.
# EXPOSE documents them; each compose file decides which it publishes.
#
# **8443 AND 9443 WERE HERE UNTIL 2026-09-16** — the TLS endpoint that asked
# for a client certificate and the one that required it. Both listeners were
# deleted and neither number is bound by anything now: a client certificate is
# presented to 8081, which asks for one and requires none. Removed rather than
# left behind, because EXPOSE is read by `docker run -P` and a mapping onto a
# port nothing listens on is a connection refused with no explanation.
#
# The four raw-socket ports were named in that sentence long before they were
# listed below it, which made the sentence false in the direction that matters:
# somebody reading the image for what it offers saw three HTTP-family ports and
# concluded the KDC and the directory were not in it. They are listed now, and
# EXPOSE is metadata only — it publishes nothing, so the compose files still
# decide, and `docker run -P` is the one command that reads it.
#
# 636 is a SEPARATE SOCKET rather than an option on 389 (ldapjs chooses between a
# net.Server and a tls.Server at construction), and the two bind independently:
# either can be up while the other is not, which is why GET
# /admin/ldap/service reports them separately. A compose file that publishes 389 and not 636 offers a directory a
# TLS client cannot reach, with nothing in the image to say why.
EXPOSE 8081
# The plain-HTTP revocation listener (2026-09-13): /pki/ only, and the
# address every certificate names for its CRL and OCSP responder.
EXPOSE 8082
EXPOSE 88/tcp
EXPOSE 88/udp
EXPOSE 389
EXPOSE 636
# 8888 WAS THE KERBEROS-PROTECTED TEST SERVICE (krb5.servicePort) until #595
# moved that demonstration to the development companion, which exposes it
# itself (`companion/Dockerfile`). `tests/readme_ports.js` holds this list to
# the README's ports table and the table to config.js, in both directions.
# The two SPIFFE gRPC listeners over TCP: 8092 is the Workload API and 8181 the
# SPIRE Server API. 8181 rather than SPIRE's own 8081 because that is this
# service's HTTP port, so a client configured for a real spire-server has one
# thing to change and it is named on GET /spiffe.
#
# THE WORKLOAD API'S UNIX SOCKET IS NOT A PORT and cannot be EXPOSEd: it is at
# spiffe.workloadSocket (`/tmp/spire-agent/public/api.sock`, SPIRE's own path)
# INSIDE the container, and it is what SPIFFE_ENDPOINT_SOCKET means to every real
# client. To reach it from the host or from another container, mount the
# directory as a volume — publishing 8092 is the alternative, and it needs the
# client pointed at `tcp://host:8092` explicitly.
EXPOSE 8092
EXPOSE 8181
# The embedded protocol debugger's listener (debugger.port), when it is
# embedded and installed. See debugger/CLAUDE.md.
EXPOSE 8444
# The inter-cell channel (cells.port), bound only when the service is deployed
# as cells (#98). A private address between cells; never publish it. See
# docs/v1.3.x/cells.md.
EXPOSE 8446
# ---------------------------------------------------------------------------
# THE SERVICE RUNS AS `sts`, UID AND GID 10001, AND NOT AS ROOT (#254,
# 2026-10-06).
#
# It ran as root until then, which made every file mode in a secret mount
# decoration: the OpenBao client key was 0644 and the process reading it was
# root, so a shell in the container read the identity that opens the
# key-encryption key and the database password, whatever the mode said. A
# fixed NUMBER rather than a name the base image might also use, so that a
# volume, a host directory or a seeder can chown to it without asking the
# image (`openbao/seed.js` writes the client key 0600 for 10001).
#
# **THE LOW PORTS ARE NOT WHY IT WAS ROOT, AND DO NOT NEED IT.** 88, 389 and
# 636 are below 1024, but Docker sets `net.ipv4.ip_unprivileged_port_start=0`
# in every container's network namespace (20.10 and later), so any user binds
# them there; the compose files set it explicitly, and so does the ECS task
# definition (`systemControls`), Fargate taking any namespaced `net.*` sysctl.
# NOT `setcap cap_net_bind_service` on node, which was the first plan and is
# wrong for this image: a file capability is a secure exec, and node then
# ignores `NODE_PATH` (how the SDKs in /opt/sts-sdk are found) and
# `NODE_EXTRA_CA_CERTS` (the database CA).
#
# `data/` is the one place under the tree the service writes (the ldif store
# and risk uploads), so it is made here and owned by the user; a named volume
# mounted over it starts with that ownership. The compose files start the
# container as root only for the steps that need it — secondary addresses
# for SPIFFE, the start-up secrets — and drop to this user before node starts
# (`docker-compose.yml`, the `sts` service's `command`).
# ---------------------------------------------------------------------------
RUN groupadd --system --gid 10001 sts \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
               --home-dir /nonexistent --shell /usr/sbin/nologin sts \
    && mkdir -p /usr/src/sts/data/risk-uploads \
    && chown -R 10001:10001 /usr/src/sts/data
USER 10001:10001
CMD [ "node", "server.js" ]
