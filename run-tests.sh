#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# run-tests.sh — THE ONE LAUNCHER FOR THE WHOLE SUITE, WHEREVER THE SERVICE IS
# (2026-09-21; it was ./run-tests.sh, which only knew the first target).
#
#   ./run-tests.sh                          a compose stack here, once per mode
#   ./run-tests.sh --target=aws:testidp     an AWS environment that exists
#   ./run-tests.sh --target=aws-ephemeral   apply `ci`, test it, destroy it
#
# The targets are argued under THE TARGET below. What follows until then is
# the default, `local`, which is also what CI runs.
#
# It builds and brings up docker-compose-run-tests.yml: the `sts` service from
# this repository's own Dockerfile, and a `tests` container with node, a Chrome
# and this working tree in it. The tests container runs
# tests/run-tests-in-container.sh — every job (tests/protocol/MANIFEST.js and
# tests/run.js's discovery are the count), the Selenium admin-console one
# included — against the service by its compose DNS name, and
# compose exits when it does. This script's exit code is that container's
# (`--exit-code-from tests`), and the stack is always torn down.
#
# THIS IS THE COMMAND CI RUNS (.github/workflows/tests.yml). It is this
# repository's answer to ../id-proto-debugger/docker-run-tests.sh, and the two
# differ in one way worth knowing before porting anything between them: that
# stack has ten services and has to PROVISION most of them — Keycloak realms, a
# WS-Federation side-car, two walt.id services, browser bundles — before a test
# can run. This one has a handful (the service, its database and secret store,
# the remote PEP and the runner) and provisions almost nothing, because the
# service under test accepts any client, any entityID and any username on first
# sight.
# That is what it is for. The two things it does prepare are CREDENTIALS rather
# than configuration, each is obtained FROM the service, and both are therefore
# minted once per MODE — the remote PEP's client certificate and an /admin-api
# access token — because the stack is torn down between modes and a fresh
# service remembers neither.
#
# ---------------------------------------------------------------------------
# WHICH LAUNCHER TO USE, AND WHY THIS IS THE ONLY ONE FOR THE WHOLE SUITE.
#
#   ./run-tests.sh         THIS. Every job, everything in containers. Needs
#                          docker and nothing else for `local` — no node, no npm
#                          install, no Chrome — which is what makes it the CI
#                          command; the AWS targets add the AWS CLI and your
#                          credentials.
#   ./docker-npm-test.sh   the in-process suite alone, in the tests image
#                          (`--only=<substring>`, `--list`).
#   ./run-coverage.sh      a coverage run, on its own; see its header.
#
# deploy/aws/run-suite.sh and deploy/aws/run-suite-in-aws.sh were launchers of
# their own until 2026-09-21 (the second was deleted that day; see THE TARGET) and are the AWS targets' machinery now — see THE
# TARGET. There were two whole-suite launchers until 2026-09-16. The other,
# ./local-run-tests.sh, ran the jobs as node processes on this machine against
# a service container, and it was removed when #50 made the service partly
# TypeScript compiled only inside an image build: a job run on a checkout
# meets the refusal in common/compiled_tree.js (STS-CORE-0093).
#
# ---------------------------------------------------------------------------
# WHAT IT WILL NOT TOUCH.
#
# `docker compose up` in this directory gives somebody a mock called `sts` on
# port 8081, quite possibly in another terminal of the same person's. This run
# is its own compose PROJECT (`iya-sts-docker-tests`), its own container names
# (`sts-docker-tests`, `iya-sts-test-runner`) and publishes NO PORT AT ALL, so
# the teardown at the end of this script can never reach that container and the
# start of it can never fail because that container holds the port. The two
# variables at the top are there for a CI agent with two workspaces, where even
# two runs of THIS script must not share a project.
#
# Usage:
#   ./run-tests.sh
#   ./run-tests.sh --no-build                 # reuse the images already built
#   ./run-tests.sh --build-only               # build every image a run needs
#                                             # (all profiles) and stop; CI's
#                                             # `build` job, which hands the
#                                             # images to the test jobs as an
#                                             # artifact (tests.yml)
#   ./run-tests.sh --keep-stack               # leave the LAST mode's stack
#                                             # running, to look at
#   ./run-tests.sh                            # ALL SIX modes of
#                                             # tests/tools/modes.sh, in order:
#                                             # memory, single-node, mariadb,
#                                             # cluster, cells, fuzz
#                                             # (2026-11-14; about eleven hours
#                                             # on the development laptop)
#   ./run-tests.sh --modes=single-node        # one mode of tests/tools/modes.sh
#                                             # rather than all six, in that
#                                             # file's own spelling
#   ./run-tests.sh --modes=memory,single-node # two modes, one after the other;
#                                             # CI runs each mode on a runner
#                                             # of its own (2026-11-14)
#   ./run-tests.sh --modes=fuzz               # the Schemathesis gate (#1299):
#                                             # the mode runs its own jobs only
#                                             # (modes.sh, stsModeJobFilter()),
#                                             # with no --only typed
#   ./run-tests.sh --modes=cells --only=sts_cells --no-browser
#                                             # the cells jobs alone; an --only
#                                             # narrows every mode, and a mode
#                                             # with a filter of its own runs
#                                             # what both keep (none: skipped,
#                                             # with the reason)
#   ./run-tests.sh --modes=cluster-portable   # by name only: `cluster` on the
#                                             # portable statements (#677)
#   ./run-tests.sh --modes=schema-validation  # every answer held to its model,
#                                             # one container, every deployment
#                                             # (#1353); by name only
#   ./run-tests.sh --plan                     # print what a run of these
#                                             # arguments would do, mode by
#                                             # mode, and start nothing
#   ./run-tests.sh --with-444                 # also run the jobs #444 created
#                                             # (MANIFEST.js `optIn: '444'`);
#                                             # off by default, each reported
#                                             # SKIPPED (rcbj, 2026-11-15).
#                                             # STS_TEST_444=on is the same
#   ./run-tests.sh --only=crypto --no-browser
#                                             # anything else is passed straight
#                                             # to tests/tools/run-report.js
#   STS_LOG_LEVEL=debug ./run-tests.sh        # the service's full record back;
#                                             # this stack runs it at info. See
#                                             # below
#   CONFIG_FILE=./env/docker-tests.js ./run-tests.sh
#                                             # or name the file, which then
#                                             # decides the level by itself
#   STS_MODE_TIMEOUT=2400 ./run-tests.sh
#                                             # seconds a single mode may take
#                                             # before this script stops waiting
#                                             # on docker (default 3000); see
#                                             # THE TWO WALL CLOCKS below
#   STS_TEARDOWN_TIMEOUT=600 ./run-tests.sh
#                                             # the same for every `down` and
#                                             # `logs` (default 300)
#   STS_TEST_RISK_INSTALL=0 ./run-tests.sh
#                                             # skip the install-time risk
#                                             # loader step in the postgres
#                                             # modes (#213; riskInstallCheck)
#   STS_TEST_MODEL_GAP_CHECK=0 ./run-tests.sh
#                                             # do not fail a mode on a model
#                                             # gap in a service log (#1579;
#                                             # modelGapCheck)
#   STS_TEST_CONFORMANCE_MODES=memory,single-node ./run-tests.sh
#                                             # the modes that run the OpenID
#                                             # conformance suite's FAPI plans
#                                             # (#176; default `memory`, empty
#                                             # for none); see below
#   STS_TEST_ATTACH_RUNNER_ONLY=1 ./run-tests.sh
#                                             # print only the runner's output,
#                                             # not every service container's
#                                             # (CI: the job log was 20-38 MB);
#                                             # the service logs are still
#                                             # captured into the report
#   STS_TEST_SAML_PEERS_MODES=memory ./run-tests.sh
#                                             # the modes that bring up the four
#                                             # SAML interoperability peers
#                                             # (#189-#192; default memory and
#                                             # single-node, empty for none)
#   STS_TEST_AGENT_GATEWAYS_MODES=memory ./run-tests.sh
#                                             # the modes that bring up the four
#                                             # MCP gateways nobody here wrote
#                                             # (#3028; default none)
#   STS_TEST_PEP_CLUSTER_MODES=memory ./run-tests.sh
#                                             # the modes that bring up the
#                                             # two-member remote PEP cluster
#                                             # and its balancer (default every
#                                             # mode but fuzz, empty for none)
#
# ---------------------------------------------------------------------------
# WHAT THIS RUN LEAVES BEHIND TO BE READ AFTERWARDS.
#
# Everything containerized is also everything that DISAPPEARS: this launcher
# tears the stack down after every mode, and a removed container takes its log
# with it. So both containers' logs are collected into the report before that
# happens, beside the per-job logs run-report.js writes:
#
#   tests/report/<mode>/latest/report.html          the run
#   tests/report/<mode>/latest/logs/NN-<job>.log    one job's output
#   tests/report/<mode>/latest/logs/00-iya-sts-service.log
#                                                   the mock's own account of
#                                                   what it issued
#   tests/report/<mode>/latest/logs/00-test-runner.log
#                                                   THE RUNNER'S own output —
#                                                   see captureContainerLogs()
#
# The report is written from inside the tests container, which is root through
# the bind mount, so a log that cannot be put in that directory goes to
# tests/report/<mode>-00-*.log instead — which is also where a run that died
# before writing any report at all puts them.
#
# Exit code is the suite's.
#
set -u -o pipefail

CURRENT_DIR="$(cd "$(dirname "$(realpath "$0")")" && pwd)"
cd "${CURRENT_DIR}" || exit 1

# Linux, or Windows under Cygwin (#512): hostPath() for every host path a
# native docker.exe is handed, HOST_USER_ARGS for `--user`, and the shims
# that take the CR off what docker prints. See its header.
# shellcheck source=tests/tools/host-platform.sh
. "${CURRENT_DIR}/tests/tools/host-platform.sh"

# The mode matrix. See tests/tools/modes.sh's header.
# shellcheck source=tests/tools/modes.sh
. "${CURRENT_DIR}/tests/tools/modes.sh"
RUN_MODES=("${STS_ALL_MODES[@]}")

# resolveCompose() and docker_compose(), shared with ./run-coverage.sh. See
# tests/tools/compose.sh for why they are not duplicated and for the globals
# they read.
COMPOSE_SH="${CURRENT_DIR}/tests/tools/compose.sh"
if [ ! -r "${COMPOSE_SH}" ];
then
  echo "Cannot find ${COMPOSE_SH}." >&2
  exit 1
fi
. "${COMPOSE_SH}"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose-run-tests.yml}"
# ---------------------------------------------------------------------------
# THE `cluster` MODE'S LAYER (2026-09-14, issue #46): a second service
# container and an HAProxy load balancer, over the file above, and the runner
# and the remote PEP pointed at the balancer. Every compose command in this
# file goes through COMPOSE_FILE_ARGS, which the mode loop sets per mode, so
# no other mode's stack reads the layer. The layer's own header argues its
# contents; tests/tools/modes.sh defines the mode.
CLUSTER_COMPOSE_FILE="tests/docker-compose-run-tests-cluster.yml"
# THE `cells` MODE'S LAYER (#98, 2026-09-28): a second cell, a global-tier
# database, cell B's own database and the cell keys, over the same file. Read
# only in that mode (in a bare run since 2026-11-14); its header argues the
# stack and tests/tools/modes.sh the mode.
CELLS_COMPOSE_FILE="tests/docker-compose-run-tests-cells.yml"
# THE `mariadb` MODE'S LAYER (#677): the store on the stack's MariaDB server,
# its schema built by a one-shot from mariadb/schema.sql. Only in that mode
# (in a bare run since 2026-11-14); its header argues it.
MARIADB_COMPOSE_FILE="tests/docker-compose-run-tests-mariadb.yml"
# THE `fuzz` MODE'S LAYER (#1299): the stack's network made `internal` — no
# egress — so Schemathesis can throw any input at the service without anything
# leaving the device. Only in that mode (in a bare run since 2026-11-14, last,
# with its own job filter: tests/tools/modes.sh, stsModeJobFilter()); its
# header argues it.
FUZZ_COMPOSE_FILE="tests/docker-compose-run-tests-fuzz.yml"
COMPOSE_FILE_ARGS=(-f "${COMPOSE_FILE}")
# Overridable so that two runs on one machine — a CI agent with two workspaces —
# do not share a project: compose scopes containers, networks and images by it,
# so two runs sharing one would tear down each other's stack.
COMPOSE_PROJECT="${STS_DOCKER_TEST_PROJECT:-iya-sts-docker-tests}"
STS_CONTAINER_NAME="${STS_CONTAINER_NAME:-sts-docker-tests}"
# THE SECRET STORE AND ITS TWO ONE-SHOT CONTAINERS (2026-09-12). Named for the
# reason every other container here is: `container_name` is machine-wide, and
# this one holds the key-encryption key the production modes' data is sealed
# under (`single-node` and `cluster`).
STS_BAO_CONTAINER_NAME="${STS_BAO_CONTAINER_NAME:-sts-docker-tests-openbao}"
STS_BAO_TLS_CONTAINER_NAME="${STS_BAO_TLS_CONTAINER_NAME:-sts-docker-tests-openbao-tls}"
STS_BAO_SEED_CONTAINER_NAME="${STS_BAO_SEED_CONTAINER_NAME:-sts-docker-tests-openbao-seed}"
STS_TESTS_CONTAINER_NAME="${STS_TESTS_CONTAINER_NAME:-iya-sts-test-runner}"
# The `cluster` mode's node B and load balancer (2026-09-14), named for the
# same reason.
STS2_CONTAINER_NAME="${STS2_CONTAINER_NAME:-sts-docker-tests-node-b}"
STS_LB_CONTAINER_NAME="${STS_LB_CONTAINER_NAME:-sts-docker-tests-lb}"
# The `cells` mode's two databases and its one-shot cell-key writer (#98,
# 2026-09-28), named for the same reason. Cell B is `sts2` and so reuses
# STS2_CONTAINER_NAME.
STS_POSTGRES_GLOBAL_CONTAINER_NAME="${STS_POSTGRES_GLOBAL_CONTAINER_NAME:-sts-docker-tests-postgres-global}"
STS_POSTGRES_CELLB_CONTAINER_NAME="${STS_POSTGRES_CELLB_CONTAINER_NAME:-sts-docker-tests-postgres-cellb}"
STS_CELL_KEK_CONTAINER_NAME="${STS_CELL_KEK_CONTAINER_NAME:-sts-docker-tests-cell-kek}"
# And the link cell A dials cell B through, which a job can cut (#98 D6).
STS_CELL_LINK_CONTAINER_NAME="${STS_CELL_LINK_CONTAINER_NAME:-sts-docker-tests-cell-link}"
# The OpenID conformance suite's three (#176), named for the same reason.
STS_CONFORMANCE_MONGO_CONTAINER_NAME="${STS_CONFORMANCE_MONGO_CONTAINER_NAME:-sts-docker-tests-conformance-mongo}"
STS_CONFORMANCE_SERVER_CONTAINER_NAME="${STS_CONFORMANCE_SERVER_CONTAINER_NAME:-sts-docker-tests-conformance-server}"
STS_CONFORMANCE_NGINX_CONTAINER_NAME="${STS_CONFORMANCE_NGINX_CONTAINER_NAME:-sts-docker-tests-conformance-nginx}"
# And the one that mints the suite's listener certificate (#187).
STS_CONFORMANCE_TLS_CONTAINER_NAME="${STS_CONFORMANCE_TLS_CONTAINER_NAME:-sts-docker-tests-conformance-tls}"
# The four SAML interoperability peers (#189-#192), named for the same reason.
STS_SAML_SHIB_CONTAINER_NAME="${STS_SAML_SHIB_CONTAINER_NAME:-sts-docker-tests-saml-shib}"
STS_SAML_SSP_CONTAINER_NAME="${STS_SAML_SSP_CONTAINER_NAME:-sts-docker-tests-saml-ssp}"
STS_SAML_PYSAML2_CONTAINER_NAME="${STS_SAML_PYSAML2_CONTAINER_NAME:-sts-docker-tests-saml-pysaml2}"
STS_SAML_KEYCLOAK_CONTAINER_NAME="${STS_SAML_KEYCLOAK_CONTAINER_NAME:-sts-docker-tests-saml-keycloak}"
# The test peer (#586), named for the same reason.
STS_TEST_PEER_CONTAINER_NAME="${STS_TEST_PEER_CONTAINER_NAME:-sts-docker-tests-test-peer}"
# The companion (#1760: the application the remote PEP's proxy protects),
# named for the same reason.
STS_COMPANION_CONTAINER_NAME="${STS_COMPANION_CONTAINER_NAME:-sts-docker-tests-companion}"
# The client lab (#2056: real clients and virtual smart cards), named for the
# same reason.
STS_CLIENT_LAB_CONTAINER_NAME="${STS_CLIENT_LAB_CONTAINER_NAME:-sts-docker-tests-client-lab}"
# ---------------------------------------------------------------------------
# AND THE IMAGE TAGS, WHEN A PROJECT IS NAMED (2026-09-14). A tag is
# machine-wide like a container name: this launcher builds once and then
# `up`s each mode from whatever the sts image name points at by then, so
# another checkout building that name mid-run changed the code under the
# remaining modes with every job still green. A named project builds its own
# tags.
#
# THE NAMES ARE UNDER ghcr.io SINCE 2026-09-27 (IMAGE_REGISTRY, default
# ghcr.io/rcbj/iya-sts). NOTHING PUSHES THEM SINCE 2026-11-14: tests.yml
# builds them once and hands them to its test jobs as an artifact
# (.github/scripts/stack-images.sh). The tag is IMAGE_TAG when set (CI
# sets the commit), the named project otherwise, and `latest` for an unnamed
# local run — the compose files' own default. Always set, because the
# one-shot containers below name STS_IMAGE directly.
# ---------------------------------------------------------------------------
IMAGE_REGISTRY="${IMAGE_REGISTRY:-ghcr.io/rcbj/iya-sts}"
if [ -n "${IMAGE_TAG:-}" ];
then
  imageTag="${IMAGE_TAG}"
elif [ -n "${STS_DOCKER_TEST_PROJECT:-}" ];
then
  imageTag="${COMPOSE_PROJECT}"
else
  imageTag="latest"
fi
STS_IMAGE="${STS_IMAGE:-${IMAGE_REGISTRY}/sts:${imageTag}}"
XACML_PEP_IMAGE="${XACML_PEP_IMAGE:-${IMAGE_REGISTRY}/xacml-pep:${imageTag}}"
STS_TESTS_IMAGE="${STS_TESTS_IMAGE:-${IMAGE_REGISTRY}/iya-sts-tests:${imageTag}}"
SAML_SHIB_IMAGE="${SAML_SHIB_IMAGE:-${IMAGE_REGISTRY}/sts-saml-shibboleth:${imageTag}}"
SAML_SSP_IMAGE="${SAML_SSP_IMAGE:-${IMAGE_REGISTRY}/sts-saml-simplesamlphp:${imageTag}}"
SAML_PYSAML2_IMAGE="${SAML_PYSAML2_IMAGE:-${IMAGE_REGISTRY}/sts-saml-pysaml2:${imageTag}}"
SAML_KEYCLOAK_IMAGE="${SAML_KEYCLOAK_IMAGE:-${IMAGE_REGISTRY}/sts-saml-keycloak:${imageTag}}"
TEST_PEER_IMAGE="${TEST_PEER_IMAGE:-${IMAGE_REGISTRY}/sts-test-peer:${imageTag}}"
STS_COMPANION_IMAGE="${STS_COMPANION_IMAGE:-${IMAGE_REGISTRY}/sts-companion:${imageTag}}"
CLIENT_LAB_IMAGE="${CLIENT_LAB_IMAGE:-${IMAGE_REGISTRY}/sts-client-lab:${imageTag}}"
# The appconfig layer the SERVICE reads. EMPTY here and resolved after the
# arguments are parsed, by THE SERVICE'S LOG LEVEL below: which file this stack
# wants is decided by the level, because the candidates differ in nothing else.
# env/docker-tests.js exists for this stack and names it in its own header —
# env/local.js with a comment of its own — and env/test.js is the same file.
# All three are at `info` since 2026-09-12; see THE SERVICE'S LOG LEVEL below.
# Setting CONFIG_FILE in the environment pins one and that block leaves it be.
CONFIG_FILE="${CONFIG_FILE:-}"

# ---------------------------------------------------------------------------
# THE TWO WALL CLOCKS, AND WHY A LAUNCHER THAT ALREADY HAS A CI TIMEOUT NEEDS
# THEM (2026-09-10).
#
# tests/tools/compose.sh's docker_compose_bounded() carries the incident: a run
# whose last mode passed every one of its 78 jobs was reported as a FAILURE,
# because compose then sat twenty-three minutes trying to stop a database
# container and the job hit its wall clock with no summary, no exit code and no
# report uploaded.
#
# The job timeout in .github/workflows/tests.yml cannot fix that and is not
# meant to: it is the backstop for a runner that has wedged, and everything it
# catches it catches by throwing the run away. These two are the opposite — a
# bound this script reaches ITSELF, so it can say what happened, capture the
# container logs, keep the report and give the mode the verdict the suite
# actually reached.
#
#   STS_MODE_TIMEOUT      the suite, once, for one mode — every mode but
#                         `cluster`, which has a bound of its own
#                         (STS_CLUSTER_MODE_TIMEOUT, 200m; tests/tools/modes.sh,
#                         stsModeTimeout(), says why). The slowest mode ever
#                         measured here was `dispatch` at 16m when this was
#                         25m; the suite has grown to 225 jobs since, and on
#                         2026-09-14 `dispatch` was killed at 25m at job 203
#                         of 225 with nothing wrong. 50m is that measurement
#                         (about 28m) with most of it again on top.
#   STS_TEARDOWN_TIMEOUT  every `down`, and the `logs` that precedes it. These
#                         are seconds of work when they work at all, so five
#                         minutes is already the pathological case.
#
# Both are seconds and both are overridable, because a machine slower than any
# CI runner is a machine somebody will run this on.
# ---------------------------------------------------------------------------
STS_MODE_TIMEOUT="${STS_MODE_TIMEOUT:-3000}"
# The bound a mode gets unless modes.sh names one of its own; each mode's is
# set at the top of the loop below.
STS_BASE_MODE_TIMEOUT="${STS_MODE_TIMEOUT}"
STS_TEARDOWN_TIMEOUT="${STS_TEARDOWN_TIMEOUT:-300}"

# ---------------------------------------------------------------------------
# THE OPENID FOUNDATION'S CONFORMANCE SUITE (#176, 2026-09-24).
#
# rcbj's decision on #142: "a job in ./run-tests.sh that fails when a module
# fails". The jobs are tests/protocol/sts_fapi_conformance.js and, since #187,
# five more — OpenID Connect, Shared Signals, OpenID Federation, OpenID4VCI
# and OpenID4VP (tests/CLAUDE.md, *The other plans*); the suite is four
# containers in docker-compose-run-tests.yml behind the `conformance` compose
# profile — its server (a JVM), its MongoDB, its nginx and the one-shot that
# mints the nginx a certificate — started only in the modes named here, and
# the jobs are SKIPPED, with the reason, in every other one.
#
#   STS_TEST_CONFORMANCE_MODES   a comma list of modes, in modes.sh's
#                                spelling (default `memory`); empty runs the
#                                suite in none. `memory` because the FAPI-CIBA
#                                plan approves through a development-mode test
#                                control, and every plan runs in a realm of
#                                its own under the FAPI profile it tests, so a
#                                persisting mode would check the same rules
#                                over again for sixteen more minutes.
#   STS_CONFORMANCE_TIMEOUT      seconds ADDED to such a mode's bound (default
#                                15600). #176's four plans took about sixteen
#                                minutes; with #187's the six jobs took about
#                                two hours and a quarter on 2026-09-24 (the
#                                OpenID Connect job alone about ninety
#                                minutes), and the JVM a minute to start.
#                                It was 10800 until 2026-10-23, when every
#                                plan of four of those jobs gained a classical
#                                twin (tests/CLAUDE.md, *The classical twins*)
#                                and the OpenID Connect lane, the long pole,
#                                doubled; 15600 is as far as GitHub's six
#                                hours let the `openid-conformance` job go
#                                (tests/teardown_bounds.js).
# ---------------------------------------------------------------------------
STS_TEST_CONFORMANCE_MODES="${STS_TEST_CONFORMANCE_MODES-memory}"
STS_CONFORMANCE_TIMEOUT="${STS_CONFORMANCE_TIMEOUT:-15600}"

# ---------------------------------------------------------------------------
# THE SAML INTEROPERABILITY PEERS (#189-#192, 2026-09-24).
#
# Four independent SAML service providers — the Shibboleth SP 3, pysaml2,
# SimpleSAMLphp and Keycloak's SAML broker — built from tests/saml-peers/ and
# brought up behind the `saml-peers` compose profile, each driven by a job of
# its own (tests/protocol/sts_saml_interop_*.js). tests/CLAUDE.md, *THE SAML
# PEERS*, argues all of it.
#
#   STS_TEST_SAML_PEERS_MODES    a comma list of modes, in modes.sh's
#                                spelling (default `memory,single-node`, what
#                                CI runs in those modes); empty runs them in
#                                none. `single-node` because it is the
#                                deployment the peers stand in for the
#                                clients of — product mode, postgres, the
#                                AuthnRequest ID and the artifact claimed
#                                through the shared store. NOT `cluster` by
#                                default: that job's budget has no room left
#                                under the 120-minute ceiling
#                                tests/teardown_bounds.js holds, and
#                                `STS_TEST_SAML_PEERS_MODES=cluster
#                                ./run-tests.sh --modes=cluster` runs them
#                                there by hand.
#   STS_SAML_PEERS_TIMEOUT       seconds ADDED to such a mode's bound (default
#                                900): Keycloak's JVM starts when its job
#                                hands it the anchor, and the four jobs took
#                                about four minutes together on 2026-09-24.
# ---------------------------------------------------------------------------
STS_TEST_SAML_PEERS_MODES="${STS_TEST_SAML_PEERS_MODES-memory,single-node}"
STS_SAML_PEERS_TIMEOUT="${STS_SAML_PEERS_TIMEOUT:-900}"

# ---------------------------------------------------------------------------
# THE MCP GATEWAYS (#3028, section 19).
#
# agentgateway, ContextForge and ToolHive, each its project's own image by digest, in a
# compose file of their own that is layered on only here, each driven by a job
# of its own (tests/protocol/sts_agent_gateway_*.js). Envoy and a second
# agentgateway ask by external authorization (#3257,
# tests/protocol/sts_ext_authz_*.js).
# tests/CLAUDE.md, *THE MCP GATEWAYS*, argues all of it.
#
#   STS_TEST_AGENT_GATEWAYS_MODES  a comma list of modes (default none: the
#                                  images are pulled for it alone).
#   STS_AGENT_GATEWAYS_TIMEOUT     seconds ADDED to such a mode's bound
#                                  (default 900).
# ---------------------------------------------------------------------------
AGENT_GATEWAYS_COMPOSE_FILE="docker-compose-agent-gateways.yml"
STS_TEST_AGENT_GATEWAYS_MODES="${STS_TEST_AGENT_GATEWAYS_MODES:-}"
STS_AGENT_GATEWAYS_TIMEOUT="${STS_AGENT_GATEWAYS_TIMEOUT:-900}"

# ---------------------------------------------------------------------------
# THE REMOTE PEP CLUSTER (2026-11-16, rcbj: "add the reverse proxy cluster
# test. Model it after the two node remote pep cluster we have on 8081").
#
# Two more remote PEPs from the stack's own image, `pep-cluster-1` and
# `pep-cluster-2`, members of one cluster in a realm of their own, and an
# HAProxy in front of them (`pep-cluster-lb`, tests/cluster/pep-haproxy.cfg),
# brought up behind the `pep-cluster` compose profile and driven by
# tests/protocol/sts_xacml_pep_proxy_cluster.js. Each authenticates with its
# own RFC 7523 key alone, generated by mintThePepClusterCredentials() below
# in the same window as the first PEP's.
#
#   STS_TEST_PEP_CLUSTER_MODES   a comma list of modes, in modes.sh's
#                                spelling (default every mode but `fuzz`,
#                                which runs its own jobs only); empty runs
#                                them in none, and the job then declines to
#                                run with the reason. No time is added to a
#                                mode's bound: three small containers, and a
#                                job of a few minutes in the main lane.
# ---------------------------------------------------------------------------
STS_TEST_PEP_CLUSTER_MODES="${STS_TEST_PEP_CLUSTER_MODES-memory,single-node,mariadb,cluster,cells}"

BUILD=1
BUILD_ONLY=0
KEEP_STACK=0
PLAN_ONLY=0
TARGET=local
MODES_GIVEN=0
STS_TEST_ARGS="${STS_TEST_ARGS:-}"
DOCKER_SUDO=""
COMPOSE_CMD=""
COMPOSE_ENV=()
STACK_UP=0
# Whether the mode that is up has had its container logs taken (2026-09-27):
# teardown() takes them if it has not, which is what an interrupted mode
# needs — a cancelled CI job used to lose every service log with the stack.
LOGS_TAKEN=0
# The service logs captureContainerLogs() took for the mode, and the last one
# captureOneContainerLog() wrote: modelGapCheck() reads them (#1579's review).
CAPTURED_SERVICE_LOGS=()
LAST_CAPTURED_LOG=""

# The header of this file IS the usage, printed by reading it back rather than
# by keeping a second copy of it in a here-document — which is the only way the
# two cannot drift apart. The same trick as ./run-coverage.sh's.
usage()
{
  awk 'NR > 1 { if ($0 !~ /^#/) { exit } sub(/^# ?/, ""); print }' "$0"
}

# ---------------------------------------------------------------------------
# ARGUMENTS. Two are this script's own and everything else is the SUITE's —
# collected into STS_TEST_ARGS, which the compose file hands to the tests
# container and its entrypoint splits. That is what keeps this launcher from
# growing a copy of run-report.js's option list, which would then be a second
# place for an option to be added and forgotten.
# ---------------------------------------------------------------------------
while [ $# -gt 0 ];
do
  case "$1" in
    --no-build)   BUILD=0 ;;
    # BUILD AND STOP (2026-11-14): CI builds every image once, in a job of
    # its own, and the test jobs load them (--no-build). The same build as a
    # run's, with the SAML peers' profile on, so nothing is left to `up`.
    --build-only) BUILD=1; BUILD_ONLY=1 ;;
    --keep-stack) KEEP_STACK=1 ;;
    # WHAT A RUN WOULD DO, AND NOTHING ELSE (2026-11-14): the modes, each
    # one's bound, layers and job filter, and which would be skipped. It
    # reads modes.sh and this file and touches no docker — so it is safe
    # beside somebody else's run, which a second stack is not.
    --plan)       PLAN_ONLY=1 ;;
    # THE #444 JOBS (rcbj, 2026-11-15): the jobs #444 created are switched
    # off unless this is given or STS_TEST_444=on; tests/CLAUDE.md, *The #444
    # switch*. The runner reads the variable, which COMPOSE_ENV carries.
    --with-444)   STS_TEST_444=on ;;
    # WHICH MODES TO RUN, AND THIS LAUNCHER LACKED IT UNTIL 2026-09-09.
    # ./local-run-tests.sh (removed 2026-09-16) had `--modes=` since the
    # matrix arrived, and the asymmetry cost an afternoon: the failure being
    # chased was in `dispatch`, on a listener only THIS stack publishes, so
    # reproducing it meant running `memory` and `postgres` first every time.
    # It took the other launcher's spelling and meaning. A run with no
    # `--modes=` is STS_ALL_MODES in order: all six since 2026-11-14.
    --modes=*)    IFS=',' read -r -a RUN_MODES <<< "${1#--modes=}"
                  MODES_GIVEN=1 ;;
    # WHERE THE SUITE RUNS (2026-09-21) — see *THE TARGET* below.
    --target=*)   TARGET="${1#--target=}" ;;
    --verbose)    set -x ;;
    -h|--help)    usage; exit 0 ;;
    *)            STS_TEST_ARGS="${STS_TEST_ARGS} $1" ;;
  esac
  shift
done

# THE schema-validation MODE (#1353) is one container with everything in it,
# named on its own: it starts no compose project, so nothing below applies.
if [ "${RUN_MODES[*]}" = "schema-validation" ];
then
  # shellcheck disable=SC2086
  exec "${CURRENT_DIR}/tests/schema-validation/run.sh" ${STS_TEST_ARGS}
fi
STS_TEST_ARGS="${STS_TEST_ARGS# }"

# The #444 switch's value, refused here rather than inside the first mode's
# runner when it is neither word.
STS_TEST_444="${STS_TEST_444:-off}"
case "${STS_TEST_444}" in
  on|off) ;;
  *)
    echo "run-tests.sh: STS_TEST_444 must be on or off, not" \
         "'${STS_TEST_444}'." >&2
    exit 2
    ;;
esac

# ---------------------------------------------------------------------------
# A MODE'S OWN JOB FILTER, AND THE OPERATOR'S (2026-11-14).
#
# rcbj put all six modes into a bare run, and `fuzz` runs only its own jobs.
# Typing `--only=schemathesis` would narrow EVERY mode of the invocation, so
# the launcher hands that mode's filter (modes.sh, stsModeJobFilter()) to the
# runner as `--mode-only=` for that mode alone: run-report.js keeps a job only
# if the operator's --only (when there is one) AND the mode's filter both
# keep it. A mode with no filter is handed nothing and runs what --only says.
#
# THE INTERSECTION CAN BE EMPTY — `./run-tests.sh --only=crypto` asks fuzz for
# a crypto job that is not Schemathesis — and starting the isolated stack to
# have the runner refuse an empty list would be a failed mode for a run that
# asked for nothing wrong. So the launcher works it out first, over the same
# names the runner chooses from (tests/*.js and MANIFEST.js's `file:`
# entries; under --conformance-only, the conformance entries alone), and SKIPS
# the mode with the reason. The runner's own "No jobs to run" stays the
# backstop for what this cannot see (--lanes, --protocol=off).
# ---------------------------------------------------------------------------

# The operator's --only fragments, one per line: every `--only=` value split
# at its commas, and every bare word, which run-report.js reads as one too.
operatorOnlyFragments()
{
  local word
  # shellcheck disable=SC2086
  for word in ${STS_TEST_ARGS};
  do
    case "${word}" in
      --only=*) printf '%s\n' "${word#--only=}" | tr ',' '\n' ;;
      -*)       ;;
      *)        printf '%s\n' "${word}" ;;
    esac
  done | sed '/^$/d'
}

# The job names the runner chooses from: the in-process files and the
# protocol jobs' manifest entries — under `--conformance-only`, which keeps
# no in-process file, only the entries marked `conformance: true`. A
# superset is harmless here: it can only make this say "something is left"
# where the runner then says otherwise.
candidateJobFiles()
{
  local f manifest="${CURRENT_DIR}/tests/protocol/MANIFEST.js"
  if [[ " ${STS_TEST_ARGS} " == *" --conformance-only "* ]];
  then
    awk '/\{ *file: *'"'"'/ { buf = ""; on = 1 }
         on { buf = buf $0 " " }
         on && /\}/ {
           if (buf ~ /conformance: *true/ &&
               match(buf, /file: *'"'"'[^'"'"']*'"'"'/)) {
             s = substr(buf, RSTART, RLENGTH)
             sub(/file: *'"'"'/, "", s); sub(/'"'"'$/, "", s); print s
           }
           on = 0
         }' "${manifest}"
    return 0
  fi
  for f in "${CURRENT_DIR}"/tests/*.js;
  do
    basename "${f}"
  done
  sed -n "s/.*file: *'\([^']*\.js\)'.*/\1/p" "${manifest}"
}

# 0 when the mode's own filter and the operator's narrowing keep no job at
# all, which is the mode to skip; 1 otherwise (no filter, or something is
# kept).
modeFilterLeavesNothing()
{
  local mode="$1" filter frag job op ops
  filter="$(stsModeJobFilter "${mode}")"
  [ -z "${filter}" ] && return 1
  ops="$(operatorOnlyFragments)"
  # No --only: the mode's own filter decides, unless --conformance-only has
  # emptied the candidates, which the loop below finds as it does an --only.
  if [ -z "${ops}" ];
  then
    ops="${filter//,/$'\n'}"
  fi
  while IFS= read -r job;
  do
    for frag in ${filter//,/ };
    do
      case "${job}" in
        *"${frag}"*) ;;
        *) continue ;;
      esac
      while IFS= read -r op;
      do
        case "${job}" in
          *"${op}"*) return 1 ;;
        esac
      done <<< "${ops}"
    done
  done < <(candidateJobFiles)
  return 0
}

# The protocol jobs behind the #444 switch: MANIFEST.js's entries carrying
# `optIn: '444'`, read as candidateJobFiles() reads `conformance: true`. The
# in-process ones are run-report.js's UNIT_OPT_IN, empty for 444.
optIn444Jobs()
{
  awk '/\{ *file: *'"'"'/ { buf = ""; on = 1 }
       on { buf = buf $0 " " }
       on && /\}/ {
         if (buf ~ /optIn: *'"'"'444'"'"'/ &&
             match(buf, /file: *'"'"'[^'"'"']*'"'"'/)) {
           s = substr(buf, RSTART, RLENGTH)
           sub(/file: *'"'"'/, "", s); sub(/'"'"'$/, "", s); print s
         }
         on = 0
       }' "${CURRENT_DIR}/tests/protocol/MANIFEST.js"
}

# The #444 jobs this run's --only keeps (all of them with no --only).
optIn444Chosen()
{
  local job op ops
  ops="$(operatorOnlyFragments)"
  while IFS= read -r job;
  do
    [ -z "${job}" ] && continue
    if [ -z "${ops}" ];
    then
      echo "${job}"
      continue
    fi
    while IFS= read -r op;
    do
      case "${job}" in
        *"${op}"*) echo "${job}"; break ;;
      esac
    done <<< "${ops}"
  done < <(optIn444Jobs)
}

# 0 when the switch is off, an --only was typed, and every job it keeps is a
# #444 one: the run would check nothing, which the runner fails in every mode
# — so the launcher says so before building or starting anything.
onlyChoosesSwitchedOff()
{
  local job op ops kept=0 tagged
  [ "${STS_TEST_444}" = "on" ] && return 1
  ops="$(operatorOnlyFragments)"
  [ -z "${ops}" ] && return 1
  tagged="$(optIn444Jobs)"
  while IFS= read -r job;
  do
    while IFS= read -r op;
    do
      case "${job}" in
        *"${op}"*)
          if ! grep -qxF "${job}" <<< "${tagged}";
          then
            return 1
          fi
          kept=1
          break
          ;;
      esac
    done <<< "${ops}"
  done < <(candidateJobFiles)
  [ "${kept}" = "1" ]
}

# --plan: the run these arguments make, and nothing started. The bounds are
# the mode's own plus what the launcher adds for the conformance suite and
# the SAML peers, the same arithmetic as the loop below.
printPlan()
{
  local mode bound filter total=0 chosen444 n444
  chosen444="$(optIn444Chosen)"
  n444=0
  [ -n "${chosen444}" ] && n444="$(wc -l <<< "${chosen444}")"
  if [ "${STS_TEST_444}" = "on" ];
  then
    echo "#444 jobs: ON (STS_TEST_444=on): ${n444} job(s) run."
  else
    echo "#444 jobs: OFF (STS_TEST_444=off; --with-444 runs them):" \
         "${n444} job(s) reported SKIPPED in every mode, with the reason" \
         "\"#444 tests switched off (STS_TEST_444=off)\":"
    # shellcheck disable=SC2001
    [ -n "${chosen444}" ] && sed 's/^/  SKIPPED: /' <<< "${chosen444}"
    if onlyChoosesSwitchedOff;
    then
      echo "  REFUSED: every job --only keeps is a #444 one, so this run" \
           "would check nothing; --with-444 runs them."
    fi
  fi
  echo ""
  echo "Modes, in order (${#RUN_MODES[@]}):"
  for mode in "${RUN_MODES[@]}";
  do
    if ! stsModeEnv "${mode}" > /dev/null;
    then
      exit 2
    fi
    bound="$(stsModeTimeout "${mode}")"
    if printf ',%s,' "${STS_TEST_CONFORMANCE_MODES}" | grep -q ",${mode},";
    then
      bound=$(( bound + STS_CONFORMANCE_TIMEOUT ))
    fi
    if printf ',%s,' "${STS_TEST_SAML_PEERS_MODES}" | grep -q ",${mode},";
    then
      bound=$(( bound + STS_SAML_PEERS_TIMEOUT ))
    fi
    if printf ',%s,' "${STS_TEST_AGENT_GATEWAYS_MODES}" | grep -q ",${mode},";
    then
      bound=$(( bound + STS_AGENT_GATEWAYS_TIMEOUT ))
    fi
    filter="$(stsModeJobFilter "${mode}")"
    echo ""
    echo "  ${mode}: $(stsModeDescription "${mode}")"
    echo "    bound:  ${bound}s"
    printf '    layers: %s' "${COMPOSE_FILE}"
    stsModeIsCluster "${mode}" && printf ' + %s' "${CLUSTER_COMPOSE_FILE}"
    stsModeIsMariadb "${mode}" && printf ' + %s' "${MARIADB_COMPOSE_FILE}"
    stsModeIsFuzz "${mode}" && printf ' + %s' "${FUZZ_COMPOSE_FILE}"
    stsModeIsCells "${mode}" && printf ' + %s' "${CELLS_COMPOSE_FILE}"
    printf ',%s,' "${STS_TEST_AGENT_GATEWAYS_MODES}" | grep -q ",${mode}," &&
      printf ' + %s' "${AGENT_GATEWAYS_COMPOSE_FILE}"
    echo ""
    echo "    jobs:   ${filter:-every job}${STS_TEST_ARGS:+ (narrowed by: ${STS_TEST_ARGS})}"
    if printf ',%s,' "${STS_TEST_PEP_CLUSTER_MODES}" | grep -q ",${mode},";
    then
      echo "    pep cluster: two members and a balancer (STS_TEST_PEP_CLUSTER_MODES)"
    fi
    if [ "${STS_TEST_444}" != "on" ] && [ -z "${filter}" ] &&
       [ "${n444}" != "0" ];
    then
      echo "    #444:   ${n444} job(s) SKIPPED (STS_TEST_444=off)"
    fi
    if modeFilterLeavesNothing "${mode}";
    then
      echo "    SKIPPED: its own filter (${filter}) and the run's --only or --conformance-only keep no job"
    else
      total=$(( total + bound ))
    fi
  done
  echo ""
  echo "Worst case: ${total}s of mode bounds, plus the build and one" \
       "teardown (${STS_TEARDOWN_TIMEOUT}s) per mode."
}

if [ "${PLAN_ONLY}" = "1" ];
then
  printPlan
  exit 0
fi

if onlyChoosesSwitchedOff;
then
  echo "run-tests.sh: every job --only keeps (${STS_TEST_ARGS}) is one #444" \
       "created, and the #444 switch is off (STS_TEST_444=off), so this" \
       "run would check nothing. ./run-tests.sh --with-444 (or" \
       "STS_TEST_444=on) runs them." >&2
  exit 2
fi

# ---------------------------------------------------------------------------
# THE TARGET: WHERE THE SUITE RUNS (2026-09-21).
#
# **THIS IS THE ONE LAUNCHER FOR THE WHOLE SUITE, WHEREVER THE SERVICE IS.**
# There were three until that day — this file as ./run-tests.sh (a
# compose stack here, once per mode), deploy/aws/run-suite.sh (an existing AWS
# environment, driven from this machine) and the apply-test-destroy sequence
# that only .github/workflows/aws-cluster.yml performed — and rcbj asked for
# one. `run-suite.sh` is not deleted: it is what BOTH AWS targets run, and it is
# not a launcher any more; this is. `run-suite-in-aws.sh` — the suite as a task
# inside the VPC, behind the Terraform image's `suite` action — WAS deleted
# that day, with `environment/runner.tf`: rcbj asked for one AWS suite for an
# ephemeral environment and a long-lived one alike, and `run-suite.sh` already
# ran every job, the two that need a callback in a task of their own.
#
#   --target=local          (the default) the compose stack below, once per
#                           mode of tests/tools/modes.sh. Both halves: the
#                           in-process files AND every protocol job, in every
#                           mode — which is what "every mode runs all jobs"
#                           means and what tests/report/<mode>/ records.
#   --target=aws:<env>      an AWS environment that already EXISTS, e.g.
#                           aws:testidp. deploy/aws/run-suite.sh <env>: the
#                           protocol jobs from here, the two that need the
#                           service to call back in an ephemeral task in the
#                           VPC, one merged report in tests/report/aws-<env>.
#                           Never destroys the environment.
#                           STS_SUITE_IN_AWS=1 runs EVERY job in that
#                           task instead, and nothing from here (#311): the
#                           way to run a long suite against a deployment.
#   --target=aws-ephemeral[:<env>]
#                           build and push this tree's images, APPLY <env>
#                           (default `ci`), run deploy/aws/run-suite.sh against
#                           it from this machine, and
#                           DESTROY it — on success, failure or interrupt. It
#                           refuses an environment that already exists, so it
#                           can never destroy something it did not create, and
#                           refuses `testidp` by name.
#
# **AN AWS TARGET RUNS THE PROTOCOL HALF ONLY, AND CANNOT DO OTHERWISE.** The
# in-process files require this tree's modules and start processes of their
# own; there is nothing in them to point at a URL. And an AWS environment is in
# the ONE mode Terraform built it in (`testidp` is product), so `--modes=` means
# nothing there and is refused rather than ignored.
#
# **THE SUITE'S OWN OPTIONS DO NOT CROSS TO AN AWS TARGET**, because
# run-report.js's `--only=` is a substring filter and the AWS runners take a
# comma-separated list of job FILES. Rather than translate one into the other
# and be subtly wrong, an AWS target refuses them and names the variables those
# runners already read: STS_SUITE_ONLY, STS_SUITE_EXCLUDE, STS_SUITE_KEEP_REALMS
# and STS_SUITE_JOB_TIMEOUT_MS (deploy/aws/CLAUDE.md).
# ---------------------------------------------------------------------------
awsTargetRefusals()
{
  local problems=()
  [ "${MODES_GIVEN}" = "1" ] && \
    problems+=("--modes= (an AWS environment is in the one mode it was built in)")
  [ "${KEEP_STACK}" = "1" ] && \
    problems+=("--keep-stack (there is no compose stack; aws:<env> never destroys, and STS_SUITE_KEEP_ENVIRONMENT=1 keeps an ephemeral one)")
  [ -n "${STS_TEST_ARGS}" ] && \
    problems+=("'${STS_TEST_ARGS}' (use STS_SUITE_ONLY / STS_SUITE_EXCLUDE, comma-separated job files)")
  if [ "${#problems[@]}" -gt 0 ];
  then
    echo "--target=${TARGET} does not take:" >&2
    printf '  %s\n' "${problems[@]}" >&2
    exit 2
  fi
}

# The tag an ephemeral run pushes its images under: the commit, and a digest of
# whatever in the working tree is not committed, so two runs of one tree reuse
# a tag and a changed tree never does. The same derivation run-suite.sh uses.
ephemeralTag()
{
  local head dirty
  head="$(git rev-parse --short=12 HEAD)"
  dirty="$( { git diff HEAD; git ls-files --others --exclude-standard -z | \
    xargs -0 -r sha256sum; } | sha256sum | cut -c1-8)"
  echo "eph-${head}-${dirty}"
}

# The images `environment/` deploys, built from this tree and pushed: the
# service and its schema-init. The tests, runner and PEP images are
# run-suite.sh's own to build — it tags them from the same working tree.
# The build arguments are the ones
# .github/workflows/aws-cluster.yml's `images` job passes; cert-init is not
# built, because only an environment with a public name uses it and an
# ephemeral one has none.
buildAndPushEphemeralImages()
{
  local env="$1" tag="$2" account registry repo commit
  account="$(aws sts get-caller-identity --query Account --output text)" || return 1
  registry="${account}.dkr.ecr.${AWS_REGION:-us-west-2}.amazonaws.com"
  repo="${registry}/iya-sts"
  commit="$(git rev-parse HEAD)"
  echo "==> building the ${tag} images from this working tree"
  docker build -q -t "${repo}:${tag}" \
    --build-arg STS_CLOUD_SDKS="@aws-sdk/client-secrets-manager @aws-sdk/client-kms" \
    --build-arg STS_DATABASE_CA_URL=https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem \
    --build-arg GIT_COMMIT="${commit}" . > /dev/null || return 1
  docker build -q -t "${repo}:schema-${tag}" \
    -f deploy/aws/schema-init/Dockerfile . > /dev/null || return 1
  echo "==> pushing them to ${repo}"
  deploy/aws/terraform-local.sh "${env}" ecr-password | \
    docker login -u AWS --password-stdin "${registry}" > /dev/null || return 1
  local image
  for image in "${tag}" "schema-${tag}";
  do
    docker push -q "${repo}:${image}" > /dev/null || return 1
  done
  return 0
}

# Whether <env> already has an applied environment — `exists` when its outputs
# name a service, `absent` when they do not, and `unknown` when they could not
# be read at all. THREE ANSWERS AND NOT TWO, AND THE THIRD IS A REFUSAL: the
# first version answered a failed read as "absent", and its first test run
# failed exactly that way — the Terraform image could not be BUILT (apt in the
# build had no network), so the probe said nothing existed, which is the one
# answer that lets this target apply and then DESTROY an environment it did not
# create. A guard that fails open is not a guard.
awsEnvironmentState()
{
  local outputs
  if ! outputs="$(deploy/aws/terraform-local.sh "$1" output-json 2> /dev/null)";
  then
    echo unknown
    return 0
  fi
  if printf '%s' "${outputs}" | grep -q '"service_url"';
  then
    echo exists
  else
    echo absent
  fi
}

runAwsEphemeral()
{
  local env="${1:-ci}" tag rc
  if [ "${env}" = "testidp" ];
  then
    echo "--target=aws-ephemeral refuses testidp: it is a deployment, and this" >&2
    echo "target DESTROYS what it applies. --target=aws:testidp tests it." >&2
    exit 2
  fi
  case "$(awsEnvironmentState "${env}")" in
    exists)
      echo "The ${env} environment already exists, and --target=aws-ephemeral" >&2
      echo "destroys what it ran against — it will not destroy something it did" >&2
      echo "not create. Test it with --target=aws:${env}, or destroy it first" >&2
      echo "(deploy/aws/terraform-local.sh ${env} destroy)." >&2
      exit 2
      ;;
    unknown)
      echo "Could not read ${env}'s Terraform state, so this run cannot tell" >&2
      echo "whether ${env} already exists — and --target=aws-ephemeral DESTROYS" >&2
      echo "what it ran against, so it refuses rather than guess. Check that" >&2
      echo "deploy/aws/terraform-local.sh ${env} output-json works." >&2
      exit 2
      ;;
  esac
  if [ "${BUILD}" = "1" ];
  then
    tag="$(ephemeralTag)"
    buildAndPushEphemeralImages "${env}" "${tag}" || {
      echo "The images could not be built or pushed; nothing was applied." >&2
      exit 1
    }
  else
    tag="${IMAGE_TAG:?--no-build with --target=aws-ephemeral needs IMAGE_TAG, the tag the images were already pushed under}"
  fi
  # DESTROYED ON EVERY WAY OUT FROM HERE, because an apply that fails half way
  # has still created things that bill. `entrypoint.sh`'s destroy takes the
  # environment's dependent stacks down first (2026-09-21) — the gap that left
  # testidp standing on 2026-09-20.
  trap 'ephemeralTeardown "'"${env}"'"' EXIT
  trap 'exit 130' INT TERM
  echo "==> applying ${env} with images ${tag}"
  IMAGE_TAG="${tag}" deploy/aws/terraform-local.sh "${env}" apply || {
    echo "The apply of ${env} failed; it is destroyed below." >&2
    exit 1
  }
  echo "==> the suite, against ${env}, from this machine"
  "${CURRENT_DIR}/deploy/aws/run-suite.sh" "${env}"
  rc=$?
  exit "${rc}"
}

ephemeralTeardown()
{
  local env="$1"
  if [ "${STS_SUITE_KEEP_ENVIRONMENT:-0}" = "1" ];
  then
    echo "==> ${env} KEPT (STS_SUITE_KEEP_ENVIRONMENT=1). It bills until" >&2
    echo "    deploy/aws/terraform-local.sh ${env} destroy." >&2
    return 0
  fi
  echo "==> destroying ${env}"
  deploy/aws/terraform-local.sh "${env}" destroy || {
    echo "" >&2
    echo "THE DESTROY OF ${env} FAILED — it may still be running and billing." >&2
    echo "Run deploy/aws/terraform-local.sh ${env} destroy again." >&2
  }
}

case "${TARGET}" in
  local)
    ;;
  aws:?*)
    awsTargetRefusals
    [ "${BUILD}" = "1" ] || export STS_SUITE_SKIP_BUILD=1
    exec "${CURRENT_DIR}/deploy/aws/run-suite.sh" "${TARGET#aws:}"
    ;;
  aws-ephemeral|aws-ephemeral:?*)
    awsTargetRefusals
    ENV_NAME="${TARGET#aws-ephemeral}"
    runAwsEphemeral "${ENV_NAME#:}"
    ;;
  *)
    echo "--target=${TARGET}: there is no such target. There are: local," >&2
    echo "aws:<environment>, aws-ephemeral[:<environment>]." >&2
    exit 2
    ;;
esac

# ---------------------------------------------------------------------------
# PREFLIGHT. Each of these is a failure this repository has actually had, and
# each of them would otherwise arrive minutes later naming something else.
# ---------------------------------------------------------------------------
preflight()
{
  if ! resolveCompose;
  then
    echo "No usable docker here. This launcher containerizes EVERYTHING —" >&2
    echo "the service and the tests — so there is no fallback to fall back" >&2
    echo "to: without docker there is nothing to run. Either the daemon is" >&2
    echo "not running, or this user cannot reach it and sudo would need a" >&2
    echo "password (this script never prompts for one)." >&2
    if [ "${HOST_WINDOWS}" = "1" ];
    then
      echo "On Windows that is Docker Desktop: start it, and check that" >&2
      echo "\`docker.exe info\` answers from this shell." >&2
    fi
    return 1
  fi

  # THE NESTED SUBMODULE, checked here although both Dockerfiles also guard it.
  # This repository is itself a submodule of the parent project, so node-ldapjs
  # is one level deeper than `git submodule update --init` reaches, and an
  # uninitialised submodule is an EMPTY DIRECTORY: the COPY succeeds, npm
  # installs a package with no `main`, both images build, and the failure
  # arrives at container start as `Cannot find module 'ldapjs'` — a message
  # naming a package rather than a checkout. Catching it before a five-minute
  # build is worth three lines.
  if [ ! -f "${CURRENT_DIR}/node-ldapjs/package.json" ];
  then
    echo "node-ldapjs/ is empty — it is a git SUBMODULE, and this repository" >&2
    echo "is itself one, so it needs:" >&2
    echo "" >&2
    echo "    git submodule update --init --recursive" >&2
    echo "" >&2
    echo "Without it both images build and the service dies at startup with" >&2
    echo "Cannot find module 'ldapjs'." >&2
    return 1
  fi

  # The report's bind mount. Created HERE, by this user, rather than left to
  # docker: the daemon creates a missing mount point as root, and the next
  # host-side writer of tests/report (./run-coverage.sh --no-docker, or
  # somebody clearing old reports) then cannot write into it. It is still
  # written by root INSIDE the container — which is why the workflow chowns it
  # before uploading — but the directory itself stays the developer's.
  mkdir -p "${CURRENT_DIR}/tests/report" || return 1
  return 0
}

preflight || exit 1

# ---------------------------------------------------------------------------
# THE SERVICE'S LOG LEVEL, WHICH IS `info` ON THIS STACK, AND TAKES TWO KNOBS.
#
# THIS BLOCK ARGUED THE OPPOSITE UNTIL IT WAS CHANGED. It forwarded
# STS_LOG_LEVEL only when somebody had set it and said that quietening the
# service was "a choice a run makes rather than one that should be made for
# it". What that missed is that this stack makes the choice cost something a
# hand run does not: the mock logs every request, every response and every
# artifact both before and after signing at `debug`, which is about half of its
# CPU, and on a run that passes the whole record goes into a container that is
# removed at the end. So `info` is the default of THIS SCRIPT and of nothing
# else — no appconfig file is edited and a service started any other way is
# untouched — and `STS_LOG_LEVEL=debug ./run-tests.sh` is the run that
# is being read asking for the record back.
#
# THE SECOND KNOB IS THE APPCONFIG FILE, AND WITHOUT IT THIS WOULD LOOK LIKE IT
# WORKED WHILE DOING ALMOST NOTHING. STS_LOG_LEVEL reaches the loggers
# config.js registers — its own, and the `sts` logger in helpers.js that every
# protocol module destructures. It does NOT reach the modules under
# common/crypto_impl/, which each build a bunyan logger at load from
# `require(process.env.CONFIG_FILE).logLevel` and do not register it. On the
# run that measured this, the level alone left 3,869 debug lines of 3,951 —
# 3,582 of them from `xmldsig`, which is every canonicalization of every signed
# document. `common/config.js`'s registerLogger() header says the same thing
# about the krb5_* codec modules.
#
# So the level picks the FILE too: trace or debug gets env/docker-tests.js and
# therefore the whole record, anything else gets env/test.js, and those two
# differ in one key and a header comment. And it goes the other way round as
# well — a CONFIG_FILE named in the environment with no level beside it turns
# this default OFF rather than being half-overridden, because naming a file
# says something more specific than a level does and a service logging at
# `info` out of a file that says `debug` is nobody's idea of an answer.
#
# EVERY APPCONFIG FILE IN env/ IS AT `info` SINCE 2026-09-12, env/local.js and
# env/docker-tests.js included, because every function now logs its entry and
# exit at debug. So the file this block picks no longer changes the level: a
# trace or debug run raises what STS_LOG_LEVEL reaches, and the crypto_impl
# modules stay at info unless CONFIG_FILE names a file that says otherwise.
#
# The branches rather than a `:-`: an EMPTY STS_LOG_LEVEL is not a harmless
# default, because bunyan throws `unknown level name: ""` from config.js while
# the service is still loading its modules — so it never listens, and on this
# stack that arrives as a healthcheck timeout that names nothing. An exported
# empty one is therefore treated as unset.
#
# LOG_LEVEL — the SUITE's, forwarded below — gets no default because it already
# has one that is `info`: run-report.js reads it as
# `process.env.LOG_LEVEL || 'info'`, so there is nothing here to set.
# ---------------------------------------------------------------------------
STS_LEVEL="${STS_LOG_LEVEL:-}"
if [ -n "${STS_LEVEL}" ];
then
  # A level was asked for. It decides the file too, so that debug means the
  # WHOLE record rather than two thirds of it.
  if [ -z "${CONFIG_FILE}" ];
  then
    case "${STS_LEVEL}" in
      trace|debug) CONFIG_FILE="./env/docker-tests.js" ;;
      *)           CONFIG_FILE="./env/test.js" ;;
    esac
  fi
elif [ -n "${CONFIG_FILE}" ];
then
  # A FILE was named and no level was. The file decides, both halves of it, and
  # this script forwards no level of its own — otherwise pinning the debug file
  # would have produced a service logging at info out of one that says debug,
  # which is the confusing half-answer this whole block exists to avoid.
  :
else
  STS_LEVEL="info"
  CONFIG_FILE="./env/test.js"
fi

# ---------------------------------------------------------------------------
# THE REMOTE PEP'S IDENTITY. The subject is what the certificate carries and
# the CN out of it is what the mock files the registration under; the realm is
# the one tests/protocol/sts_xacml_remote_pep.js creates and LEAVES STANDING
# (no job here removes a realm since 2026-09-06). The stack is built fresh for
# every run, so nothing carries over between them.
# ---------------------------------------------------------------------------
XACML_PEP_SUBJECT="${XACML_PEP_SUBJECT:-CN=remote-pep-1,OU=remote-peps,O=iya-sts}"
XACML_PEP_REALM="${XACML_PEP_REALM:-pep-e2e}"
XACML_PEP_NAME="$(printf '%s' "${XACML_PEP_SUBJECT}" \
  | sed -n 's/.*CN=\([^,]*\).*/\1/p')"
# ABSOLUTE, because compose resolves a bind mount's source against the compose
# file's directory. Inside the run's own report directory so that a private key
# this script generates goes when somebody clears the reports.
XACML_PEP_CERT_DIR="${CURRENT_DIR}/tests/report/pep-credential"
# THE REMOTE PEP CLUSTER'S TWO MEMBERS (2026-11-16): their names, which are
# also their compose host names (docker-compose-run-tests.yml), the realm they
# poll, which tests/protocol/sts_xacml_pep_proxy_cluster.js creates and leaves
# standing, and one credential directory per member under the report tree, as
# the first PEP's is.
XACML_PEP_CLUSTER_REALM="${XACML_PEP_CLUSTER_REALM:-pep-cluster-e2e}"
XACML_PEP_CLUSTER_MEMBERS="pep-cluster-1 pep-cluster-2"
XACML_PEP_CLUSTER_CERT_DIR="${CURRENT_DIR}/tests/report/pep-cluster-credential"
XACML_PEP_CLUSTER_1_CONTAINER_NAME="${XACML_PEP_CLUSTER_1_CONTAINER_NAME:-xacml-pep-docker-tests-cluster-1}"
XACML_PEP_CLUSTER_2_CONTAINER_NAME="${XACML_PEP_CLUSTER_2_CONTAINER_NAME:-xacml-pep-docker-tests-cluster-2}"
XACML_PEP_CLUSTER_LB_CONTAINER_NAME="${XACML_PEP_CLUSTER_LB_CONTAINER_NAME:-xacml-pep-docker-tests-cluster-lb}"

ADMIN_API_CLIENT_SECRET="${ADMIN_API_CLIENT_SECRET:-$(head -c 24 /dev/urandom \
  | base64 | tr -d '/+=' | head -c 24)}"
export ADMIN_API_CLIENT_SECRET

# A secret for one stack's life, in the shape the client secret above uses.
freshSecret()
{
  head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 24
}

# ---------------------------------------------------------------------------
# THE STACK'S OWN SUBNET (2026-09-12), chosen as ./local-run-tests.sh chose
# its own until it was removed (2026-09-16) — see freeSubnet() in
# tests/tools/compose.sh, which argues it.
#
# docker-compose-run-tests.yml names `172.30.0.0/24` because a realm's SPIFFE
# listeners need addresses that do not move between starts, and a network is
# MACHINE-WIDE however the project is named. So two runs of this launcher — a
# CI agent with two workspaces, which is the case STS_DOCKER_TEST_PROJECT
# exists for — collided on the address space before either brought up a
# container.
#
# THE BASE IS 172.30; THE REMOVED LAUNCHER'S WAS 172.29, which kept one run of
# each off the scan entirely. Placed after the preflight because
# freeSubnet() asks docker, and whether that needs `sudo` is what
# resolveCompose() answers.
# ---------------------------------------------------------------------------
if [ -z "${STS_NETWORK_SUBNET:-}" ];
then
  STS_NETWORK_SUBNET="$(freeSubnet 172.30)"
  if [ -z "${STS_NETWORK_SUBNET}" ];
  then
    echo "No free /24 could be found in 172.30.0.0/16 for the stack's own" >&2
    echo "network. Every one of the 256 overlaps a docker network or a route" >&2
    echo "on this machine — \`docker network ls\` and \`ip route\` say which." >&2
    echo "STS_NETWORK_SUBNET names one explicitly." >&2
    exit 1
  fi
fi
# The addresses inside it, derived from the SUBNET and never from the base:
# the scan hands back `172.30.1.0/24` as readily as `172.30.0.0/24`, and an
# address built from the first two octets would sit outside the network
# compose is about to create.
STS_NETWORK_BITS="${STS_NETWORK_SUBNET##*/}"
STS_NETWORK_PREFIX="${STS_NETWORK_SUBNET%/*}"
STS_NETWORK_PREFIX="${STS_NETWORK_PREFIX%.*}"
STS_SERVICE_ADDRESS="${STS_NETWORK_PREFIX}.10"
# The `cells` mode's entry cell (#98): refused here, before any stack starts,
# rather than when the mode is reached after the others have run.
case "${STS_TEST_CELLS_ENTRY:-a}" in
  a|b) ;;
  *)
    echo "run-tests.sh: STS_TEST_CELLS_ENTRY must be a or b, not" \
         "'${STS_TEST_CELLS_ENTRY}'." >&2
    exit 2
    ;;
esac
STS_SERVICE_EXTRA_IPS="${STS_NETWORK_PREFIX}.11/${STS_NETWORK_BITS}"
STS_SERVICE_EXTRA_IPS="${STS_SERVICE_EXTRA_IPS} ${STS_NETWORK_PREFIX}.12/${STS_NETWORK_BITS}"
STS_SERVICE_EXTRA_IPS="${STS_SERVICE_EXTRA_IPS} ${STS_NETWORK_PREFIX}.13/${STS_NETWORK_BITS}"

# THE HOSTS A PRODUCT MODE'S SERVICE DIALS (#2481), for
# STS_SECURITY_OUTBOUND_ALLOWED_HOSTS in "A PRODUCT-MODE MODE" below. Each is
# a name the service reaches something by on this stack's network:
#   tests                   the runner: every job's own listeners
#                           (OUTBOUND_TEST_HOST / GNAP_PUSH_HOST /
#                           CONFORMANCE_CALLBACK_HOST), partners, SCIM
#                           providers, audit sinks, the ICAP stand-in
#   test-peer               the test peer (#586)
#   sts, sts2, sts-lb, localhost
#                           the service itself, a cluster node, the balancer
#                           (a SCIM client into another realm, a partner
#                           that is this service)
#   xacml-pep, pep-cluster-1, pep-cluster-2, pep-cluster-lb
#                           the remote PEPs' notify URLs
#   mailpit, client-lab     the SMTP relays (MAILPIT_SMTP_HOST,
#                           CLIENT_LAB_SMTP_HOST)
#   companion               the demonstration companion
#   openbao                 a secret destination on the stack's OpenBao
#   postgres, mariadb       the attribute-source databases
#                           (STS_TEST_ATTRIBUTE_DB_URL, _MYSQL_URL)
#   localhost.emobix.co.uk  the OpenID conformance suite
#   saml-shib, saml-ssp, saml-pysaml2, saml-keycloak
#                           the SAML peers
#   private, loopback       the addresses those names resolve to on this
#                           stack's network, and this host (#2587): since
#                           the list names internal addresses too, a list
#                           without them refuses every name above in
#                           product. They are the product default's two
#                           groups, which a written list replaces.
STS_TEST_OUTBOUND_HOSTS="private,loopback"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},tests,test-peer,sts,sts2"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},sts-lb,localhost"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},xacml-pep,pep-cluster-1"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},pep-cluster-2,pep-cluster-lb"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},mailpit,client-lab,companion"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},openbao,postgres,mariadb"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},localhost.emobix.co.uk"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},saml-shib,saml-ssp"
STS_TEST_OUTBOUND_HOSTS="${STS_TEST_OUTBOUND_HOSTS},saml-pysaml2,saml-keycloak"

COMPOSE_ENV=(
  "COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT}"
  # The network and the three addresses in it, chosen above. Named here for the
  # reason every other variable in this array is: what a run does not name is
  # the compose file's default, and that default is the same literal for every
  # run on this machine.
  "STS_NETWORK_SUBNET=${STS_NETWORK_SUBNET}"
  "STS_ADDRESS=${STS_SERVICE_ADDRESS}"
  "STS_SPIFFE_GRPC_HOST=${STS_SERVICE_ADDRESS}"
  "STS_EXTRA_IPS=${STS_SERVICE_EXTRA_IPS}"
  "STS_CONTAINER_NAME=${STS_CONTAINER_NAME}"
  "STS_BAO_CONTAINER_NAME=${STS_BAO_CONTAINER_NAME}"
  "STS_BAO_TLS_CONTAINER_NAME=${STS_BAO_TLS_CONTAINER_NAME}"
  "STS_BAO_SEED_CONTAINER_NAME=${STS_BAO_SEED_CONTAINER_NAME}"
  # A test stack never restarts `sts` by itself: the compose file's default
  # (`unless-stopped`) brings an exited service back within seconds, which
  # would hide a crash the run must see and loop a start that fails on
  # purpose.
  "STS_RESTART=no"
  # The keystore, per mode — see tests/tools/modes.sh. `persisted` in the
  # production modes is what makes the key-encryption key come out of the store.
  "STS_KEYS_SOURCE=${STS_KEYS_SOURCE:-generated}"
  "STS_TESTS_CONTAINER_NAME=${STS_TESTS_CONTAINER_NAME}"
  "STS2_CONTAINER_NAME=${STS2_CONTAINER_NAME}"
  "STS_LB_CONTAINER_NAME=${STS_LB_CONTAINER_NAME}"
  "STS_POSTGRES_GLOBAL_CONTAINER_NAME=${STS_POSTGRES_GLOBAL_CONTAINER_NAME}"
  "STS_POSTGRES_CELLB_CONTAINER_NAME=${STS_POSTGRES_CELLB_CONTAINER_NAME}"
  "STS_CELL_KEK_CONTAINER_NAME=${STS_CELL_KEK_CONTAINER_NAME}"
  "STS_CELL_LINK_CONTAINER_NAME=${STS_CELL_LINK_CONTAINER_NAME}"
  "STS_CONFORMANCE_MONGO_CONTAINER_NAME=${STS_CONFORMANCE_MONGO_CONTAINER_NAME}"
  "STS_CONFORMANCE_SERVER_CONTAINER_NAME=${STS_CONFORMANCE_SERVER_CONTAINER_NAME}"
  "STS_CONFORMANCE_NGINX_CONTAINER_NAME=${STS_CONFORMANCE_NGINX_CONTAINER_NAME}"
  "STS_CONFORMANCE_TLS_CONTAINER_NAME=${STS_CONFORMANCE_TLS_CONTAINER_NAME}"
  # The conformance suite's three, pinned above the service's extra
  # addresses (`.11` to `.13`), which docker's allocator cannot see.
  "CONFORMANCE_MONGO_ADDRESS=${STS_NETWORK_PREFIX}.40"
  "CONFORMANCE_SERVER_ADDRESS=${STS_NETWORK_PREFIX}.41"
  "CONFORMANCE_NGINX_ADDRESS=${STS_NETWORK_PREFIX}.42"
  "CONFORMANCE_TLS_ADDRESS=${STS_NETWORK_PREFIX}.47"
  "STS_SAML_SHIB_CONTAINER_NAME=${STS_SAML_SHIB_CONTAINER_NAME}"
  "STS_SAML_SSP_CONTAINER_NAME=${STS_SAML_SSP_CONTAINER_NAME}"
  "STS_SAML_PYSAML2_CONTAINER_NAME=${STS_SAML_PYSAML2_CONTAINER_NAME}"
  "STS_SAML_KEYCLOAK_CONTAINER_NAME=${STS_SAML_KEYCLOAK_CONTAINER_NAME}"
  # The SAML peers' four, above the conformance suite's (#189-#192).
  "SAML_SHIB_ADDRESS=${STS_NETWORK_PREFIX}.43"
  "SAML_SSP_ADDRESS=${STS_NETWORK_PREFIX}.44"
  "SAML_PYSAML2_ADDRESS=${STS_NETWORK_PREFIX}.45"
  "SAML_KEYCLOAK_ADDRESS=${STS_NETWORK_PREFIX}.46"
  # ---- the test peer (#586) ------------------------------------------------
  # In EVERY local mode: the far party the protocol jobs talk to — SAML SP and
  # RP, WS-Federation RP, the RFC 9470 and GNAP resource servers, the SSF
  # receiver. Pinned above the conformance TLS writer's `.47`, for the
  # conformance suite's reason. The URL is what tells a job the peer is
  # there; an AWS target names none, and the jobs that need it skip.
  "STS_TEST_PEER_CONTAINER_NAME=${STS_TEST_PEER_CONTAINER_NAME}"
  "TEST_PEER_ADDRESS=${STS_NETWORK_PREFIX}.48"
  "STS_TEST_PEER_URL=http://test-peer:9600"
  "TEST_PEER_CA_FILE=/run/sts-test/test-peer/ca.crt"
  # ---- the companion (#1760) -----------------------------------------------
  # In EVERY local mode, for two things: `/pep-app`, the application the
  # remote PEP's reverse proxy protects in sts_xacml_remote_pep.js, and
  # `/agent-lab` (#3028), which the sts_agent_mcp.js and sts_agent_audit.js
  # jobs drive. Pinned beside the test peer, for its reason. The URL is where
  # the PEP and the runner both reach it; an AWS target names none, and what
  # needs it skips.
  "STS_COMPANION_CONTAINER_NAME=${STS_COMPANION_CONTAINER_NAME}"
  "COMPANION_ADDRESS=${STS_NETWORK_PREFIX}.49"
  "XACML_PEP_UPSTREAM_URL=http://companion:9700"
  "STS_COMPANION_URL=http://companion:9700"
  # ---- the client lab (#2056) ----------------------------------------------
  # In EVERY local mode: the real clients and the virtual OpenPGP and PIV
  # cards the realistic jobs (#2057-#2062) drive. Pinned at `.53`, above the
  # PEP cluster's `.52`, for the conformance suite's reason. The URL is what
  # tells a job the lab is there; an AWS target names none, and a job that
  # carries `clientLab: true` is reported skipped.
  "STS_CLIENT_LAB_CONTAINER_NAME=${STS_CLIENT_LAB_CONTAINER_NAME}"
  "CLIENT_LAB_ADDRESS=${STS_NETWORK_PREFIX}.53"
  "CLIENT_LAB_URL=http://client-lab:9610"
  # ---- the MCP gateways (#3028) --------------------------------------------
  "AGENT_GATEWAYS_PREPARE_ADDRESS=${STS_NETWORK_PREFIX}.60"
  "AGENTGATEWAY_ADDRESS=${STS_NETWORK_PREFIX}.61"
  "CONTEXTFORGE_ADDRESS=${STS_NETWORK_PREFIX}.62"
  "TOOLHIVE_ADDRESS=${STS_NETWORK_PREFIX}.63"
  "TOOLHIVE_SHELL_ADDRESS=${STS_NETWORK_PREFIX}.64"
  "ENVOY_ADDRESS=${STS_NETWORK_PREFIX}.65"
  "AGENTGATEWAYGRPC_ADDRESS=${STS_NETWORK_PREFIX}.66"
  "LITELLM_ADDRESS=${STS_NETWORK_PREFIX}.67"
  "LITELLM_DB_ADDRESS=${STS_NETWORK_PREFIX}.68"
  "CONFIG_FILE=${CONFIG_FILE}"
  "STS_TEST_ARGS=${STS_TEST_ARGS}"
  # The #444 switch (rcbj, 2026-11-15), `off` unless --with-444 or the host
  # said `on`: the runner in the tests container reads it.
  "STS_TEST_444=${STS_TEST_444}"
  # The token-exchange chain job's token log, off unless the host sets it.
  "STS_TOKEN_LOG=${STS_TOKEN_LOG:-}"
  # ---------------------------------------------------------------------
  # TLS ON THE MAIN PORT (2026-08-30), and the URL the runner dials with it.
  #
  # BOTH, because they are two variables in the compose file and a stack where
  # they disagree is a stack where every protocol job fails on a closed
  # socket. The compose file defaults each to the same answer; naming them
  # here is what makes an operator's `STS_HTTPS=false ./run-tests.sh`
  # actually reach compose, since `sudo` empties the environment — see
  # tests/tools/compose.sh.
  #
  # `sts` and not `localhost`: this runner publishes no port at all, and that
  # hostname is one of the certificate's SANs (`tls.hostnames` in
  # common/config.js: localhost, sts, sts-mock, sts.example.com). A different
  # name here would be a certificate error in every job rather than a
  # connection error in one.
  # ---------------------------------------------------------------------
  "STS_HTTPS=${STS_HTTPS:-true}"
  "STS_TEST_SERVICE_URL=$([ "${STS_HTTPS:-true}" = "true" ] && echo https || echo http)://sts:8081"
  # AND THE ADDRESS INSIDE EVERY CERTIFICATE (2026-09-13): the CRL, OCSP and
  # caIssuers URLs the service writes are followed by
  # sts_pki_distribution_points from this runner, so they must name the
  # service the way the runner does — `sts`, on the plain-HTTP revocation
  # listener, which is plain whatever STS_HTTPS says about the main port.
  "PKI_DISTRIBUTION_BASE_URL=http://sts:8082"
  # ---- the remote PEP and the key it authenticates with -------------------
  # The /xacml/pep endpoints are gated: a PEP is admitted by a DPoP-bound
  # access token from its RFC 7523 self-assertion, signed with a key
  # registered on a directory entry in the `remote-peps` group. Since phase 4
  # of #1827's follow-up (2026-11-16) that is its ONLY credential: no client
  # certificate is minted or mounted, and XACML_PEP_TLS_CERT/KEY are no
  # longer set. mintThePepCredential() below generates the key between
  # bringing the service up and starting the PEP.
  # As compose.exe reads a path on Windows (#512); this script's own
  # `rm` and `mkdir` of it keep the shell's form.
  "XACML_PEP_CERT_DIR=$(hostPath "${XACML_PEP_CERT_DIR}")"
  # THE ASSERTION KEY (#1827's follow-up, phase 3): mintThePepCredential()
  # generates it with a certificate request, and the job registers the
  # request once the PEP's entry exists in its realm. The service never
  # sees the key.
  "XACML_PEP_ASSERTION_KEY=/certs/pep-assertion.key"
  # THE REGISTERED NAME IS THE CERTIFICATE'S COMMON NAME. `xacml.js` files a
  # registration under the certificate and ignores the body, so a PEP_NAME that
  # differed would leave `sync.js` polling with a `?pep=` nobody has a row for.
  "XACML_PEP_NAME=${XACML_PEP_NAME}"
  "XACML_PEP_REALM=${XACML_PEP_REALM}"
  "XACML_PEP_URL=http://xacml-pep:9090"
  # ---- the PEP's HTTPS listener (2026-09-13) -------------------------------
  # The pair is issued by the realm the PEP registers to, so it cannot exist
  # before the job creates that realm: the PEP is pointed at two paths under
  # its mount that are empty when it starts, and sts_xacml_remote_pep.js writes
  # the pair there after issuing it. The job sees the same directory under the
  # report mount, which is why XACML_PEP_SERVER_CERT_DIR is a path inside the
  # tests container and the other two are paths inside the PEP's.
  "XACML_PEP_HTTPS_CERT=/certs/server/pep-server.crt"
  "XACML_PEP_HTTPS_KEY=/certs/server/pep-server.key"
  "XACML_PEP_HTTPS_URL=https://xacml-pep:9443"
  "XACML_PEP_SERVER_CERT_DIR=/usr/src/sts/tests/report/pep-credential/server"
  # ---- the PEP's reverse proxy (#1760) -------------------------------------
  # Its two listeners, by the PEP's compose name: 9180 plain, and 9543 over
  # the same pair as 9443, which listens once the job has written it. And
  # the session recheck at zero, so a sign-out at the service is seen on the
  # very next access the job makes.
  "XACML_PEP_PROXY_URL=http://xacml-pep:9180"
  "XACML_PEP_PROXY_HTTPS_URL=https://xacml-pep:9543"
  "XACML_PEP_PROXY_SESSION_RECHECK_MS=0"
  # ---- the remote PEP cluster (2026-11-16) --------------------------------
  # Its three containers' names and pinned addresses, and the members'
  # credential directory as compose mounts it, in every mode: compose reads
  # them only where the mode turns the `pep-cluster` profile on (the mode
  # loop, which also hands the runner where everything is). `.50` to `.52`,
  # above the companion's `.49`, for the conformance suite's reason.
  "XACML_PEP_CLUSTER_1_CONTAINER_NAME=${XACML_PEP_CLUSTER_1_CONTAINER_NAME}"
  "XACML_PEP_CLUSTER_2_CONTAINER_NAME=${XACML_PEP_CLUSTER_2_CONTAINER_NAME}"
  "XACML_PEP_CLUSTER_LB_CONTAINER_NAME=${XACML_PEP_CLUSTER_LB_CONTAINER_NAME}"
  "PEP_CLUSTER_1_ADDRESS=${STS_NETWORK_PREFIX}.50"
  "PEP_CLUSTER_2_ADDRESS=${STS_NETWORK_PREFIX}.51"
  "PEP_CLUSTER_LB_ADDRESS=${STS_NETWORK_PREFIX}.52"
  "XACML_PEP_CLUSTER_CERT_DIR=$(hostPath "${XACML_PEP_CLUSTER_CERT_DIR}")"
  # ---- the management API's client secret, pinned for this run ------------
  # `/admin-api` requires an access token, and the token is obtained by the
  # seeded `sts-api-client` client with `client_credentials`. That client's
  # secret is minted at every start and is readable only THROUGH the API it
  # unlocks — a bootstrap hole — so `adminApi.clientSecret` exists to pin it.
  #
  # A FRESH SECRET PER RUN rather than a constant in this file: it lives as
  # long as one stack, it never reaches a repository, and two runs on one
  # machine cannot lend each other a token. It is generated at the top of this
  # block rather than inside the mode loop because the CLIENT is seeded once
  # per start and the token is minted per mode — one secret, three tokens.
  "ADMIN_API_CLIENT_SECRET=${ADMIN_API_CLIENT_SECRET}"
)
if [ -n "${STS_LEVEL}" ];
then
  COMPOSE_ENV+=("STS_LOG_LEVEL=${STS_LEVEL}")
fi
# The SUITE's level, forwarded only when it has one; see the block above for
# why it needs no default of its own.
if [ -n "${LOG_LEVEL:-}" ];
then
  COMPOSE_ENV+=("LOG_LEVEL=${LOG_LEVEL}")
fi
if [ -n "${STS_IMAGE:-}" ];
then
  COMPOSE_ENV+=("STS_IMAGE=${STS_IMAGE}")
fi
if [ -n "${XACML_PEP_IMAGE:-}" ];
then
  COMPOSE_ENV+=("XACML_PEP_IMAGE=${XACML_PEP_IMAGE}")
fi
if [ -n "${STS_TESTS_IMAGE:-}" ];
then
  COMPOSE_ENV+=("STS_TESTS_IMAGE=${STS_TESTS_IMAGE}")
fi
# Where the third-party images come from (the ghcr.io mirror): forwarded
# only when set, so the compose files' default stands otherwise.
if [ -n "${IMAGE_MIRROR:-}" ];
then
  COMPOSE_ENV+=("IMAGE_MIRROR=${IMAGE_MIRROR}")
fi
for peerImage in SAML_SHIB_IMAGE SAML_SSP_IMAGE SAML_PYSAML2_IMAGE \
                 SAML_KEYCLOAK_IMAGE TEST_PEER_IMAGE STS_COMPANION_IMAGE \
                 CLIENT_LAB_IMAGE;
do
  if [ -n "${!peerImage:-}" ];
  then
    COMPOSE_ENV+=("${peerImage}=${!peerImage}")
  fi
done
# ---------------------------------------------------------------------------
# WHERE THE SERVICE IS, AS THE LAUNCHER'S OWN ONE-SHOT CONTAINERS DIAL IT
# (2026-09-14). `sts` in every mode but `cluster`, where it is the balancer —
# the token is minted and the PEP's anchor posted THROUGH it, like everything
# a job does. Set per mode by the loop.
# ---------------------------------------------------------------------------
SERVICE_HOST="sts"
serviceUrl()
{
  printf '%s://%s:8081' \
    "$([ "${STS_HTTPS:-true}" = "true" ] && echo https || echo http)" \
    "${SERVICE_HOST}"
}

# ---------------------------------------------------------------------------
# THE CONTAINERS' OWN LOGS, KEPT BESIDE THE JOBS'.
#
# TWO of them, and the second arrived 2026-09-07. The `sts` one is the mock's
# account of what it actually issued, which is what a failing protocol job is
# read from. The `tests` one is THE RUNNER'S OWN, and until that day it existed
# nowhere at all: this launcher streams it to the terminal through
# `up --abort-on-container-exit` and then removes the container, so everything
# the runner said ABOUT the run — which jobs it chose, the ones it could not
# start and why, the summary, the reason a job was reported SKIPPED — lived in
# a scrollback buffer and in nothing else. The per-job logs run-report.js
# writes are the jobs' output and not the runner's; a job that never started
# has no log there to read, and that is exactly the case somebody comes back to
# a report for.
#
# BOTH HAVE TO BE COLLECTED BEFORE THE TEARDOWN, because a removed container
# takes its log with it. Named `00-` so they sort above the jobs in the
# report's logs directory, exactly as the in-process service's log is named by
# run-report.js.
#
# THE DESTINATION IS PER MODE, AND IT WAS `tests/report/latest` UNTIL
# 2026-09-07 — which had stopped being this run's report the day the mode
# matrix landed. Each mode is handed `--report-dir=tests/report/<mode>`, so
# `latest` under that directory is the one this mode wrote and the bare
# `tests/report/latest` is whatever the last mode-less run left behind, quite
# possibly weeks old. The symptom was the worst kind: a service log sitting
# beside a report it had nothing to do with.
# ---------------------------------------------------------------------------
captureContainerLogs()
{
  local mode="$1"
  CAPTURED_SERVICE_LOGS=()
  if [ "${STACK_UP}" != "1" ];
  then
    return 0
  fi
  captureOneContainerLog "${mode}" sts   "00-iya-sts-service.log" "Service log"
  CAPTURED_SERVICE_LOGS+=("${LAST_CAPTURED_LOG}")
  # The `cluster` mode's node B and balancer, whose logs go with their
  # containers too (2026-09-14). Node A keeps the name every mode uses.
  if stsModeIsCluster "${mode}";
  then
    captureOneContainerLog "${mode}" sts2   "00-iya-sts-service-node-b.log" \
      "Node B log"
    CAPTURED_SERVICE_LOGS+=("${LAST_CAPTURED_LOG}")
    captureOneContainerLog "${mode}" sts-lb "00-load-balancer.log" \
      "Balancer log"
  fi
  # The `cells` mode's cell B (#98), whose log goes with its container.
  if stsModeIsCells "${mode}";
  then
    captureOneContainerLog "${mode}" sts2   "00-iya-sts-service-cell-b.log" \
      "Cell B log"
    CAPTURED_SERVICE_LOGS+=("${LAST_CAPTURED_LOG}")
  fi
  # The test peer's (#586): one line per message any role received, and
  # why it refused one — what a job's failure against it is read beside.
  captureOneContainerLog "${mode}" test-peer "00-test-peer.log" \
    "Test peer log"
  # The companion's (#1760): one line per request that reached `/pep-app`,
  # the application behind the remote PEP's proxy.
  captureOneContainerLog "${mode}" companion "00-companion.log" \
    "Companion log"
  # The client lab's (#2056): its cards' start, and one line per client a
  # job ran there.
  captureOneContainerLog "${mode}" client-lab "00-client-lab.log" \
    "Client lab log"
  # The remote PEP cluster's (2026-11-16), in the modes that start it: each
  # member's own account of its registration, pulls and proxied requests,
  # and the balancer's connection log.
  if [ "${PEP_CLUSTER_THIS_MODE:-0}" = "1" ];
  then
    captureOneContainerLog "${mode}" pep-cluster-1 "00-pep-cluster-1.log" \
      "PEP member 1"
    captureOneContainerLog "${mode}" pep-cluster-2 "00-pep-cluster-2.log" \
      "PEP member 2"
    captureOneContainerLog "${mode}" pep-cluster-lb "00-pep-cluster-lb.log" \
      "PEP balancer"
  fi
  # The MCP gateways' (#3028), in the modes that start them.
  if printf ',%s,' "${STS_TEST_AGENT_GATEWAYS_MODES}" | grep -q ",${mode},";
  then
    local gateway
    for gateway in agentgateway contextforge toolhive envoy \
                   agentgatewaygrpc litellm litellm-db;
    do
      captureOneContainerLog "${mode}" "${gateway}" "00-${gateway}.log" \
        "${gateway} log"
    done
  fi
  captureOneContainerLog "${mode}" tests "00-test-runner.log"      "Runner log"
}

# BESIDE THE JOBS' LOGS IF THAT IS POSSIBLE, AND ONE DIRECTORY UP IF IT IS NOT.
# The report is written from inside the tests container, which runs as ROOT
# through the bind mount, so `tests/report/<mode>/latest/logs` belongs to root
# and this script does not. `tests/report` itself was made by the preflight as
# the user running this, so a file can always be put there. Both cases are
# ordinary rather than exceptional — the second is also what a run that failed
# before writing any report at all gets, which is precisely when these logs are
# the only evidence there is. The fallback name carries the MODE, because three
# modes falling back would otherwise be three writes to one path and only the
# last of them would survive.
#
# **AND ONLY BESIDE A REPORT THIS MODE WROTE (2026-09-14).** `latest` is the
# newest report of that mode from ANY run — ./local-run-tests.sh's included,
# while it existed (removed 2026-09-16) —
# so a mode whose runner never started wrote its two logs over another run's
# `00-iya-sts-service.log` and `00-test-runner.log`, destroying that report's
# evidence and leaving this run's where nobody would look for it.
MODE_MARKER="${CURRENT_DIR}/tests/report/.run-tests-mode-start"

# Did the runner write a report under tests/report/<mode> after this mode's
# `up` began? A report directory's `logs` gains an entry per job, so its
# modification time moves during the mode.
modeWroteReport()
{
  local mode="$1"
  local logs="${CURRENT_DIR}/tests/report/${mode}/latest/logs"
  [ -f "${MODE_MARKER}" ] && [ -d "${logs}" ] &&
    [ "${logs}" -nt "${MODE_MARKER}" ]
}

captureOneContainerLog()
{
  local mode="$1" service="$2" name="$3" label="$4"
  local logs="${CURRENT_DIR}/tests/report/${mode}/latest/logs"
  local dest="${logs}/${name}"
  if ! modeWroteReport "${mode}" ||
     ! ( [ -d "${logs}" ] && touch "${dest}" 2> /dev/null );
  then
    mkdir -p "${CURRENT_DIR}/tests/report" 2> /dev/null || true
    dest="${CURRENT_DIR}/tests/report/${mode}-${name}"
  fi
  # BOUNDED for the reason the teardown below is: this runs against a stack
  # that has just been stopped, and the case worth collecting a log for is
  # exactly the case where that stop did not go well.
  docker_compose_bounded "${STS_TEARDOWN_TIMEOUT}" \
    "${COMPOSE_FILE_ARGS[@]}" logs --no-color "${service}" \
    > "${dest}" 2>&1 || true
  printf '%-12s %s\n' "${label}:" "${dest}"
  # Where it went, for modelGapCheck(): the fallback name is as likely as
  # the report's own, and recomputing it here would be a second copy.
  LAST_CAPTURED_LOG="${dest}"
}

# ---------------------------------------------------------------------------
# A MODEL GAP IN A SERVICE LOG FAILS THE MODE (#1579's review, 2026-11-13).
#
# The model HOLDS what the service answers rather than refusing it (rcbj's
# decision on #1579): a member the model does not name, a wrong type, an
# undeclared error code is logged under the family's code — STS-OAUTH-1005,
# STS-SAML-0121, STS-GNAP-0910 and the rest — and the answer is sent as it
# was built. So nothing failed on one: #1655 shipped a GNAP model that logged
# STS-GNAP-0910 on every approval view, and every mode stayed green until
# #1686 read a log. The service stays advisory; THIS is where a gap fails.
#
# tests/tools/model-gap-scan.js reads every node's captured log (node A, and
# node B or cell B where the mode has one) for the bracketed tag of any code
# in its MODEL_GAP_CODES — a list tests/model_gap_scan.js holds to the error
# table and to every hold() site, so a family added later cannot be missed —
# and names each code with its count and its first line. Run on the HOST
# after the logs are taken, which is why it is a leaf needing only node: the
# host already runs node for tests/tools/compose.sh's subnet choice. Its
# report is tests/report/<mode>-97-model-gaps.log. A log that could not be
# read fails the check too: a check that could not run has not passed.
# STS_TEST_MODEL_GAP_CHECK=0 skips it, and says so.
# ---------------------------------------------------------------------------
modelGapCheck()
{
  local mode="$1" dest rc one
  local paths=()
  dest="${CURRENT_DIR}/tests/report/${mode}-97-model-gaps.log"
  if [ "${STS_TEST_MODEL_GAP_CHECK:-1}" != "1" ];
  then
    echo "Mode ${mode}: the model-gap check is off" \
         "(STS_TEST_MODEL_GAP_CHECK=${STS_TEST_MODEL_GAP_CHECK})."
    return 0
  fi
  if [ "${#CAPTURED_SERVICE_LOGS[@]}" -eq 0 ];
  then
    # No stack came up, so no log was taken; the mode's own verdict says why.
    return 0
  fi
  for one in "${CAPTURED_SERVICE_LOGS[@]}"; do
    paths+=("$(hostPath "${one}")")
  done
  mkdir -p "${CURRENT_DIR}/tests/report" 2> /dev/null || true
  node "$(hostPath "${CURRENT_DIR}/tests/tools/model-gap-scan.js")" \
    "${paths[@]}" > "${dest}" 2>&1
  rc=$?
  echo ""
  echo "Mode ${mode}: model gaps in the service log(s) (#1579):"
  sed 's/^/  /' "${dest}"
  if [ "${rc}" -ne 0 ];
  then
    echo "Mode ${mode}: FAILED — a service answer is not its model's, or" \
         "a log could not be read; see ${dest}." >&2
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# THE INSTALL-TIME RISK LOADER, RUN AS AN OPERATOR RUNS IT (#213, 2026-09-26).
#
# `risk/risk_install.ts` is an operator's CLI and not a route, so no job can
# reach it over HTTP: this step is `docker exec <sts> node
# risk/risk_install.js ...` with NO extra environment, against the stack as it
# is — in the modes whose store is postgres, where the database password is in
# OpenBao and the container's `STS_DATABASE_URL` carries none. That is the
# arrangement the loader could not sign in to before #213, and the only
# workaround was the operator reading the secret into PGPASSWORD; so the step
# first asserts the arrangement (no password in the URL, no PGPASSWORD in the
# container), then imports a SYNTHETIC operator ALLOW list — two addresses in
# 198.19.213.0/24 (RFC 2544), written into the container at run time, never
# committed (tests/no_third_party_datasets.js) — and asserts it was imported
# and that a second run finds it already recorded (the loader is safe to run
# twice, which is what its header promises). The operator list needs no
# provider's terms (`--accept-terms operator`) and no network.
#
# BEFORE the runner, while the stack is certainly up (a single-node mode's
# runner stops it on exit). The ALLOW list and TWO rows, both on purpose: the
# first run imported a hundred rows into the DENY list, and
# sts_admin_risk.js's five-row deny version was then refused by
# risk.datasetShrinkLimitPercent — a job's list is compared with the active
# one. No job imports an allow list, and nothing in the suite signs in from
# 198.19.213.0/24. Its output is
# tests/report/<mode>-98-risk-install.log. STS_TEST_RISK_INSTALL=0 skips it.
# ---------------------------------------------------------------------------
riskInstallCheck()
{
  local mode="$1" container="${STS_CONTAINER_NAME}" url out rc version pass
  local dest="${CURRENT_DIR}/tests/report/${mode}-98-risk-install.log"
  local dir="/tmp/sts-risk-install-check"
  local line='^risk_install: iplist.operator-allow: '
  mkdir -p "${CURRENT_DIR}/tests/report" 2> /dev/null || true
  echo ""
  echo "Mode ${mode}: the install-time risk loader, by docker exec (#213)."
  url="$(timeout 60 docker exec "${container}" printenv STS_DATABASE_URL \
         2> /dev/null)"
  {
    echo "container: ${container}"
    echo "STS_DATABASE_URL: ${url}"
  } > "${dest}"
  if [ -z "${url}" ] ||
     grep -Eq '://[^/@:]*:[^@/]*@' <<< "${url}";
  then
    echo "  The container's STS_DATABASE_URL is empty or carries a" \
         "password, so this step would prove nothing; see ${dest}." >&2
    return 1
  fi
  if timeout 60 docker exec "${container}" printenv PGPASSWORD \
     > /dev/null 2>&1;
  then
    echo "  The container has PGPASSWORD set; see ${dest}." >&2
    return 1
  fi
  version="run-tests-$(date -u +%Y%m%dT%H%M%SZ)"
  # The synthetic list and its manifest, written inside the container.
  local manifest='{ "datasets": [ { "dataset": "iplist.operator-allow", '
  manifest+='"format": "ip-list", "file": "'"${dir}"'/synthetic-allow.txt", '
  manifest+='"version": "'"${version}"'" } ] }'
  if ! printf '%s\n' "${manifest}" |
       timeout 60 docker exec -i "${container}" sh -c \
         "mkdir -p ${dir} && cat > ${dir}/datasets.json &&
          printf '198.19.213.1\\n198.19.213.2\\n' \
            > ${dir}/synthetic-allow.txt" \
         >> "${dest}" 2>&1;
  then
    echo "  The synthetic dataset could not be written; see ${dest}." >&2
    return 1
  fi
  for pass in first second;
  do
    out="$(timeout 300 docker exec "${container}" node risk/risk_install.js \
           --manifest "${dir}/datasets.json" --accept-terms operator \
           --operator "run-tests.sh" 2>&1)"
    rc=$?
    printf '%s pass (exit %s):\n%s\n' "${pass}" "${rc}" "${out}" >> "${dest}"
    if [ "${rc}" -ne 0 ] ||
       ! grep -q "${line}" <<< "${out}" ||
       grep -q 'REFUSED' <<< "${out}" ||
       { [ "${pass}" = "second" ] &&
         ! grep -q 'already recorded' <<< "${out}"; };
    then
      echo "  The loader's ${pass} pass did not import the synthetic list" \
           "(exit ${rc}); see ${dest}." >&2
      printf '%s\n' "${out}" | tail -n 5 | sed 's/^/    /' >&2
      return 1
    fi
    echo "  ✓ ${pass} pass: $(grep "${line}" <<< "${out}" | tail -n 1)"
  done
  timeout 60 docker exec "${container}" rm -rf "${dir}" > /dev/null 2>&1 ||
    true
  return 0
}

# ---------------------------------------------------------------------------
# THE SCHEDULER SURVIVES A CRASHED LEADER (#49, rcbj's D10(a), 2026-09-22).
#
# THE CLUSTER RESTARTED PART WAY THROUGH THE RUN (rcbj, 2026-11-18: "Restart
# the cluster a couple of times during the test run").
#
# The runner is a container with no docker, so it ASKS: at each of the mode's
# STS_TEST_RESTART_POINTS (tools/modes.sh: the cluster modes only) it drains
# its lanes, writes request-<k>.json into the restart directory (the report
# tree, bind-mounted), and waits (tests/tools/cluster-restart.js). This
# broker, a background job of the launcher for the length of the mode,
# answers: it restarts node A and then node B — one at a time, each waited for
# until healthy, so the balancer always has a node and the scheduler hands
# over rather than stopping — and writes done-<k>.json with each container's
# memory (`docker stats`) before and after. Every docker call is bounded
# (tests/teardown_bounds.js's rule) and nothing here is a timeout raised: a
# node that is not healthy within STS_TEST_READY_SECONDS is a failed restart,
# and the runner fails the run on it.
#
# It is killed once the runner has exited (the caller holds its pid), and
# writes broker.ready only once it is listening, so a runner that reaches a
# restart point with no broker goes on without one.
# ---------------------------------------------------------------------------
# One of the mode's own values (tools/modes.sh), '' when it names none.
modeValue()
{
  local key="$1" line
  for line in ${MODE_ENV[@]+"${MODE_ENV[@]}"};
  do
    case "${line}" in
      "${key}="*)
        printf '%s' "${line#*=}"
        return 0
        ;;
    esac
  done
  return 0
}

containerMemory()
{
  dockerBounded 60 stats --no-stream \
    --format '{"name":"{{.Name}}","mem":"{{.MemUsage}}","cpu":"{{.CPUPerc}}"}' \
    "$@" 2> /dev/null | paste -sd, -
}

clusterRestartBroker()
{
  local mode="$1"
  local dir="${CURRENT_DIR}/tests/report/${mode}/restarts"
  local request k done before after ok why started container
  mkdir -p "${dir}" 2> /dev/null || true
  rm -f "${dir}"/request-* "${dir}"/done-* "${dir}/broker.ready" \
    2> /dev/null || true
  : > "${dir}/broker.ready"
  while true;
  do
    for request in "${dir}"/request-*.json;
    do
      [ -f "${request}" ] || continue
      k="$(basename "${request}" .json)"
      k="${k#request-}"
      done="${dir}/done-${k}.json"
      [ -f "${done}" ] && continue
      started="$(date +%s)"
      echo ""
      echo "Mode ${mode}: the runner asked for cluster restart ${k}; no job" \
           "is running."
      before="$(containerMemory "${STS_CONTAINER_NAME}" \
                                "${STS2_CONTAINER_NAME}")"
      ok=true
      why=""
      for container in "${STS_CONTAINER_NAME}" "${STS2_CONTAINER_NAME}";
      do
        # A FRESH START-UP TOKEN FIRST (GitHub Actions run #493). A node
        # takes the secret store's secrets at start through a SINGLE-USE
        # wrapping token the seeder left for it (openbao/seed.js, #254), and
        # its first start used it: restarted without one, node A refused to
        # start ("the start-up token for sts could not be unwrapped"), was
        # never healthy, and the rest of the mode ran on node B alone —
        # sts_ldaps saw one leaf, sts_kerberos_keytab and sts_spiffe_grpc
        # reached node A's own address. `docker compose up` re-runs the
        # seeder; `docker restart` does not, so the broker does. The seeder
        # is idempotent and mints a token per node it names.
        echo "  a fresh start-up token for ${container}..."
        if ! dockerBounded 180 start -a "${STS_BAO_SEED_CONTAINER_NAME}" \
             > /dev/null;
        then
          ok=false
          why="the secret store's seeder did not mint a start-up token"
          break
        fi
        echo "  restarting ${container}..."
        if ! dockerBounded 180 restart -t 60 "${container}" > /dev/null;
        then
          ok=false
          why="docker restart ${container} failed"
          break
        fi
        if ! waitForStsHealthy "${container}";
        then
          ok=false
          why="${container} was not healthy after its restart"
          break
        fi
      done
      after="$(containerMemory "${STS_CONTAINER_NAME}" \
                               "${STS2_CONTAINER_NAME}")"
      echo "  restart ${k}: ok=${ok} in $(( $(date +%s) - started ))s"
      echo "    before: ${before}"
      echo "    after:  ${after}"
      printf '{"k":%s,"ok":%s,"why":"%s","seconds":%s,%s}\n' \
        "${k}" "${ok}" "${why}" "$(( $(date +%s) - started ))" \
        "\"before\":[${before}],\"after\":[${after}]" > "${done}.tmp"
      mv "${done}.tmp" "${done}"
    done
    sleep 2
  done
}

# The LAST step of the `cluster` mode, because it removes a node: the runner
# has finished, the stack is still up (the mode runs detached for this), and
# `tests/tools/scheduler-takeover.js` names the scheduler's leader, this
# function `docker kill`s that node's container — a crash, so its lease is not
# released — and the tool asserts through the balancer that the other node
# leads within the node lifetime and three ticks, runs a run queued now, and
# ran every slot of the session-expiry job once. Its output is
# tests/report/<mode>-99-scheduler-takeover.log. STS_TEST_SCHEDULER_TAKEOVER=0
# skips it; a kept stack (--keep-stack) is never crashed.
# ---------------------------------------------------------------------------
schedulerTakeover()
{
  local mode="$1" out leader container rc
  local dest="${CURRENT_DIR}/tests/report/${mode}-99-scheduler-takeover.log"
  # A FRESH TOKEN, NOT THE MODE'S (2026-09-24). The one minted when the mode
  # started is over an hour old by now — the cluster mode took 3702s on the
  # 8d6ce58 run, past an access token's lifetime, across jobs that rotate the
  # default realm's signing keys — and was refused `invalid_token`, so the
  # takeover never named a leader. Minted here, against the stack as it is.
  if ! mintAdminApiToken;
  then
    echo "  The scheduler's crash takeover needs an /admin-api token." >&2
    return 1
  fi
  local tool=(docker run --rm --network "${COMPOSE_PROJECT}_default"
              -v "$(hostPath "${CURRENT_DIR}"):/repo:ro"
              -e "STS_ADMIN_API_TOKEN=${STS_ADMIN_API_TOKEN:-}"
              -e NODE_PATH=/usr/src/sts/node_modules
              -w /usr/src/sts "${STS_IMAGE}"
              node /repo/tests/tools/scheduler-takeover.js)
  mkdir -p "${CURRENT_DIR}/tests/report" 2> /dev/null || true
  echo ""
  echo "Mode ${mode}: the scheduler's crash takeover — the last step, because"
  echo "it stops a node."
  if ! out="$("${tool[@]}" before "$(serviceUrl)" 2>&1)";
  then
    printf '%s\n' "${out}" > "${dest}"
    echo "  The scheduler's leader could not be named; see ${dest}." >&2
    return 1
  fi
  printf '%s\n' "${out}" > "${dest}"
  leader="$(printf '%s' "${out}" | tail -n 1)"
  case "${leader}" in
    node-a) container="${STS_CONTAINER_NAME}" ;;
    node-b) container="${STS2_CONTAINER_NAME}" ;;
    *)
      echo "  The leader is \"${leader}\", which is neither node." >&2
      return 1
      ;;
  esac
  echo "  ${leader} leads; killing ${container}."
  if ! docker kill "${container}" > /dev/null 2>&1;
  then
    echo "  docker kill ${container} failed." >&2
    return 1
  fi
  "${tool[@]}" after "$(serviceUrl)" "${leader}" >> "${dest}" 2>&1
  rc=$?
  grep -E '✓|FAILED' "${dest}" | sed 's/^/  /' || true
  if [ "${rc}" -ne 0 ];
  then
    echo "  The scheduler did NOT survive its leader's crash; see ${dest}." >&2
  fi
  return "${rc}"
}

# ---------------------------------------------------------------------------
# WHAT A `down` LEFT OF THIS PROJECT, REMOVED (2026-11-14).
#
# A bare run is six modes on four different sets of compose files since that
# day, and `down` removes only what the files it is given declare — and only
# when it finishes inside its bound. So after each mode's down, and before the
# first mode, every container, network and volume still carrying this run's
# PROJECT label goes too. The label is what makes it safe: compose stamps
# `com.docker.compose.project=<project>` on everything it creates, and the
# `sts` container a plain `docker compose up` here gives somebody is in
# another project. Each docker call is bounded (tests/teardown_bounds.js's
# rule): a daemon that hangs costs a warning, never the run.
# ---------------------------------------------------------------------------
dockerBounded()
{
  local seconds="$1"
  shift
  local timeoutCmd
  local cmd=(docker "$@")
  if [ -n "${DOCKER_SUDO}" ];
  then
    cmd=(sudo docker "$@")
  fi
  timeoutCmd="$(command -v timeout 2> /dev/null || true)"
  if [ -z "${timeoutCmd}" ];
  then
    "${cmd[@]}" < /dev/null
    return $?
  fi
  "${timeoutCmd}" --kill-after=30s "${seconds}" "${cmd[@]}" < /dev/null
}

removeProjectLeftovers()
{
  local filter="label=com.docker.compose.project=${COMPOSE_PROJECT}"
  local kind ids
  for kind in container network volume;
  do
    case "${kind}" in
      container) ids="$(dockerBounded 60 ps -aq --filter "${filter}" \
                        2> /dev/null)" ;;
      *)         ids="$(dockerBounded 60 "${kind}" ls -q \
                        --filter "${filter}" 2> /dev/null)" ;;
    esac
    [ -z "${ids}" ] && continue
    local list=()
    mapfile -t list <<< "${ids}"
    echo "Removing what the teardown left of ${COMPOSE_PROJECT}:" \
         "${#list[@]} ${kind}(s)." >&2
    case "${kind}" in
      container) dockerBounded "${STS_TEARDOWN_TIMEOUT}" rm -f -v \
                   "${list[@]}" > /dev/null 2>&1 || true ;;
      *)         dockerBounded "${STS_TEARDOWN_TIMEOUT}" "${kind}" rm \
                   "${list[@]}" > /dev/null 2>&1 || true ;;
    esac
  done
  return 0
}

# Always tear the stack down, even when the tests fail, so the next run starts
# clean. A TRAP rather than a line at the end: an interrupted run (^C, a failing
# step) would otherwise leave the stack's containers, volumes and network
# behind, and the next run would be the one that had to explain them.
teardown()
{
  if [ "${KEEP_STACK}" = "1" ] && [ "${STACK_UP}" = "1" ];
  then
    echo ""
    # EVERY file the kept mode was brought up with: a `cluster` stack is two,
    # and a command naming one addresses half of it.
    local files="${COMPOSE_FILE_ARGS[*]}"
    echo "The last mode's stack is still up, as asked (--keep-stack):"
    echo "  logs:    ${COMPOSE_CMD} -p ${COMPOSE_PROJECT} ${files} logs -f sts"
    echo "  a shell: ${COMPOSE_CMD} -p ${COMPOSE_PROJECT} ${files} exec sts bash"
    echo "  the port is NOT published — to reach the console, add"
    echo "           --service-ports to a \`run\` of the sts service."
    echo "  stop it: ${COMPOSE_CMD} -p ${COMPOSE_PROJECT} ${files} down -v"
    return 0
  fi
  # A MODE INTERRUPTED BEFORE ITS LOGS WERE TAKEN (2026-09-27): a cancelled
  # CI job, a Ctrl-C. The stack is about to go, and the service's log with
  # it — the only record of why a job in that mode failed — so it is taken
  # first, into the mode's report as usual. Bounded like everything here.
  if [ "${STACK_UP}" = "1" ] && [ "${LOGS_TAKEN}" = "0" ] &&
     [ -n "${MODE:-}" ];
  then
    echo "Interrupted in the ${MODE} mode: taking its container logs first."
    captureContainerLogs "${MODE}" || true
    LOGS_TAKEN=1
  fi
  # BOUNDED. This is the EXIT trap, so an unbounded call here can hold a run
  # open after everything it was asked to do is finished and reported — which
  # is the shape of the 2026-09-10 incident, one function along.
  docker_compose_bounded "${STS_TEARDOWN_TIMEOUT}" \
    "${COMPOSE_FILE_ARGS[@]}" down --remove-orphans --volumes \
    > /dev/null 2>&1 || true
}
trap teardown EXIT
# A SIGNAL GOES THROUGH THE EXIT TRAP (2026-09-27). bash runs an EXIT trap on
# `exit`, not when a signal kills it, and GitHub cancels a job with SIGINT and
# then SIGTERM: without these the stack and its logs were simply abandoned.
trap 'exit 130' INT
trap 'exit 143' TERM

# A stack left behind by an interrupted run holds the container names this one
# is about to ask for. Removing it is safe BECAUSE of the project name: this
# reaches `iya-sts-docker-tests` and can never reach the `sts` container a
# plain `docker compose up` in this directory creates.
docker_compose_bounded "${STS_TEARDOWN_TIMEOUT}" \
  "${COMPOSE_FILE_ARGS[@]}" down --remove-orphans --volumes \
  > /dev/null 2>&1 || true
# The base file's down cannot name a layer's volumes or its network; an
# interrupted `cells` or `fuzz` mode leaves both (removeProjectLeftovers()).
removeProjectLeftovers

# ---------------------------------------------------------------------------
# BUILD, THEN RUN.
#
# The build is a step of its own rather than `up --build` so that an image that
# will not build says so as itself: with `--abort-on-container-exit` a failed
# build inside `up` is reported as the stack coming down, and the reason
# scrolls past above it. Both images are rebuilt every run, because the whole
# point is to test what is in the working tree and an image is a snapshot of
# when it was built.
# ---------------------------------------------------------------------------
# THE SAML PEERS' IMAGES ARE BUILT WITH THE REST (#189-#192) when any mode
# this run makes brings them up: `build` builds only the services of the
# active profiles, and a peer image left to `up` would be built from whatever
# tree was current the first time and never again.
BUILD_ENV=(${COMPOSE_ENV[@]+"${COMPOSE_ENV[@]}"})
for buildMode in "${RUN_MODES[@]}";
do
  if [ "${BUILD_ONLY}" = "1" ] ||
     printf ',%s,' "${STS_TEST_SAML_PEERS_MODES}" | grep -q ",${buildMode},";
  then
    COMPOSE_ENV+=("COMPOSE_PROFILES=saml-peers")
    break
  fi
done
if [ "${BUILD}" = "1" ];
then
  echo "Building the service and test images from this working tree..."
  # The test corpora are a PRIVATE image on ghcr.io (#253); without a login
  # the build fails on a pull error naming neither. Asked first.
  if ! tests/tools/corpora-preflight.sh;
  then
    echo "Nothing was run." >&2
    exit 1
  fi
  # The Maven drivers' deps image (#2264): offline when ghcr.io has it for
  # this tree's poms, online with backoff when not. tests/tools/compose.sh.
  mavenDepsEnv
  # And every apt and npm stage's image (2026-12-09, #2854): no apt mirror
  # or npm registry is asked when ghcr.io has the stage's result for this
  # tree, in-line when not.
  dependencyImagesEnv
  if ! docker_compose "${COMPOSE_FILE_ARGS[@]}" build;
  then
    echo "" >&2
    echo "The images would not build. Nothing was run." >&2
    exit 1
  fi
else
  echo "NOT rebuilding (--no-build): the images may be OLDER than this working"
  echo "tree, and they will answer every request either way. Drop --no-build if"
  echo "a result surprises you."
fi
COMPOSE_ENV=(${BUILD_ENV[@]+"${BUILD_ENV[@]}"})
if [ "${BUILD_ONLY}" = "1" ];
then
  echo "Built (--build-only); nothing was run."
  exit 0
fi

# ---------------------------------------------------------------------------
# THE SERVICE FIRST, THEN THE CREDENTIAL, THEN EVERYTHING ELSE.
# The remote PEP presents a client certificate the mock has to have been told
# to trust, and `pep.js` reads it at process start — so there is exactly one
# window for minting it, between the service answering and the PEP starting.
# That is why this launcher no longer brings the whole stack up in one `up`.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# WAITED FOR WITH COMPOSE'S OWN HEALTHCHECK rather than a probe of our own:
# this host is meant to need docker and nothing else, so there is no curl and
# no node here to ask with. `docker inspect` reads the verdict the healthcheck
# in docker-compose-run-tests.yml already produces.
#
# A FUNCTION SINCE 2026-09-09 because there are two callers now — the PEP's
# certificate and the management API's access token, both of which need the
# service answering and neither of which can be obtained after the runner has
# started. Two copies of a timeout loop is two places for the timeout to differ.
# ---------------------------------------------------------------------------
waitForStsHealthy()
{
  # The container to wait for: the service's by default, cell B's in the
  # `cells` mode's second call (#98).
  local container="${1:-${STS_CONTAINER_NAME}}"
  local waited=0 state=""
  while [ "${waited}" -lt "${STS_TEST_READY_SECONDS:-180}" ];
  do
    state="$(docker inspect -f '{{.State.Health.Status}}' \
             "${container}" 2>/dev/null || echo unknown)"
    if [ "${state}" = "healthy" ];
    then
      return 0
    fi
    sleep 2
    waited=$(( waited + 2 ))
  done
  echo "${container} did not become healthy in ${waited}s (last: ${state})." >&2
  return 1
}

# ---------------------------------------------------------------------------
# THE MANAGEMENT API'S ACCESS TOKEN, ONCE PER MODE (2026-09-09).
#
# `/admin-api` requires an OAuth 2.0 access token — audienced to this stack's
# own `/admin-api`, carrying `admin:read` and `admin:write`, which
# `common/roles.js` turns into ADMIN_READ and ADMIN_WRITE and the XACML access
# policy asks for. `run-report.js` inside the runner container hands it to
# every job together with `tools/attach-admin-token.js`, which presents it.
#
# **PER MODE AND NOT ONCE PER RUN, WHICH IS THE WHOLE REASON THIS IS NOT WHERE
# THE PEP'S CERTIFICATE IS MINTED.** That certificate is minted before the mode
# loop and survives it, because it is anchored by a CA this script keeps as
# text. A token cannot be: it is SIGNED by the service's key, that key is
# regenerated on every start in development mode, and this launcher tears the
# whole stack down between modes. A token minted once would verify in mode one
# and be a 401 on every job in modes two and three.
#
# **RUN IN THE SERVICE IMAGE, WHICH IS HOW THIS STAYS "DOCKER AND NOTHING
# ELSE"** — the same argument mintThePepCredential() makes: the repository is
# mounted read-only and the image supplies the runtime. On the project's
# network, dialling `sts` by the name in the certificate.
#
# **NODE_PATH, BECAUSE THE TOOL IS NOT DEPENDENCY-FREE ANY MORE.** It said
# here that `admin-api-token.js` needed only node's `http` and `https`, and
# the 2026-09-12 style sweep gave it (and `pep-credential.js`) a bunyan
# logger. node resolves a package by walking up from the SCRIPT, which is
# /repo/tests/tools — the host checkout, which has node_modules on a
# developer's machine and none on a CI runner — and `-w` does not change
# that. So every CI run of this launcher failed here with `Cannot find module
# 'bunyan'` in all three modes while every local run passed. The image's own
# /usr/src/sts/node_modules has bunyan; NODE_PATH is where node looks when
# the walk finds nothing, so a checkout that has its own still uses it.
# ---------------------------------------------------------------------------
# **RETRIED, BECAUSE IN THE CLUSTER MODE THE BALANCER IS THE LAST THING UP**
# (2026-10-02). `sts-lb` has no health check, so compose reports it started
# the moment its process is, and the first mint went through it at once: CI
# run 36997679067's cluster job got `connect ECONNREFUSED` from HAProxy with
# both nodes healthy behind it, and the whole mode ran nothing. A refused or
# reset CONNECTION is retried for up to a minute; any other failure (a 401, a
# wrong secret) is the run's at once, as it always was.
mintAdminApiToken()
{
  local token attempt minted=0
  for attempt in $(seq 1 12); do
    if token="$(docker run --rm \
         --network "${COMPOSE_PROJECT}_default" \
         -v "$(hostPath "${CURRENT_DIR}"):/repo:ro" \
         -e "STS_ADMIN_API_CLIENT_SECRET=${ADMIN_API_CLIENT_SECRET}" \
         -e NODE_PATH=/usr/src/sts/node_modules \
         -w /usr/src/sts \
         "${STS_IMAGE}" \
         node /repo/tests/tools/admin-api-token.js \
           "$(serviceUrl)" \
         2>&1)"; then
      minted=1
      break
    fi
    case "${token}" in
      *ECONNREFUSED*|*ECONNRESET*|*"socket hang up"*|*EHOSTUNREACH*)
        echo "The /admin-api token request could not connect yet" \
             "(attempt ${attempt} of 12); trying again in 5 s." >&2
        sleep 5
        ;;
      *)
        break
        ;;
    esac
  done
  if [ "${minted}" != 1 ]; then
    echo "" >&2
    echo "Could not obtain an access token for ${COMPOSE_PROJECT}'s" >&2
    echo "/admin-api:" >&2
    echo "  ${token}" >&2
    echo "  Every job that drives that API needs one, so this is the RUN's" >&2
    echo "  failure rather than theirs: without it the report would say" >&2
    echo "  twenty-odd tests are broken when one login is." >&2
    echo "  ADMIN_API_AUTH_REQUIRED=false restores the open API." >&2
    return 1
  fi
  # The last line, because the tool writes the token on stdout and anything
  # else it has to say on stderr — which `2>&1` above has folded in so that a
  # failure is reportable.
  STS_ADMIN_API_TOKEN="$(printf '%s' "${token}" | tail -n 1)"
  export STS_ADMIN_API_TOKEN
  echo "Minted an /admin-api access token (admin:read admin:write)."
  return 0
}

# ---------------------------------------------------------------------------
# THE PEP'S CREDENTIAL, ONCE PER MODE, AGAINST A SERVICE THAT IS ALREADY UP.
#
# **IT WAS ONCE PER RUN UNTIL 2026-09-09 AND THAT WAS WRONG THE MOMENT THIS
# LAUNCHER GREW MODES.** The truststore is a Map in the service's process, this
# loop tears the stack DOWN between modes, and the mock generated a fresh
# self-signed server certificate on every start (a fresh Root and a server
# certificate under it, since) — so mode 2 and mode 3 met a
# service whose truststore had never been filled, while their PEP container
# came up beside it and started registering. It failed in `postgres` and
# `dispatch` with UNABLE_TO_GET_ISSUER_CERT_LOCALLY, and passed in `memory`
# for a reason worth knowing: compose recreates a container when the resolved
# configuration changes, so the FIRST mode reused the container this ran
# against and the other two did not.
#
# It is not `mintAdminApiToken`'s neighbour by accident: both are credentials
# obtained FROM the service and both are therefore per mode. The window is the
# same one — after `up -d sts` and before the `up` that starts the PEP and the
# runner — and it is the only window there is, because pep.js reads its
# certificate files at process start and never again.
#
# A FAILURE HERE IS A WARNING AND NOT THE MODE'S FAILURE, which is unchanged:
# one job asserts what an unauthenticated PEP cannot do, and the rest of the
# suite has no opinion about this certificate at all.
# ---------------------------------------------------------------------------
# THE LEAF IS NOT STORED ON AN ENTRY HERE (#1061): an outside certificate is
# an identity only once it is stored in userCertificate on its entry, and the
# PEP's entry is in the realm sts_xacml_remote_pep creates later. That job
# reads pep.crt beside XACML_PEP_SERVER_CERT_DIR and stores it itself.
mintThePepCredential()
{
  rm -rf "${XACML_PEP_CERT_DIR}"
  mkdir -p "${XACML_PEP_CERT_DIR}"
  echo "Generating the remote PEP's assertion key and its certificate"
  echo "request (${XACML_PEP_NAME})..."
  # ---------------------------------------------------------------------
  # THE ASSERTION KEY ALONE SINCE PHASE 4 OF #1827's FOLLOW-UP (rcbj,
  # 2026-11-16). Until then this minted a Root, an Issuing CA and a TLS
  # client leaf with tests/tools/pep-credential.js and added the Root to
  # the service's truststore; the PEP no longer presents a client
  # certificate (STS-XPEP-0135), so none is minted, no anchor is posted,
  # and XACML_PEP_CA_PEM is no longer exported. The key and its request
  # are generated here, and sts_xacml_remote_pep.js sends the request to
  # issue-pep-credential once it has made the PEP's entry in its realm.
  # Nothing here talks to the service, which the old step did.
  #
  # RUN IN THE SERVICE IMAGE, WHICH IS HOW THIS STAYS "DOCKER AND NOTHING
  # ELSE". The tool is a node script that needs `common/crypto_impl/x509.js` and
  # its npm packages (and bunyan, for its logger — see NODE_PATH at
  # mintAdminApiToken()); this host may have neither node nor node_modules.
  # The service image has both — so the REPOSITORY is mounted read-only for the
  # tool itself (the image deletes ./tests, see the root Dockerfile) and
  # MOCK_STS_DIR points the tool at the image's own copy of the engine.
  # ---------------------------------------------------------------------
  # AS THE HOST USER (#254): the service image runs as uid 10001 since #254,
  # which may not write the host directory mounted at /out. Root could, and
  # would leave files this launcher's own `rm` cannot delete on the next run
  # (a root-owned crl/ from 2026-09-28 did exactly that), so the one-shot
  # runs as whoever runs the launcher: the files are theirs, and the PEP
  # container reads them as it always did. On Windows there is no owner to
  # match and HOST_USER_ARGS is empty (tests/tools/host-platform.sh).
  if ! docker run --rm ${HOST_USER_ARGS[@]+"${HOST_USER_ARGS[@]}"} \
       -v "$(hostPath "${CURRENT_DIR}"):/repo:ro" \
       -v "$(hostPath "${XACML_PEP_CERT_DIR}"):/out" \
       -e MOCK_STS_DIR=/usr/src/sts \
       -e NODE_PATH=/usr/src/sts/node_modules \
       -w /usr/src/sts \
       "${STS_IMAGE}" \
       node /repo/tests/tools/pep-credential.js --assertion --csr-only \
         --out=/out --name="${XACML_PEP_NAME}" \
         > /dev/null;
  then
    echo "" >&2
    echo "WARNING: the remote PEP's assertion key could not be generated." >&2
    echo "         That container will start without one, every /xacml/pep" >&2
    echo "         call it makes will be refused, and sts_xacml_remote_pep" >&2
    echo "         will say so. The rest of the run is unaffected." >&2
    echo "" >&2
  fi
  # THE KEY HAS TO BE READABLE INSIDE THE PEP CONTAINER, which runs as a
  # different user from whatever wrote it. `pep-credential.js` chmods the key
  # to 0600 for the ordinary reason and that is 0600 for the WRITER — so it is
  # relaxed here, deliberately and narrowly, because this key exists for the
  # length of one test run and protects nothing.
  chmod 0644 "${XACML_PEP_CERT_DIR}/pep-assertion.key" 2>/dev/null || true
  # WHERE THE JOB WRITES THE HTTPS LISTENER'S PAIR, made now because the PEP
  # container mounts its parent and the job — in the tests container — writes
  # into it later. World-writable because that container may not be this user;
  # it holds one test run's key and is removed with the reports.
  mkdir -p "${XACML_PEP_CERT_DIR}/server"
  chmod 0777 "${XACML_PEP_CERT_DIR}/server" 2>/dev/null || true
  return 0
}

# ---------------------------------------------------------------------------
# THE REMOTE PEP CLUSTER'S TWO KEYS (2026-11-16), ONCE PER MODE THAT RUNS IT,
# in the same window as mintThePepCredential() and for its reason: each
# member reads PEP_ASSERTION_KEY when it starts. The same tool the same way —
# an RFC 7523 key and its certificate request per member, generated in the
# service image as the host user, nothing sent to the service — so the two
# members are provisioned exactly as the first PEP is, and as 8081's two
# were. tests/protocol/sts_xacml_pep_proxy_cluster.js sends each request to
# issue-pep-credential once it has made the member's entry in its realm, and
# writes each member's listener pair into its `server/`.
#
# A FAILURE HERE IS A WARNING, for mintThePepCredential()'s reason: the one
# job that drives these members says so, and nothing else reads them.
# ---------------------------------------------------------------------------
mintThePepClusterCredentials()
{
  local member
  rm -rf "${XACML_PEP_CLUSTER_CERT_DIR}"
  for member in ${XACML_PEP_CLUSTER_MEMBERS};
  do
    mkdir -p "${XACML_PEP_CLUSTER_CERT_DIR}/${member}"
    echo "Generating the assertion key and its certificate request of the"
    echo "remote PEP cluster's member ${member}..."
    if ! docker run --rm ${HOST_USER_ARGS[@]+"${HOST_USER_ARGS[@]}"} \
         -v "$(hostPath "${CURRENT_DIR}"):/repo:ro" \
         -v "$(hostPath "${XACML_PEP_CLUSTER_CERT_DIR}/${member}"):/out" \
         -e MOCK_STS_DIR=/usr/src/sts \
         -e NODE_PATH=/usr/src/sts/node_modules \
         -w /usr/src/sts \
         "${STS_IMAGE}" \
         node /repo/tests/tools/pep-credential.js --assertion --csr-only \
           --out=/out --name="${member}" \
           > /dev/null;
    then
      echo "" >&2
      echo "WARNING: ${member}'s assertion key could not be generated. That" >&2
      echo "         member will start without one, and" >&2
      echo "         sts_xacml_pep_proxy_cluster will say so. The rest of" >&2
      echo "         the run is unaffected." >&2
      echo "" >&2
    fi
    # Readable inside the member, and its `server/` writable by the runner,
    # for mintThePepCredential()'s two reasons.
    chmod 0644 "${XACML_PEP_CLUSTER_CERT_DIR}/${member}/pep-assertion.key" \
      2>/dev/null || true
    mkdir -p "${XACML_PEP_CLUSTER_CERT_DIR}/${member}/server"
    chmod 0777 "${XACML_PEP_CLUSTER_CERT_DIR}/${member}/server" \
      2>/dev/null || true
  done
  return 0
}

# ---------------------------------------------------------------------------
# WHAT A MODE'S BOUND BEING REACHED ACTUALLY MEANS (2026-09-10).
#
# `up --abort-on-container-exit --exit-code-from tests` does two things in one
# call, and only the first of them is the suite: it runs the stack until the
# runner exits, and THEN stops every other container before reporting that
# runner's exit code. So by the time the second half can go wrong, the answer
# already exists — it is recorded on a container that has exited, and docker
# will hand it over.
#
# **THAT IS THE WHOLE OF THIS FUNCTION, AND IT IS WHY THE BOUND IS SAFE TO
# ADD.** Without it a bound would be a new way to throw a green suite away —
# faster than the CI timeout did on 2026-09-10, and just as wrong. With it,
# the two cases the bound can catch are told apart by ASKING:
#
#   the runner EXITED      the suite finished and the stop phase is what hung.
#                          Its exit code is the mode's verdict, exactly as
#                          `--exit-code-from` would have reported it, and the
#                          stack being wedged is a warning.
#   the runner is running   the suite itself did not finish inside the bound.
#   (or docker cannot      That is a failure of the mode and is reported as
#    say)                  one — 124 is `timeout`'s own code and is kept.
#
# It writes its reasoning to stderr and the code to stdout, because it is read
# through a command substitution. `docker inspect` and not `compose ps`: this
# has to work while compose is the thing that is stuck, and the container name
# is one this launcher already pins for the healthcheck loop.
# ---------------------------------------------------------------------------
recoverModeVerdict()
{
  local mode="$1" bounded="$2" state="" code=""
  echo "" >&2
  echo "Mode ${mode} did not finish within ${STS_MODE_TIMEOUT}s of compose" >&2
  echo "being asked to run it. Asking docker what the runner actually did." >&2
  state="$(docker inspect -f '{{.State.Status}}' \
           "${STS_TESTS_CONTAINER_NAME}" 2>/dev/null || echo unknown)"
  if [ "${state}" != "exited" ];
  then
    echo "The test runner is '${state}' — the SUITE did not finish, so this" >&2
    echo "mode is a failure. Raise STS_MODE_TIMEOUT if the run was merely" >&2
    echo "slow; the container log captured below is what says which." >&2
    echo "${bounded}"
    return 0
  fi
  code="$(docker inspect -f '{{.State.ExitCode}}' \
          "${STS_TESTS_CONTAINER_NAME}" 2>/dev/null || echo "")"
  case "${code}" in
    ''|*[!0-9]*)
      echo "The test runner had exited but docker would not say with what." >&2
      echo "Reporting the mode as failed, because a verdict nobody can read" >&2
      echo "is not a pass." >&2
      echo "${bounded}"
      return 0
      ;;
  esac
  # -------------------------------------------------------------------------
  # 128+N IS A SIGNAL AND NOT A VERDICT, AND THIS BRANCH IS THE ONE THE FIRST
  # VERSION GOT WRONG.
  #
  # Reaching the bound SIGTERMs compose, and compose's own handler answers a
  # SIGTERM by stopping the stack — the runner container included. So a suite
  # that was still going when the bound fired is a container that has EXITED by
  # the time this function looks at it, killed 137 by a teardown this script
  # caused. Read as a verdict that is a mode failing, which is the right
  # outcome for the wrong reason and with an explanation that is simply false:
  # measured on 2026-09-10 with STS_MODE_TIMEOUT=100, the launcher announced
  # "THE SUITE FINISHED" about a run that was four minutes from finishing.
  #
  # A code at or above 128 means the process was signalled. Only a smaller one
  # is something the runner DECIDED, which is what makes it the answer
  # `--exit-code-from` would have reported. Written as the POSIX convention
  # rather than as "0 or 1", so that a runner which grows a third exit code is
  # not silently mis-read here.
  # -------------------------------------------------------------------------
  if [ "${code}" -ge 128 ];
  then
    echo "The test runner had exited ${code} — which is a SIGNAL and not an" >&2
    echo "answer: reaching the bound stops the stack, and that is what killed" >&2
    echo "it. The suite did not finish, so this mode is a failure. Raise" >&2
    echo "STS_MODE_TIMEOUT if the run was merely slow." >&2
    echo "${bounded}"
    return 0
  fi
  echo "The test runner had already exited ${code}: THE SUITE FINISHED and" >&2
  echo "what hung is compose stopping the rest of the stack. That is the" >&2
  echo "mode's verdict, and the wedged stack is a warning rather than a" >&2
  echo "result — see the report and the container logs below." >&2
  echo "${code}"
  return 0
}

echo "Bringing up ${COMPOSE_PROJECT}: Iya-STS, the remote PEP and the"
echo "test runner."
if [ -n "${STS_TEST_ARGS}" ];
then
  echo "Passing to the suite: ${STS_TEST_ARGS}"
fi

# --abort-on-container-exit stops the stack as soon as the tests container
# finishes; --exit-code-from tests makes compose — and therefore this script —
# exit with ITS status rather than with the service's, which is always 0 or 137
# and says nothing about the suite.
# ===========================================================================
# ONCE PER MODE. `tests/tools/modes.sh` is the one definition of the modes, so
# they are named in one place however many launchers read them (two until
# ./local-run-tests.sh was removed on 2026-09-16).
#
# EACH MODE GETS ITS OWN REPORT TREE, and the stack is brought DOWN between
# modes: this launcher's whole point is that the runner is a container too, so
# two modes cannot share a compose project any more than two runs can.
#
# NOTHING IS LEFT UP at the end, unless --keep-stack asks. CI never passes
# it, and a CI job that left containers behind would leak them run after run.
# With it, the LAST mode runs detached and skips its down (2026-09-21) — until
# then the option spared only a stack the EXIT trap found still up, and
# `--abort-on-container-exit` plus this loop's down meant it never found one
# running.
# ===========================================================================
RC=0
MODES_RUN=()
MODES_FAILED=()
# Modes a run named and did not start, each with its reason (2026-11-14).
MODES_SKIPPED=()
MODE_COUNT="${#RUN_MODES[@]}"
MODE_INDEX=0

# THE STACK'S ENVIRONMENT AS IT IS BEFORE ANY MODE HAS ADDED TO IT. Each pass
# rebuilds COMPOSE_ENV from this rather than appending to whatever the last one
# left, which is the same rule modes.sh states about the modes themselves: a
# mode that inherited the previous mode's settings would be a mode that never
# ran, reported as a pass.
BASE_COMPOSE_ENV=(${COMPOSE_ENV[@]+"${COMPOSE_ENV[@]}"})

for MODE in "${RUN_MODES[@]}";
do
  MODE_INDEX=$((MODE_INDEX + 1))
  STS_MODE_TIMEOUT="$(stsModeTimeout "${MODE}")"
  echo ""
  echo "==========================================================="
  echo " MODE ${MODE_INDEX} of ${MODE_COUNT}: ${MODE}"
  echo " $(stsModeDescription "${MODE}")"
  echo "==========================================================="

  # A MODE WHOSE OWN JOB FILTER AND THE OPERATOR'S --only KEEP NOTHING is
  # skipped before its stack starts (modeFilterLeavesNothing(), above): not a
  # failure, and not a pass either — the summary names it with the reason.
  MODE_FILTER="$(stsModeJobFilter "${MODE}")"
  if modeFilterLeavesNothing "${MODE}";
  then
    echo " SKIPPED: this mode runs only its own jobs (${MODE_FILTER}), and" \
         "the run's --only or --conformance-only keeps none of them (${STS_TEST_ARGS})."
    MODES_SKIPPED+=("${MODE} (its own jobs, ${MODE_FILTER}, are outside the run's narrowing)")
    continue
  fi

  # The mode's environment, added to what compose is already given. Every mode
  # names every variable it cares about — see modes.sh — so a later mode cannot
  # inherit an earlier one's.
  MODE_ENV=()
  while IFS= read -r line;
  do
    [ -n "${line}" ] && MODE_ENV+=("${line}")
  done < <(stsModeEnv "${MODE}")

  # WHERE THE RUNNER WRITES. The tests container has this repository mounted, so
  # the path is the one inside it and the report lands in the host tree beside
  # every other mode's.
  MODE_ENV+=("STS_TEST_REPORT_DIR=/usr/src/sts/tests/report/${MODE}")
  # Where the runner asks for a cluster restart and clusterRestartBroker()
  # answers (the cluster modes' STS_TEST_RESTART_POINTS), inside the runner.
  MODE_ENV+=("STS_TEST_RESTART_DIR=/usr/src/sts/tests/report/${MODE}/restarts")

  # THE MODE'S OWN JOB FILTER, FOR THIS MODE ALONE (2026-11-14). The base
  # environment carries the operator's STS_TEST_ARGS; this later assignment
  # wins (`env` applies them in order) and adds `--mode-only=`, which the
  # runner intersects with any --only. The next mode starts from the base
  # again, so no other mode sees it.
  if [ -n "${MODE_FILTER}" ];
  then
    MODE_ENV+=("STS_TEST_ARGS=${STS_TEST_ARGS:+${STS_TEST_ARGS} }--mode-only=${MODE_FILTER}")
    echo " This mode runs its own jobs only: --mode-only=${MODE_FILTER}" \
         "(tests/tools/modes.sh, stsModeJobFilter())."
  fi

  # -------------------------------------------------------------------------
  # THE SERVICE FIRST, THEN ITS CREDENTIALS, THEN THE RUNNER (2026-09-09).
  #
  # This loop used to be one `up`. It is two because a credential that has to
  # be obtained FROM the service cannot be obtained after the container that
  # spends it has started, and `--abort-on-container-exit` means the runner
  # begins the moment compose brings it up. Both credentials live in the gap:
  # the PEP's certificate, whose anchor has to be in the truststore before that
  # container's first handshake, and the management API's token.
  #
  # `up -d sts` starts its dependencies too, so the database comes with it in
  # the two modes that have one.
  # -------------------------------------------------------------------------
  #
  # THE MODE'S VARIABLES REACH COMPOSE THROUGH COMPOSE_ENV AND NOT THROUGH
  # `env`. `docker_compose` is a SHELL FUNCTION — tests/tools/compose.sh — so
  # `env NAME=value docker_compose ...` asks the kernel to execute a program by
  # that name and gets `env: 'docker_compose': No such file or directory`, which
  # is what every mode of this launcher did on its first run. That function
  # already prefixes COMPOSE_ENV onto the compose command for the `sudo` reason
  # its own header gives, so a mode has a channel and needs no second one.
  # ---- THE `cluster` MODE: TWO NODES AND A BALANCER (2026-09-14) ---------
  #
  # The layer, the three services `up -d` has to start, and every address the
  # runner is handed moved to the balancer — the service URL, the directory,
  # the base URL both nodes issue under (on the cluster's must-agree list, and
  # the audience of the token minted below through the same URL) and the
  # revocation addresses inside every certificate. These entries come AFTER the
  # base array's, and `env` applies assignments in order, so they win.
  COMPOSE_FILE_ARGS=(-f "${COMPOSE_FILE}")
  UP_SERVICES=(sts)
  SERVICE_HOST="sts"
  if stsModeIsCluster "${MODE}";
  then
    COMPOSE_FILE_ARGS+=(-f "${CLUSTER_COMPOSE_FILE}")
    UP_SERVICES=(sts sts2 sts-lb)
    SERVICE_HOST="sts-lb"
    MODE_ENV+=(
      "STS_TEST_SERVICE_URL=$(serviceUrl)"
      "STS_PUBLIC_BASE_URL=$(serviceUrl)"
      "STS_LDAP_URL=ldap://sts-lb:389"
      "PKI_DISTRIBUTION_BASE_URL=http://sts-lb:8082"
      "PKI_DISTRIBUTION_LDAP_HOST=sts-lb"
      "STS2_ADDRESS=${STS_NETWORK_PREFIX}.20"
      # PROXY protocol v2 and its one trusted source, the balancer pinned at
      # `.30`. Not the subnet: a trusted list that named the whole subnet
      # would let any container on this network forge a client address,
      # which is the thing the setting exists to stop.
      # STS_TEST_CLUSTER_PROXY_PROTOCOL=off runs the mode without it.
      "STS_PROXY_PROTOCOL=${STS_TEST_CLUSTER_PROXY_PROTOCOL:-v2}"
      "STS_LB_ADDRESS=${STS_NETWORK_PREFIX}.30"
      "STS_TRUSTED_PROXIES=${STS_NETWORK_PREFIX}.30/32"
    )
  fi
  # ---- THE `cells` MODE: TWO CELLS OF ONE SERVICE (#98, 2026-09-28) -------
  #
  # The layer and the two cells `up -d` starts (their databases and the
  # cell-key one-shot come with them as dependencies). No balancer: the
  # runner is handed cell A as the service, as `sts` in every mode, and
  # both cells by name through the layer. Cell B's address is pinned like
  # `cluster`'s node B, because `sts2` extends `sts`, whose address is.
  # ---- THE `mariadb` MODE: THE STORE ON MARIADB (#677) -----------------
  if stsModeIsMariadb "${MODE}";
  then
    COMPOSE_FILE_ARGS+=(-f "${MARIADB_COMPOSE_FILE}")
  fi
  if stsModeIsFuzz "${MODE}";
  then
    COMPOSE_FILE_ARGS+=(-f "${FUZZ_COMPOSE_FILE}")
    # Exact cell keys for the schemathesis kit. Empty is every cell, so it
    # is forwarded only when set; sudo would otherwise drop it and the
    # overlay's default would silently run the whole matrix.
    if [ -n "${STS_SCHEMATHESIS_SURFACES:-}" ];
    then
      MODE_ENV+=("STS_SCHEMATHESIS_SURFACES=${STS_SCHEMATHESIS_SURFACES}")
    fi
    # The measurements that record and never fail (#1394), forwarded the
    # same way and for the same reason.
    if [ -n "${STS_SCHEMATHESIS_MEASURE:-}" ];
    then
      MODE_ENV+=("STS_SCHEMATHESIS_MEASURE=${STS_SCHEMATHESIS_MEASURE}")
    fi
    # The lanes one runner takes (#3022): CI splits the mode across runners
    # by lane. Forwarded the same way and for the same reason.
    if [ -n "${STS_SCHEMATHESIS_LANES:-}" ];
    then
      MODE_ENV+=("STS_SCHEMATHESIS_LANES=${STS_SCHEMATHESIS_LANES}")
    fi
  fi
  if stsModeIsCells "${MODE}";
  then
    COMPOSE_FILE_ARGS+=(-f "${CELLS_COMPOSE_FILE}")
    UP_SERVICES=(sts sts2)
    MODE_ENV+=(
      "STS2_ADDRESS=${STS_NETWORK_PREFIX}.20"
      # The link cell A reaches cell B's channel through (the layer's
      # `sts-cell-link`), pinned because cell A's /etc/hosts names it.
      "STS_CELL_LINK_ADDRESS=${STS_NETWORK_PREFIX}.21"
    )
    # Which cell the runner's `sts` is (the layer's `extra_hosts`):
    # STS_TEST_CELLS_ENTRY=b sends the whole suite in through cell B.
    # With `b` the two cells swap ROLES as well (the layer's comments): the
    # runner's `sts` is cell B and is the cells jobs' "A", cell A is their
    # "B" as `sts-cella`, and the link moves in front of cell A so that the
    # direction the unreachable job cuts is still its A towards its B.
    case "${STS_TEST_CELLS_ENTRY:-a}" in
      a)
        MODE_ENV+=(
          "STS_TEST_ENTRY_ADDRESS=${STS_SERVICE_ADDRESS}"
          "STS_CELL_A_REACHES_B=${STS_NETWORK_PREFIX}.21"
          "STS_CELL_B_REACHES_A=${STS_SERVICE_ADDRESS}"
        )
        ;;
      b)
        MODE_ENV+=(
          "STS_TEST_ENTRY_ADDRESS=${STS_NETWORK_PREFIX}.20"
          "STS_CELL_A_REACHES_B=${STS_NETWORK_PREFIX}.20"
          "STS_CELL_B_REACHES_A=${STS_NETWORK_PREFIX}.21"
          "STS_CELL_LINK_TARGET=sts:8446"
          "STS_TEST_CELL_A_URL=https://sts:8081"
          "STS_TEST_CELL_B_URL=https://sts-cella:8081"
          "STS_TEST_CELLS=cellb:ca,cella:us"
        )
        ;;
    esac
  fi

  # ---- A PRODUCT-MODE MODE: WHAT A DEPLOYMENT IS GIVEN (2026-09-21) ------
  # (`single-node` and `cluster` since that evening; it was written for the
  # `product` mode they replaced, and asks the mode's own STS_MODE, so it
  # needed no change.)
  #
  # Product mode refuses the development shortcuts, so a stack running it
  # needs what `deploy/aws/environment/ecs.tf` hands a product node, and the
  # first product run here showed which of those this stack lacked:
  #
  #   STS_PUBLIC_BASE_URL   the hosted surfaces (/admin, /portal) start their
  #                         OIDC sign-in only at an address registered on
  #                         their client, and product mode registers nothing a
  #                         request names (STS-ADMIN-0002, STS-PORTAL-0011,
  #                         STS-AUTHN-0114). Pinned to the address this stack
  #                         is reached at, every console and portal job
  #                         answered 503 until it was.
  #   KRB5_KRBTGT_PASSWORD, KRB5_SERVICE_PASSWORD
  #                         product mode builds no krbtgt and no service
  #                         account on the passwords published in this
  #                         repository, so the KDC had no krbtgt at all
  #                         (KDC_ERR_S_PRINCIPAL_UNKNOWN). Fresh per mode, as
  #                         AWS generates them into Secrets Manager.
  #
  # Only for a mode that is product: the development modes keep the fixture
  # passwords their Kerberos jobs are written against, and learn their
  # address as they always did.
  #
  #   STS_SECURITY_OUTBOUND_ALLOWED_HOSTS
  #                         every outbound call asks the list since #2481,
  #                         and a fresh product store's list is empty, so the
  #                         partners, receivers, relays, PEPs and databases
  #                         this stack runs are named, by the names the
  #                         service dials them by — exactly those, never `*`,
  #                         so the jobs still exercise the list. A port is not
  #                         part of an entry, so the runner's listeners on
  #                         random ports are `tests`. Set it on the host to
  #                         replace the list.
  #
  # STS_SECURITY_PROTOCOL_LEAVING_NOTICE=false: product asks before a
  # protocol redirect leaves (ASVS 5.0.0 3.7.3). navigation()'s jobs send
  # a browser's document headers and follow the 302, so the suite turns
  # the notice off. The deployed test environments set it off in their
  # tfvars (deploy/*/envs), for the same jobs and the conformance runs.
  if printf '%s\n' "${MODE_ENV[@]}" | grep -qx 'STS_MODE=product';
  then
    MODE_ENV+=(
      "STS_PUBLIC_BASE_URL=$(serviceUrl)"
      "KRB5_KRBTGT_PASSWORD=$(freshSecret)"
      "KRB5_SERVICE_PASSWORD=$(freshSecret)"
      # The suite has no SIEM. Product mode refuses to start until an
      # audit export destination is enabled (ASVS 5.0.0 16.4.3). This
      # waiver is the run's, and a deployment leaves it off.
      "AUDIT_EXPORT_ALLOW_NONE=true"
      "STS_SECURITY_OUTBOUND_ALLOWED_HOSTS=${STS_SECURITY_OUTBOUND_ALLOWED_HOSTS:-${STS_TEST_OUTBOUND_HOSTS}}"
      "STS_SECURITY_PROTOCOL_LEAVING_NOTICE=false"
      # ASVS 5.0.0 10.3.5 and 10.4.13 to 10.4.16 (#3477): product requires a
      # sender-constrained access token, a pushed authorization request,
      # authorization_details only through that push, and public-key
      # client authentication. The suite uses bearer tokens, front-channel
      # codes and client secrets, so it turns the four off. A deployment
      # leaves them at the product default. The deployed test environments
      # set the same four off in their tfvars.
      "STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false"
      "STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=false"
      "STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR=false"
      "STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false"
      # The jobs issue an application assertion key and read it back
      # (#3486). Product no longer stores it. Development jobs take the
      # compose waiver. A deployment leaves the setting off.
      "STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY=true"
    )
  fi

  # ---- THE CONFORMANCE SUITE, IN THE MODES THAT RUN IT (#176) -----------
  #
  # The profile starts its three containers with the runner's `up`, the URL
  # is what tells the job they are there, and the mode's bound grows by what
  # the plans take. Not attached: the JVM's log is thousands of lines, and
  # the job reports every module itself.
  UP_NO_ATTACH=(--no-attach openbao-tls --no-attach openbao-seed
                --no-attach mailpit-tls --no-attach mailpit
                --no-attach mariadb-tls
                --no-attach test-peer --no-attach companion
                --no-attach client-lab)
  # The `cells` mode's one-shot cell-key writer exits 0 by design, and an
  # attached exit ends the mode (see THE TWO ONE-SHOT CONTAINERS below).
  if stsModeIsCells "${MODE}";
  then
    UP_NO_ATTACH+=(--no-attach sts-cell-kek)
  fi
  # The `mariadb` mode's schema one-shot exits 0 by design too (#677).
  if stsModeIsMariadb "${MODE}";
  then
    UP_NO_ATTACH+=(--no-attach mariadb-store-schema)
  fi
  # The profiles this mode brings up, joined once below: compose reads ONE
  # COMPOSE_PROFILES, and the conformance suite and the SAML peers can both
  # be on.
  MODE_PROFILES=()
  if printf ',%s,' "${STS_TEST_CONFORMANCE_MODES}" | grep -q ",${MODE},";
  then
    MODE_PROFILES+=(conformance)
    MODE_ENV+=(
      "CONFORMANCE_SUITE_URL=https://localhost.emobix.co.uk:8443/"
    )
    UP_NO_ATTACH+=(--no-attach conformance-mongo
                   --no-attach conformance-server
                   --no-attach conformance-nginx
                   --no-attach conformance-tls)
    STS_MODE_TIMEOUT=$(( STS_MODE_TIMEOUT + STS_CONFORMANCE_TIMEOUT ))
    echo " The OpenID conformance suite runs in this mode (#176); its bound" \
         "is ${STS_MODE_TIMEOUT}s."
  fi

  # ---- THE SAML PEERS, IN THE MODES THAT RUN THEM (#189-#192) ------------
  #
  # The profile starts the four with the runner's `up` (Keycloak then waits
  # for its job), the URLs tell the jobs they are there, and the mode's bound
  # grows by what they take. Not attached: each peer's log goes to the shared
  # volume, where its job reads it, and Keycloak's console is thousands of
  # lines.
  if printf ',%s,' "${STS_TEST_SAML_PEERS_MODES}" | grep -q ",${MODE},";
  then
    MODE_PROFILES+=(saml-peers)
    MODE_ENV+=(
      "SAML_PEER_SHIBBOLETH_URL=http://saml-shib"
      "SAML_PEER_SSP_URL=http://saml-ssp"
      "SAML_PEER_PYSAML2_URL=http://saml-pysaml2:8000"
      "SAML_PEER_KEYCLOAK_URL=http://saml-keycloak:8080"
    )
    UP_NO_ATTACH+=(--no-attach saml-shib --no-attach saml-ssp
                   --no-attach saml-pysaml2 --no-attach saml-keycloak)
    STS_MODE_TIMEOUT=$(( STS_MODE_TIMEOUT + STS_SAML_PEERS_TIMEOUT ))
    echo " The SAML interoperability peers run in this mode (#189-#192);" \
         "its bound is ${STS_MODE_TIMEOUT}s."
  fi
  # ---- THE MCP GATEWAYS, IN THE MODES THAT RUN THEM (#3028) --------------
  #
  # Their file is layered on, which is what tells the jobs they are there.
  # Each waits for its job to write its configuration. Not attached: one that
  # dies fails its own job.
  if printf ',%s,' "${STS_TEST_AGENT_GATEWAYS_MODES}" | grep -q ",${MODE},";
  then
    COMPOSE_FILE_ARGS+=(-f "${AGENT_GATEWAYS_COMPOSE_FILE}")
    MODE_PROFILES+=(agent-gateways)
    UP_NO_ATTACH+=(--no-attach agent-gateways-prepare
                   --no-attach agentgateway --no-attach contextforge
                   --no-attach toolhive-shell --no-attach toolhive
                   --no-attach envoy --no-attach agentgatewaygrpc
                   --no-attach litellm --no-attach litellm-db)
    STS_MODE_TIMEOUT=$(( STS_MODE_TIMEOUT + STS_AGENT_GATEWAYS_TIMEOUT ))
    echo " The MCP gateways run in this mode (#3028); its bound is" \
         "${STS_MODE_TIMEOUT}s."
  fi
  # ---- THE REMOTE PEP CLUSTER, IN THE MODES THAT RUN IT (2026-11-16) -----
  #
  # The profile starts its three containers with the runner's `up`; the
  # members poll the realm the job creates, through the address every other
  # one-shot here dials (the balancer in `cluster`), and the runner is told
  # where the members, the balancer and their credentials are. Not attached,
  # so a member that dies fails the one job that drives it rather than ending
  # the mode; their logs are captured beside the jobs'.
  # mintThePepClusterCredentials() writes the two keys in the gap below.
  PEP_CLUSTER_THIS_MODE=0
  if printf ',%s,' "${STS_TEST_PEP_CLUSTER_MODES}" | grep -q ",${MODE},";
  then
    PEP_CLUSTER_THIS_MODE=1
    MODE_PROFILES+=(pep-cluster)
    MODE_ENV+=(
      "XACML_PEP_CLUSTER_PDP_URL=$(serviceUrl)/realm/${XACML_PEP_CLUSTER_REALM}"
      "XACML_PEP_CLUSTER_REALM=${XACML_PEP_CLUSTER_REALM}"
      "XACML_PEP_CLUSTER_MEMBERS=$(printf '%s' "${XACML_PEP_CLUSTER_MEMBERS}" | tr ' ' ',')"
      "XACML_PEP_CLUSTER_LB=pep-cluster-lb"
      "XACML_PEP_CLUSTER_CERT_DIR_HERE=/usr/src/sts/tests/report/pep-cluster-credential"
    )
    UP_NO_ATTACH+=(--no-attach pep-cluster-1 --no-attach pep-cluster-2
                   --no-attach pep-cluster-lb)
    echo " The remote PEP cluster and its balancer run in this mode" \
         "(STS_TEST_PEP_CLUSTER_MODES)."
  fi
  # ---- WHICH KIND OF RUN THIS IS, FOR THE RUNNER (#3423) -----------------
  #
  # tests/protocol/EXPECTED_SKIPS.js holds which jobs may skip in which mode,
  # and a skip it does not expect fails the run. What the four switches above
  # did not bring up is said here, because it is this launcher that knows; a
  # job whose stack WAS brought up and that skips anyway is a failure.
  # `none` when everything is up: compose cannot pass on an empty value as
  # anything but an unset one.
  LEFT_OUT=""
  for switch in "conformance=${STS_TEST_CONFORMANCE_MODES}" \
                "saml-peers=${STS_TEST_SAML_PEERS_MODES}" \
                "agent-gateways=${STS_TEST_AGENT_GATEWAYS_MODES}" \
                "pep-cluster=${STS_TEST_PEP_CLUSTER_MODES}";
  do
    printf ',%s,' "${switch#*=}" | grep -q ",${MODE}," ||
      LEFT_OUT="${LEFT_OUT:+${LEFT_OUT},}${switch%%=*}"
  done
  # A fuzz lane may have no cell on the surfaces a run asked for.
  [ -z "${STS_SCHEMATHESIS_SURFACES:-}" ] ||
    LEFT_OUT="${LEFT_OUT:+${LEFT_OUT},}fuzz-surfaces"
  MODE_ENV+=("STS_TEST_RUN_KIND=${MODE}"
             "STS_TEST_RUN_LEFT_OUT=${LEFT_OUT:-none}")
  if [ "${#MODE_PROFILES[@]}" -gt 0 ];
  then
    MODE_ENV+=("COMPOSE_PROFILES=$(IFS=','; echo "${MODE_PROFILES[*]}")")
  fi
  # ONLY THE RUNNER'S OUTPUT ON THE TERMINAL, WHEN ASKED (2026-11-14). Every
  # attached service streams its log into this one, which in CI made a job
  # log of 20-38 MB that GitHub truncated before the summary. Each service's
  # log is captured into the report anyway (captureContainerLogs()). The
  # cost: `--abort-on-container-exit` watches attached containers only, so a
  # service that dies no longer ends the mode at once; the runner's jobs fail
  # against it and the runner's exit still ends the mode.
  if [ "${STS_TEST_ATTACH_RUNNER_ONLY:-0}" = "1" ];
  then
    UP_NO_ATTACH+=(--attach tests)
  fi

  COMPOSE_ENV=(
    ${BASE_COMPOSE_ENV[@]+"${BASE_COMPOSE_ENV[@]}"}
    ${MODE_ENV[@]+"${MODE_ENV[@]}"}
  )

  STACK_UP=1
  LOGS_TAKEN=0
  MODE_RC=0
  # This mode's start, which modeWroteReport() compares a report against, so a
  # report from an earlier mode or run is never taken for this one's.
  mkdir -p "${CURRENT_DIR}/tests/report" 2> /dev/null || true
  touch "${MODE_MARKER}"
  if ! docker_compose "${COMPOSE_FILE_ARGS[@]}" up -d "${UP_SERVICES[@]}";
  then
    echo "Iya-STS would not start in mode ${MODE}. Nothing was run." >&2
    MODE_RC=1
  elif ! waitForStsHealthy;
  then
    echo "Iya-STS never became healthy in mode ${MODE}. Nothing was" >&2
    echo "run — see the container log captured below." >&2
    MODE_RC=1
  elif stsModeIsCells "${MODE}" && ! waitForStsHealthy "${STS2_CONTAINER_NAME}";
  then
    echo "Cell B never became healthy in mode ${MODE}. Nothing was run —" >&2
    echo "see the container log captured below." >&2
    MODE_RC=1
  elif ! mintAdminApiToken;
  then
    MODE_RC=1
  else
    COMPOSE_ENV+=("STS_ADMIN_API_TOKEN=${STS_ADMIN_API_TOKEN}")

    # -----------------------------------------------------------------------
    # THE TOKEN FIRST AND THE PEP'S CERTIFICATE SECOND (2026-09-21) — it was
    # the other way round, and the `product` mode is why it moved. The PEP's
    # anchor has to be in the service's truststore before the container that
    # presents it starts, and a PRODUCT-mode service accepts an anchor only
    # through `POST /admin-api/tls/trust/add`, which wants this token
    # (tests/tools/pep-credential.js tries that door first whenever it is
    # handed one — the AWS runner's pep-credential.sh already mints the token
    # first for exactly this). Minted the old way round, the certificate step
    # fell back to the open `POST /tls/trust`, which product mode refuses, and
    # every /xacml/pep call the container made was refused as an unknown
    # chain. Nothing about the order matters to the development modes: the
    # token needs only a service that answers, which `waitForStsHealthy`
    # established.
    # -----------------------------------------------------------------------
    mintThePepCredential
    if [ "${PEP_CLUSTER_THIS_MODE}" = "1" ];
    then
      mintThePepClusterCredentials
    fi

    # The install-time risk loader against this stack's own database (#213),
    # before the runner stops the stack. Its failure fails the mode after
    # the runner has run, so one broken step does not hide the suite.
    RISK_INSTALL_RC=0
    if printf '%s\n' "${MODE_ENV[@]}" |
       grep -qx 'STS_PERSISTENCE_MODE=postgres' &&
       [ "${STS_TEST_RISK_INSTALL:-1}" = "1" ];
    then
      if ! riskInstallCheck "${MODE}";
      then
        RISK_INSTALL_RC=1
      fi
    fi

    # THE ROOT CA AS TEXT, SO THAT sts_xacml_remote_pep.js CAN PUT IT BACK.
    #
    # The truststore is a Map in the service's process that ANY job can change:
    # `POST /tls/trust/clear` needed no credential until #597 deleted it, and a
    # job exercising the truststore through /admin-api/tls/trust is entitled
    # to remove what it finds. Nothing noticed until 2026-09-06, when
    # a client certificate stopped being a turnstile — this container's pull,
    # its heartbeat and its PIP queries all resolve a VERIFIED chain now, so
    # one such job left it authenticating as nobody for the rest of the run,
    # reporting UNABLE_TO_GET_ISSUER_CERT_LOCALLY about an anchor posted
    # correctly before anything started.
    #
    # **THE FIX IS NOT TO STOP OTHER JOBS CLEARING IT.** It is for the job that
    # DEPENDS on this anchor to re-establish it, which is what every other
    # credential in that file already does for itself. It travels as TEXT
    # because the runner container cannot see the directory the PEP mounts.
    #
    # Read per mode, because the certificate above was minted per mode.
    # SINCE PHASE 4 OF #1827's FOLLOW-UP NO CERTIFICATE IS MINTED, so there
    # is no ca.crt and nothing is exported; the job reads the variable only
    # where a launcher still sets it.
    if [ -f "${XACML_PEP_CERT_DIR}/ca.crt" ];
    then
      COMPOSE_ENV+=("XACML_PEP_CA_PEM=$(cat "${XACML_PEP_CERT_DIR}/ca.crt")")
    fi

    # THE TWO ONE-SHOT CONTAINERS ARE NOT ATTACHED (2026-09-14), OR THEIR
    # FINISHING ENDS THE MODE. `openbao-tls` and `openbao-seed` exit 0 by
    # design, and so does `mailpit-tls` (#63; `mailpit` is not attached
    # either, because its log is every message the suite sends) and
    # `mariadb-tls` (#356, the attribute-source database's certificate).
    # The `up -d
    # sts` above already ran both; this `up` names every
    # service, so compose STARTS them again, and `--abort-on-container-exit`
    # counts an ATTACHED container's exit — any container's — as the signal
    # to stop the stack. So each mode stopped `sts` a few seconds after
    # starting it, the runner never ran, and the screen showed the OpenBao
    # containers exiting and nothing after. Not attaching them keeps their
    # exit out of that rule; the runner's exit is still what ends the mode.
    # Reproduced with a two-step `up` against a toy stack before this was
    # written.
    #
    # **--keep-stack RUNS THE LAST MODE DETACHED (2026-09-21).** Until then it
    # kept nothing: `--abort-on-container-exit` STOPS every container the
    # moment the runner exits, and the loop below ran `down` after every mode
    # including the last, so the teardown's "the stack is still up" branch was
    # never reached with anything running. Kept, the stack comes up with
    # `up -d`, the runner's output is followed, and `wait tests` is its exit
    # code — the same verdict `--exit-code-from tests` gives, with nothing
    # stopped. Only the LAST mode is kept: the next mode needs the names.
    KEEP_THIS_MODE=0
    if [ "${KEEP_STACK}" = "1" ] && [ "${MODE_INDEX}" -eq "${MODE_COUNT}" ];
    then
      KEEP_THIS_MODE=1
    fi
    # THE `cluster` MODE RUNS DETACHED TOO (#49, 2026-09-22), for the same
    # reason a kept mode does: `--abort-on-container-exit` stops every
    # container the moment the runner exits, and the scheduler's crash
    # takeover below needs the stack still up to kill a node of.
    DETACHED_MODE="${KEEP_THIS_MODE}"
    if stsModeIsCluster "${MODE}";
    then
      DETACHED_MODE=1
    fi
    if [ "${DETACHED_MODE}" = "0" ];
    then
      docker_compose_bounded "${STS_MODE_TIMEOUT}" "${COMPOSE_FILE_ARGS[@]}" up \
        "${UP_NO_ATTACH[@]}" \
        --abort-on-container-exit --exit-code-from tests
      MODE_RC=$?
    else
      # The cluster restarts' broker (clusterRestartBroker(), above), for
      # the mode's restart points; listening before the runner can ask.
      RESTART_BROKER_PID=""
      if [ "$(modeValue STS_TEST_RESTART_POINTS)" -gt 0 ] 2> /dev/null &&
         [ "${KEEP_THIS_MODE}" = "0" ];
      then
        clusterRestartBroker "${MODE}" &
        RESTART_BROKER_PID=$!
      fi
      docker_compose_bounded "${STS_MODE_TIMEOUT}" "${COMPOSE_FILE_ARGS[@]}" up -d
      MODE_RC=$?
      if [ "${MODE_RC}" -eq 0 ];
      then
        # Bounded like every other call here: a follow that outlives the
        # runner would hold the run open (tests/teardown_bounds.js).
        docker_compose_bounded "${STS_MODE_TIMEOUT}" "${COMPOSE_FILE_ARGS[@]}" \
          logs -f --no-log-prefix tests &
        KEEP_LOG_PID=$!
        docker_compose_bounded "${STS_MODE_TIMEOUT}" "${COMPOSE_FILE_ARGS[@]}" \
          wait tests
        MODE_RC=$?
        wait "${KEEP_LOG_PID}" 2> /dev/null || true
      fi
      if [ -n "${RESTART_BROKER_PID}" ];
      then
        kill "${RESTART_BROKER_PID}" 2> /dev/null || true
        wait "${RESTART_BROKER_PID}" 2> /dev/null || true
        rm -f "${CURRENT_DIR}/tests/report/${MODE}/restarts/broker.ready" \
          2> /dev/null || true
      fi
    fi
    if [ "${MODE_RC}" -ge 124 ];
    then
      MODE_RC="$(recoverModeVerdict "${MODE}" "${MODE_RC}")"
    fi
    # The crash takeover, LAST in the cluster mode, and never on a kept stack.
    if stsModeIsCluster "${MODE}" && [ "${KEEP_THIS_MODE}" = "0" ] &&
       [ "${STS_TEST_SCHEDULER_TAKEOVER:-1}" = "1" ] &&
       modeWroteReport "${MODE}";
    then
      if ! schedulerTakeover "${MODE}";
      then
        MODE_RC=1
      fi
    fi
    if [ "${MODE_RC}" -eq 0 ] && [ "${RISK_INSTALL_RC}" -ne 0 ];
    then
      echo "Mode ${MODE}: the install-time risk loader step failed" \
           "(above)." >&2
      MODE_RC=1
    fi
    # A MODE WHOSE RUNNER WROTE NO REPORT DID NOT PASS, whatever compose
    # returned. The stack stopping before the runner started is exactly the
    # case compose can report as 0, and a green mode that ran no job is the
    # one verdict this launcher must never give.
    if [ "${MODE_RC}" -eq 0 ] && ! modeWroteReport "${MODE}";
    then
      echo "" >&2
      echo "Mode ${MODE}: compose returned 0, but the test runner wrote no" >&2
      echo "report under tests/report/${MODE} during this mode. Nothing was" >&2
      echo "run, so the mode is a failure. The runner log below says why." >&2
      MODE_RC=1
    fi
  fi
  MODES_RUN+=("${MODE}")
  if [ "${MODE_RC}" -ne 0 ];
  then
    RC="${MODE_RC}"
    MODES_FAILED+=("${MODE}")
  fi

  captureContainerLogs "${MODE}"
  LOGS_TAKEN=1
  # After the logs, because they are what it reads: a gap fails the mode
  # whatever the runner said (modelGapCheck(), above).
  if ! modelGapCheck "${MODE}";
  then
    if [ "${MODE_RC}" -eq 0 ];
    then
      MODES_FAILED+=("${MODE}")
      MODE_RC=1
    fi
    if [ "${RC}" -eq 0 ];
    then
      RC=1
    fi
  fi

  # KEPT: the last mode under --keep-stack stays up for the teardown trap to
  # describe, and is the one stack this launcher leaves behind.
  if [ "${KEEP_THIS_MODE:-0}" = "1" ];
  then
    continue
  fi

  # Down between every mode INCLUDING the last — see the header. Bounded, so
  # that a stack which will not come down costs the next mode a warning rather
  # than the whole run's remaining budget.
  if ! docker_compose_bounded "${STS_TEARDOWN_TIMEOUT}" \
       "${COMPOSE_FILE_ARGS[@]}" down --remove-orphans --volumes \
       > /dev/null 2>&1;
  then
    echo "The stack did not come down cleanly after mode ${MODE}." >&2
    echo "That is NOT a verdict on the suite — the mode's result above is." >&2
  fi
  # AND NOTHING OF THE PROJECT IS LEFT FOR THE NEXT MODE (2026-11-14), whose
  # layers differ: `cells` brings three databases and a volume per cell key,
  # `fuzz` an `internal` network. A down that timed out, or a container a
  # layer started that the next mode's files do not name, would otherwise
  # meet the next mode's fixed container names or its network.
  removeProjectLeftovers
  STACK_UP=0
done

if [ "${MODE_COUNT}" -gt 1 ] || [ "${#MODES_SKIPPED[@]}" -gt 0 ];
then
  echo ""
  echo "==========================================================="
  echo " ${MODE_COUNT} mode(s): ${MODES_RUN[*]+${MODES_RUN[*]}}"
  if [ "${#MODES_SKIPPED[@]}" -gt 0 ];
  then
    printf ' SKIPPED: %s\n' "${MODES_SKIPPED[@]}"
  fi
  if [ "${#MODES_FAILED[@]}" -gt 0 ];
  then
    echo " FAILED in: ${MODES_FAILED[*]}"
  elif [ "${#MODES_RUN[@]}" -gt 0 ];
  then
    echo " all modes run passed"
  fi
  echo " reports: tests/report/<mode>/latest"
  echo "==========================================================="
fi

# WHERE EACH MODE'S REPORT LANDED. One block per mode rather than one naming
# `tests/report/latest`, which is what this said until 2026-09-07 and had been
# pointing at whatever the last mode-less run left behind since the mode matrix
# landed — a path that exists, contains a report, and is not this run's.
#
# There is no captureContainerLogs() call here any more, and there was one
# until 2026-09-07. It could never do anything: the loop above tears the stack
# down after every mode including the last, so STACK_UP is 0 by the time
# control reaches this line and the function returned immediately. The logs are
# collected inside the loop, which is the only place the containers still
# exist.
for MODE in ${MODES_RUN[@]+"${MODES_RUN[@]}"};
do
  REPORT="${CURRENT_DIR}/tests/report/${MODE}/latest/report.html"
  if [ -f "${REPORT}" ];
  then
    echo ""
    echo "Report (${MODE}):   ${REPORT}"
    echo "Logs:              ${CURRENT_DIR}/tests/report/${MODE}/latest/logs/"
    echo "JUnit:             ${CURRENT_DIR}/tests/report/${MODE}/latest/report.xml"
  fi
done
# Said once, plainly, because the first thing anybody does with a report is
# try to delete the old ones. It is written from inside the container, which
# is root; the workflow chowns it before uploading and a person can too:
#   sudo chown -R "$(id -u):$(id -g)" tests/report

# EVERY MODE SKIPPED IS NOTHING CHECKED, which is never a pass (2026-11-14):
# `--modes=fuzz --only=crypto` asks for a mode and then for none of its jobs.
if [ "${RC}" -eq 0 ] && [ "${#MODES_RUN[@]}" -eq 0 ];
then
  echo "No mode ran: every one named was skipped (above). Nothing was" \
       "checked." >&2
  RC=1
fi

if [ "${RC}" -ne 0 ];
then
  echo "Tests FAILED (exit ${RC})."
  exit "${RC}"
fi

cat <<'EOF'
   _   _ _   _            _                                  _
  / \ | | | | |_ ___  ___| |_ ___   _ __   __ _ ___ ___  ___| |
 / _ \| | | | __/ _ \/ __| __/ __| | '_ \ / _` / __/ __|/ _ \ |
/ ___ \ | | | ||  __/\__ \ |_\__ \ | |_) | (_| \__ \__ \  __/_|
/_/   \_\_|_|  \__\___||___/\__|___/ | .__/ \__,_|___/___/\___(_)
                                     |_|
EOF

exit 0
