#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# run-coverage.sh — run the suite with code-coverage collection enabled and
# render the report.
#
# Output (gitignored):
#   ./coverage/index.html       every file, with a page per file showing which
#                               lines ran and how often
#   ./coverage/lcov.info        the same thing in the standard format
#   ./coverage/summary.json     the totals
#   ./coverage/raw/             V8's own JSON, kept so that anybody who would
#                               rather point c8 or another renderer at it can
#
# It is this project's answer to ../id-proto-debugger/run-coverage.sh, and it
# differs from that one in three ways that are worth knowing:
#
#   IT NEEDS NOTHING INSTALLED. That script collects three domains — the
#   browser bundles through Istanbul, the api process through c8, the
#   in-container node jobs through NODE_V8_COVERAGE — and renders two of them
#   with c8 and nyc, which are devDependencies of the images that run them.
#   This repository carries `omit=dev` in .npmrc and passes `--omit=dev` in its
#   Dockerfile (see the root CLAUDE.md — it is what keeps ldapjs's ~200 test
#   packages out), so a devDependency added for coverage would be silently NOT
#   installed and this script would fail for everybody. So the collection is
#   node's own NODE_V8_COVERAGE and the renderer is tests/tools/coverage-report.js,
#   which is written against V8's data directly: no install, works offline.
#
#   THERE ARE TWO DOMAINS HERE AND THEY ARE VERY DIFFERENT SIZES.
#     unit      — the in-process suite in tests/. Deep coverage of a few
#                 modules: the realm layer, the LDIF codec, the two map
#                 renderers, the crypto module.
#     protocol  — a throwaway copy of THIS WORKING TREE (of the tests IMAGE
#                 built from it, in a containerized run — which is the same
#                 tree one `COPY . ./` later), driven over HTTP by
#                 the jobs in tests/protocol/ (MANIFEST.js is the count:
#                 maintained here since #430, the `local: true` ones written
#                 here from the start). This is where every protocol family is
#                 actually exercised, and it
#                 is ON BY DEFAULT since 2026-08-28. It used to need
#                 --protocol, on the argument that it wanted the parent
#                 checkout beside this one — an argument that expired the same
#                 day, when those jobs moved here and stopped needing one.
#                 A coverage report whose default omitted the half where the
#                 protocols actually run is a report that gets read wrongly.
#                 --no-protocol is the way back.
#   The report has a column per domain, so "which half of the run reached this
#   file" is answerable — which is the question somebody deciding what to test
#   next actually has.
#
#   IT RUNS IN A CONTAINER, AND THE THING IN THE CONTAINER IS THE WHOLE RUN
#   RATHER THAN THE SERVICE. This is the one place where the arrangement the
#   other two launchers use cannot be copied, and the reason is physics rather
#   than preference: V8 writes coverage from INSIDE the process being measured,
#   into a directory that process can write, so a runner that only speaks HTTP
#   to a service container learns NOTHING about which of its lines ran. That is
#   why a coverage run cannot simply point at docker-compose.yml's `sts`
#   (./local-run-tests.sh --coverage could not either, before that launcher
#   was removed on 2026-09-16), and this script's header said for one day that
#   coverage therefore could not be containerized at all.
#
#   IT CAN. What moves into the container is not the service but the RUNNER: a
#   `docker compose run` on docker-compose-run-tests.yml's `tests` service —
#   the image that already carries node, a Chrome, both node_modules trees and
#   this whole tree — executing run-report.js with COVERAGE=true and NO
#   --service-url, so the throwaway service it starts is a child process inside
#   that same container. Everything V8 writes is written by processes this run
#   started, exactly as it was on the host; `--no-deps` means the `sts`
#   container is never started, because measuring it is the thing that cannot
#   work. ./coverage and ./tests/report are bind mounts, so both come out onto
#   the host.
#
#   WHAT THAT BUYS is the property ./run-tests.sh has: the host needs
#   DOCKER AND NOTHING ELSE — no node, no `npm install`, no Chrome — which is
#   what lets .github/workflows/tests.yml run a coverage pass beside the suite.
#   What it COSTS is an image build and root-owned output; both are named
#   below.
#
#   --no-docker IS THE HOST RUN AND IS UNCHANGED — node processes on this
#   machine, the fast loop when the thing being iterated on is a test. A machine
#   with no docker falls back to it LOUDLY rather than silently, and --docker
#   turns that fallback into an error.
#
# Options. This script RUNS ON ITS OWN — no other launcher calls it since
# ./local-run-tests.sh was removed (2026-09-16) — and most of its options are
# tests/tools/run-report.js's, passed through; the three about where the run
# happens are this script's own.
#
# --no-docker runs on the host, so since #50 it meets the same refusal as
# `npm test` on a checkout (common/compiled_tree.js, STS-CORE-0093): the
# TypeScript is compiled only inside an image build. The container run is the
# one that works there.
#   --only=<substr>[,...]  --protocol[=on|off|only]  --no-protocol / --unit-only
#   --unit-concurrency=<n>  run-report.js's, passed through: how many
#                           in-process files run at once (its default is a
#                           quarter of the CPUs, one on a 4-vCPU runner). CI's
#                           in-process half passes 4, as the `unit` job does.
#   --parent=<dir>
#   --docker / --no-docker  where the run happens. Default: docker, with a loud
#                           fallback to the host when there is none.
#   --no-build              reuse the tests image already built. It may be older
#                           than this working tree, which is the whole point of
#                           rebuilding by default. If there is no such image at
#                           all, compose builds one anyway — this skips the
#                           rebuild, it cannot run without an image.
#   --render-only           run no job: render ./coverage/raw/unit and
#                           ./coverage/raw/protocol, as they are on disk, into
#                           the report. CI's coverage is three jobs since #3022
#                           (the in-process half, the protocol half, and this
#                           render over both halves' raw data), because the
#                           whole suite instrumented on one runner had passed
#                           GitHub's 210-minute limit for that job. The render
#                           runs in the tests image, like the halves, because
#                           the report reads the COMPILED tree the halves ran.
#   --log-level=L  --sts-log-level=L  --quiet  --open  --verbose  -h|--help
#
set -u -o pipefail

CURRENT_DIR="$(cd "$(dirname "$(realpath "$0")")" && pwd)"
cd "${CURRENT_DIR}" || exit 1

# Linux, or Windows under Cygwin (#512): hostPath(), hostOpen() and the shims
# that take the CR off what docker prints. See its header.
# shellcheck source=tests/tools/host-platform.sh
. "${CURRENT_DIR}/tests/tools/host-platform.sh"

ONLY=""
PROTOCOL="on"
PARENT=""
LOG_LEVEL_ARG=""
STS_LOG_LEVEL_ARG=""
QUIET=0
OPEN=0
RENDER_ONLY=0
UNIT_CONCURRENCY=""

# WHERE THE RUN HAPPENS, and WHERE_ASKED separates "the default" from "somebody
# asked for this" — the distinction ./local-run-tests.sh's SERVICE_ASKED made
# until it was removed (2026-09-16), and for the same reason: a default may
# fall back with a warning, an explicit request must fail instead.
WHERE="docker"
WHERE_ASKED=0
BUILD=1
# Its OWN compose project, so that a coverage run and a ./run-tests.sh
# run on one machine cannot tear down or reuse each other's containers. The
# images are named in the compose file (`image:`), so the two still share a
# build rather than each keeping one.
COMPOSE_FILE="docker-compose-run-tests.yml"
COMPOSE_PROJECT="${STS_COVERAGE_PROJECT:-iya-sts-coverage}"
COMPOSE_CMD=""
DOCKER_SUDO=""
COMPOSE_ENV=()

usage()
{
  awk 'NR > 1 { if ($0 !~ /^#/) { exit } sub(/^# ?/, ""); print }' "$0"
}

while [ $# -gt 0 ];
do
  case "$1" in
    --only=*)          ONLY="${1#--only=}" ;;
    --protocol)        PROTOCOL="on" ;;
    --protocol=*)      PROTOCOL="${1#--protocol=}" ;;
    --protocol-only)   PROTOCOL="only" ;;
    --no-protocol)     PROTOCOL="off" ;;
    --unit-only)       PROTOCOL="off" ;;
    --parent=*)        PARENT="${1#--parent=}" ;;
    --docker)          WHERE="docker"; WHERE_ASKED=1 ;;
    --no-docker)       WHERE="host";   WHERE_ASKED=1 ;;
    --host)            WHERE="host";   WHERE_ASKED=1 ;;
    --no-build)        BUILD=0 ;;
    --log-level=*)     LOG_LEVEL_ARG="${1#--log-level=}" ;;
    --sts-log-level=*) STS_LOG_LEVEL_ARG="${1#--sts-log-level=}" ;;
    --quiet)           QUIET=1 ;;
    --open)            OPEN=1 ;;
    --render-only)     RENDER_ONLY=1 ;;
    --unit-concurrency=*) UNIT_CONCURRENCY="${1#--unit-concurrency=}" ;;
    --verbose)         set -x ;;
    -h|--help)         usage; exit 0 ;;
    *)
      echo "Unknown option: $1"
      usage
      exit 2
      ;;
  esac
  shift
done

# resolveCompose() and docker_compose(), shared with the other two launchers.
# See tests/tools/compose.sh for the globals they read; it is sourced even for a
# host run, because nothing in it runs at source time.
COMPOSE_SH="${CURRENT_DIR}/tests/tools/compose.sh"
if [ ! -r "${COMPOSE_SH}" ];
then
  echo "Cannot find ${COMPOSE_SH}." >&2
  exit 1
fi
. "${COMPOSE_SH}"

# ---------------------------------------------------------------------------
# WHICH RUN THIS IS, DECIDED ONCE.
#
# A machine with no docker falls back to the host run and SAYS SO — the two
# collect the same data from the same code, so the fallback is honest rather
# than a quiet substitution of one thing for another. --docker refuses instead,
# because a run that asked for the container and got the host would be a green
# that does not mean what it says.
# ---------------------------------------------------------------------------
if [ "${WHERE}" = "docker" ] && ! resolveCompose;
then
  if [ "${WHERE_ASKED}" = "1" ];
  then
    echo "--docker was asked for and there is no docker compose on this machine." >&2
    exit 1
  fi
  echo "No docker compose here — collecting coverage on this machine instead."
  echo "(That is ./run-coverage.sh --no-docker, and it measures the same code.)"
  echo ""
  WHERE="host"
fi

if [ "${WHERE}" = "host" ] && [ ! -d "${CURRENT_DIR}/node_modules" ];
then
  echo "node_modules is missing: npm install, then npm install --prefix tests."
  echo "(A containerized run needs neither: ./run-coverage.sh --docker.)"
  exit 1
fi

export COVERAGE=true
export COVERAGE_DIR="${COVERAGE_DIR:-${CURRENT_DIR}/coverage}"

# CREATED HERE, BEFORE ANY MOUNT. Docker creates a missing bind-mount source
# itself and creates it owned by ROOT, so the next host run of this script
# would fail to write into its own output directory — and the message would be
# about a permission on a path rather than about a container that ran days ago.
mkdir -p "${COVERAGE_DIR}" "${CURRENT_DIR}/tests/report"

# UNSET rather than merely not set: run-report.js reads STS_TEST_SERVICE_URL as
# the environment fallback for --service-url, so one left exported in somebody's
# shell (a hand run against a kept stack sets exactly that) would point this
# run at a CONTAINER — and the protocol half of the coverage would come out
# empty, which reads as "the protocols are untested" rather than as "this run
# could not look". The runner warns when it happens; this makes it not happen.
unset STS_TEST_SERVICE_URL

# ---------------------------------------------------------------------------
# THE SERVICE'S LOG LEVEL UNDER --protocol, and why this run wants it lower
# than the service's own default.
#
# `STS_LOG_LEVEL` is a setting of this service (common/config.js) and an
# environment variable OUTRANKS whatever appconfig file CONFIG_FILE selects, so
# this one name turns the level down without either file being edited. The
# service's own default was `debug` until 2026-09-12 — every request, every
# response and every artifact both before and after signing, which is what a
# failing job is read from — and is `info` in every appconfig file since,
# because every function now logs its entry and exit at debug.
#
# Under coverage it is also pure cost twice over: it is about half of this
# service's CPU, and every one of those lines goes through the same log calls
# whose coverage this run is measuring, so turning it down changes the numbers
# hardly at all while making the run visibly quicker.
#
# `info` IS THE DEFAULT HERE, AND IT WAS `error` UNTIL IT WAS CHANGED. That
# made this the one launcher of the three whose service said less than the
# other two — a coverage run that failed showed less about why than the run
# somebody would repeat it with. The three agree at `info` now, which is also
# what the suite's own LOG_LEVEL defaults to in run-report.js, and
# --sts-log-level=debug still puts the whole record back for a run where the
# service's own account of what it did is the thing being read.
#
# THE APPCONFIG FILE IS THE OTHER HALF OF THE LEVEL and this block cannot set
# it: run-report.js starts the service in process here, and the modules
# under common/crypto_impl/ each build a bunyan logger at load from
# `require(process.env.CONFIG_FILE).logLevel`, never seeing STS_LOG_LEVEL. So
# the file is chosen the way ./run-tests.sh chooses its own, and by the
# same rule — the level picks it, a STS_TEST_CONFIG_FILE named in the
# environment wins, and trace or debug asks for the whole record and gets
# env/local.js with it — which is at `info` itself since 2026-09-12, like every
# appconfig file in env/, so the crypto_impl modules stay at info on that run.
# ---------------------------------------------------------------------------
STS_TEST_CONFIG_FILE="${STS_TEST_CONFIG_FILE:-}"
[ -n "${STS_LOG_LEVEL_ARG}" ] && STS_LOG_LEVEL="${STS_LOG_LEVEL_ARG}"
if [ -n "${STS_LOG_LEVEL:-}" ];
then
  export STS_LOG_LEVEL
  if [ -z "${STS_TEST_CONFIG_FILE}" ];
  then
    case "${STS_LOG_LEVEL}" in
      trace|debug) STS_TEST_CONFIG_FILE="./env/local.js" ;;
      *)           STS_TEST_CONFIG_FILE="./env/test.js" ;;
    esac
  fi
elif [ -n "${STS_TEST_CONFIG_FILE}" ];
then
  # A FILE was named and no level was: it decides both halves, and this script
  # exports no level of its own. ./run-tests.sh does the same, and the
  # reason is there — a service logging at `info` out of a file that says
  # `debug` is nobody's idea of an answer.
  :
else
  export STS_LOG_LEVEL="info"
  STS_TEST_CONFIG_FILE="./env/test.js"
fi
export STS_TEST_CONFIG_FILE

[ -n "${LOG_LEVEL_ARG}" ] && export LOG_LEVEL="${LOG_LEVEL_ARG}"

ARGS=()
[ -n "${ONLY}" ] && ARGS+=("--only=${ONLY}")
[ -n "${PROTOCOL}" ] && ARGS+=("--protocol=${PROTOCOL}")
[ -n "${PARENT}" ] && ARGS+=("--parent=${PARENT}")
[ "${QUIET}" = "1" ] && ARGS+=("--quiet")
[ -n "${UNIT_CONCURRENCY}" ] &&
  ARGS+=("--unit-concurrency=${UNIT_CONCURRENCY}")

# ---------------------------------------------------------------------------
# A LONGER PER-JOB WATCHDOG, BECAUSE INSTRUMENTATION IS WHY THIS RUN IS SLOW.
#
# run-report.js defaults to 300000ms, and that is the right number for the
# PLAIN suite: it is far above the slowest real job and it catches one that has
# genuinely hung. This run is the same jobs under V8 coverage collection on
# whatever CI gives us — two cores on a GitHub runner — where every one of them
# takes several times longer for a reason that is not a hang.
#
# `sts_userinfo_protected` is the job that made this necessary and it is worth
# naming. It asks the service for a signed UserInfo response for EVERY
# algorithm the metadata advertises, and two of those are SLH-DSA: about two
# seconds for the SHA-2 parameter set and twelve for the SHAKE one, of
# straight-line CPU, per signature. The worker pool moved that cost off the
# service's event loop — which is what stopped it failing OTHER jobs — but it
# did not make it smaller, and it cannot: that is the algorithm. Instrumented,
# on two cores, the job went past 300000ms and was killed, and a job that is
# killed asserts nothing.
#
# The caller's own --timeout wins, so a run that wants the short watchdog back
# can still ask for it.
# ---------------------------------------------------------------------------
case " ${ARGS[*]-} ${STS_COVERAGE_EXTRA_ARGS-} " in
  *--timeout=*) ;;
  *) ARGS+=("--timeout=${STS_COVERAGE_JOB_TIMEOUT_MS:-900000}") ;;
esac
# AND A JOB'S OWN LONGER LEASH, TRIPLED (2026-09-27): acvp_pqc (600s) and
# sts_pki_distribution_points (900s) were both killed at 900s in CI's
# coverage job, the flat watchdog above being no longer than their own.
case " ${ARGS[*]-} ${STS_COVERAGE_EXTRA_ARGS-} " in
  *--timeout-scale=*) ;;
  *) ARGS+=("--timeout-scale=${STS_COVERAGE_JOB_TIMEOUT_SCALE:-3}") ;;
esac

# ---------------------------------------------------------------------------
# THE BULK LOADS AT FIFTY PEOPLE (2026-10-02, rcbj). Coverage asks whether a
# line ran, and the fiftieth create runs the same lines as the five
# thousandth. This run used the library's sizes (5000 people, 50 groups,
# 5000 memberships per door, tests/protocol/bulk_load.js) because it reads
# nothing of tests/tools/modes.sh, and instrumented on CI's two cores the
# /admin-api door took over twelve minutes and lost a connection
# (sts_directory_bulk_load_api, run 36967212793). Five groups of ten, because
# bulk_load.js puts each person in exactly one group. The STS_COVERAGE_BULK_*
# variables still choose other sizes.
# ---------------------------------------------------------------------------
BULK_USERS="${STS_COVERAGE_BULK_USERS:-50}"
BULK_GROUPS="${STS_COVERAGE_BULK_GROUPS:-5}"
BULK_MEMBERS_PER_GROUP="${STS_COVERAGE_BULK_MEMBERS_PER_GROUP:-10}"
export BULK_USERS BULK_GROUPS BULK_MEMBERS_PER_GROUP

# The check is against "off" and not against an empty string, because the
# default is "on" now: an unset PROTOCOL is no longer how somebody says they
# want half a report.
if [ "${PROTOCOL}" = "off" ] && [ "${RENDER_ONLY}" = "0" ];
then
  echo "Collecting coverage from the in-process suite only, because"
  echo "--no-protocol was passed. The sixteen protocol families are NOT"
  echo "reached by this run, so every number below is about ten files' worth"
  echo "of module contracts and not about this service."
  echo ""
fi

# ---------------------------------------------------------------------------
# THE RUN. Both branches drive the SAME command — run-report.js with
# COVERAGE=true and no --service-url — and differ only in where it runs.
#
# The runner collects into ${COVERAGE_DIR}/raw and renders when the last job is
# done. The render has to happen after the throwaway service has EXITED, since
# that is when V8 writes what it collected, so it is not a separate step here
# and cannot be one in the container either.
# ---------------------------------------------------------------------------
# --render-only (#3022) swaps the command and nothing else: the renderer's
# default inputs are <out>/raw/unit and <out>/raw/protocol, which is where
# the two halves' raw data was put back by the job that called this.
if [ "${WHERE}" = "host" ];
then
  if [ "${RENDER_ONLY}" = "1" ];
  then
    node tests/tools/coverage-report.js "--out=${COVERAGE_DIR}"
  else
    node tests/tools/run-report.js ${ARGS[@]+"${ARGS[@]}"}
  fi
  RC=$?
else
  # The compose file substitutes these; they are named on the command line
  # rather than exported for the reason tests/tools/compose.sh's header gives.
  # STS_TEST_ARGS is EMPTY on purpose: this run passes its arguments to
  # run-report.js directly below, and a leftover value in somebody's shell
  # would otherwise be spliced in front of them by the image's entrypoint —
  # which this run does not use anyway, but the variable is substituted before
  # anything decides that.
  # THE NETWORK'S SUBNET, CHOSEN FREE (2026-09-27), as ./run-tests.sh
  # chooses its own: the compose file's default is 172.30.0.0/24, and another
  # stack on this machine holding it made `docker compose run` fail with
  # "Pool overlaps" before the runner started. freeSubnet() is
  # tests/tools/compose.sh's; the runner pins no address, so the subnet is all
  # that is named.
  subnet="${STS_NETWORK_SUBNET:-$(freeSubnet 172.30)}"
  if [ -z "${subnet}" ];
  then
    echo "No free /24 in 172.30.0.0/16 for the coverage run's network;" >&2
    echo "STS_NETWORK_SUBNET names one explicitly." >&2
    exit 1
  fi
  COMPOSE_ENV=(
    "COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT}"
    "STS_NETWORK_SUBNET=${subnet}"
    "STS_TESTS_CONTAINER_NAME=iya-sts-coverage-runner"
    "STS_CONTAINER_NAME=sts-coverage-unused"
    "STS_RESTART=no"
    "CONFIG_FILE=${STS_TEST_CONFIG_FILE}"
    "STS_TEST_ARGS="
  )

  if [ "${BUILD}" = "1" ];
  then
    echo "Building the tests image from this working tree..."
    # The corpora and every base image are PRIVATE on ghcr.io (#253, and the
    # image mirror since 2026-09-27); a missing login is said in a sentence.
    if ! tests/tools/corpora-preflight.sh;
    then
      exit 1
    fi
    # The Maven drivers' deps image (#2264), and the apt and npm stages'
    # images (2026-12-09, #2854), as ./run-tests.sh takes them.
    mavenDepsEnv
    dependencyImagesEnv
    if ! docker_compose -f "${COMPOSE_FILE}" build tests;
    then
      echo "The tests image would not build; nothing was measured." >&2
      exit 1
    fi
  else
    echo "--no-build: using the tests image as it already is, which may be"
    echo "older than this working tree — and a coverage report of code that is"
    echo "not the code in front of you is worse than none."
  fi

  # -----------------------------------------------------------------------
  # WHY `run --no-deps` AND NOT `up`.
  #
  # --no-deps leaves the `sts` service alone: this run measures a service it
  # starts ITSELF, in this container, because V8 writes coverage from inside
  # the process being measured and a container spoken to over HTTP is a
  # process this run did not start. Starting it as well would cost an image
  # build and a healthcheck to produce a service nothing in this run talks to.
  #
  # STS_TEST_SERVICE_URL is emptied for exactly that reason — the compose file
  # AND the image both set it to https://sts:8081, and run-report.js reads it as
  # the environment fallback for --service-url. Left alone, this run would
  # drive a container that --no-deps never started, and the protocol half of
  # the report would come out empty: "the protocols are untested" rather than
  # "this run could not look". It is the same trap the host branch avoids with
  # `unset` above, arriving by a different route.
  #
  # The volume is named here rather than in the compose file so that an
  # ordinary ./run-tests.sh run — which shares that file — never mounts
  # a coverage directory it does not write.
  # -----------------------------------------------------------------------
  # STS_LOG_LEVEL IS ADDED ONLY WHEN IT HAS A VALUE, and `-e NAME=` is not a
  # harmless way to say "unset": it sets the variable to the EMPTY STRING in
  # the container, bunyan throws `unknown level name: ""` while the service is
  # still loading its modules, and the run reports a service that would not
  # start rather than a log level. That is the one case this script leaves it
  # unset — a CONFIG_FILE named with no level beside it, where the file
  # decides.
  RUN_ENV=(
    -e COVERAGE=true
    -e COVERAGE_DIR=/usr/src/sts/coverage
    # Which skips are expected here: tests/protocol/EXPECTED_SKIPS.js (#3423).
    -e STS_TEST_RUN_KIND=coverage
    # EMPTY ON PURPOSE, and the opposite of the case above: run-report.js reads
    # this as `process.env.STS_TEST_SERVICE_URL || ''`, so empty is how this
    # run says "start your own service" over the compose file's and the image's
    # own https://sts:8081.
    -e STS_TEST_SERVICE_URL=
    # AND THE REMOTE PEP'S URL, EMPTY FOR THE SAME REASON AND FOUND THE SAME
    # WAY — a coverage run that had been red for something else, so nothing
    # had ever reached this far.
    #
    # `docker-compose-run-tests.yml` gives the `tests` service a DEFAULT
    # `XACML_PEP_URL=http://xacml-pep:9090`, which is right for
    # ./run-tests.sh: that launcher brings the PEP up beside the
    # service and the job attaches to it. **This run uses `--no-deps` and
    # starts no such container**, so the variable names a host that does not
    # exist — and `sts_xacml_remote_pep.js` reads a non-empty XACML_PEP_URL as
    # "a launcher provided one", attaches to it, and waits out its timeout
    # against nothing.
    #
    # Emptied, that job takes its OTHER path: build an image and start a PEP
    # of its own. There is no docker socket in this container — deliberately,
    # see that compose file — so `haveDocker()` says no and the runner reports
    # the job SKIPPED with the reason, which is the documented outcome for a
    # run that cannot start one. A skip is honest here; a timeout against a
    # container nobody started is not.
    -e XACML_PEP_URL=
    # AND THE MAIL CATCHER'S, THE FOURTH OF THE SAME KIND (2026-09-28): the
    # compose file defaults `MAILPIT_API_URL=http://mailpit:8025` for
    # ./run-tests.sh, which starts that container; `--no-deps` starts none,
    # so sts_mail, sts_email_factor and sts_email_verification fetched a host
    # that does not exist and failed with `fetch failed` in every coverage
    # run. Emptied, each takes the path it already has for a stack with no
    # catcher: the sections that read a delivered message are SKIPPED and
    # say so, and the rest still run.
    -e MAILPIT_API_URL=
    # AND THE TEST PEER'S, THE FIFTH (#586): the compose file defaults
    # `STS_TEST_PEER_URL=http://test-peer:9600` for a hand run beside the
    # container, and `--no-deps` starts none. Emptied, run-report.js starts
    # a peer of its own beside the service it starts (startTestPeer()): a
    # child of the runner on a loopback port, its CA certificate in this
    # run's directory where the service reads it — so the jobs that need a
    # peer RUN here rather than being skipped.
    -e STS_TEST_PEER_URL=
    # AND THE CLIENT LAB'S, THE SIXTH (#2056): the compose file defaults
    # `CLIENT_LAB_URL=http://client-lab:9610`, and `--no-deps` starts none.
    # Emptied, the jobs that carry `clientLab: true` are reported SKIPPED
    # with the reason: the lab is a container of real clients and virtual
    # cards, not something the runner can start as a child.
    -e CLIENT_LAB_URL=
    # AND THE DIRECTORY'S SOCKET, WHICH IS THE THIRD OF EXACTLY THE SAME KIND
    # AND WAS FOUND THE SAME WAY — two red jobs in a run that had never got
    # this far before.
    #
    # `tests/Dockerfile` bakes `ENV STS_LDAP_URL=ldap://sts:389` for the
    # compose stack, where the runner shares a network with the service. **This
    # run has no `sts` host**: the service is a child process of the runner,
    # inside this container, on a block of nine ports the runner chose. So both
    # bulk-load LDAP jobs failed with `getaddrinfo ENOTFOUND sts` — correctly,
    # and naming a variable that looked deliberately set.
    #
    # run-report.js reads this as `process.env.STS_LDAP_URL || <the throwaway
    # service's own port>`, so EMPTY is how this run says "you started the
    # directory, you know where it is". The `||` cannot tell an image default
    # from a launcher's answer, and that is the whole reason this line has to
    # exist rather than being inferred.
    -e STS_LDAP_URL=
    # AND THE GNAP PUSH HOST, THE FOURTH OF THE SAME KIND (2026-09-12): the
    # compose file names `tests`, the runner's name on the compose stack's
    # bridge. Here the service is a child of this container, so `localhost`
    # — the job's own default — is where it has to dial.
    -e GNAP_PUSH_HOST=
    # AND THE DIRECTORY SHARED WITH THE SERVICE (#171), the fifth: the compose
    # file names a volume mounted into `sts` and this container, which this
    # run has no `sts` for. The service is a child of this container, so one
    # temp directory is both sides' view — a job writes the run-time CA's
    # certificate there and names the same path in a `…CaFile` setting.
    -e OUTBOUND_TEST_CA_DIR=/tmp/sts-test-ca
    -e OUTBOUND_TEST_CA_FILE=/tmp/sts-test-ca/outbound-test-ca.crt
    # AND THE ATTRIBUTE SOURCES' DATABASES (#94, #356): the compose file
    # names the stack's postgres and mariadb, which this run does not start;
    # empty, the job skips. `-` in the compose default is what makes empty
    # win over the dial string.
    -e STS_TEST_ATTRIBUTE_DB_URL=
    -e STS_TEST_ATTRIBUTE_MYSQL_URL=
    # And the persistence job's (moved from the parent project, 2026-10-23),
    # for the same reason: no postgres here, so it skips.
    -e STS_TEST_PERSISTENCE_DB_URL=
    -e STS_TEST_PERSISTENCE_DB_CA=
    # THE MEMORY MODE'S KEYS (2026-09-27): the throwaway service is a
    # development process with no key-encryption key, and `keys.source` left
    # at `auto` follows the AMBIENT realm's mode — so in a product-mode realm a
    # job creates, keystore.persists() said yes and the seal found no key:
    # sts_credential_signals' EAB key was refused "could not be sealed". The
    # `memory` mode sets this for the same service (tests/tools/modes.sh).
    -e STS_KEYS_SOURCE=generated
    # THE UID OF PID 1 (2026-10-12): sts_spiffe_broker attests "pid 1, the
    # service" and selects it by uid, 10001 by default — the service image's
    # `sts` since #254. Here the service is a child of THIS container, which
    # runs as root, so pid 1 is root's and the job's default named a uid it
    # does not have: "the referenced pid 1 is not entitled to an SVID" in the
    # 2026-10-11 coverage run.
    -e STS_SPIFFE_BROKER_PID_UID=0
    # The bulk loads' sizes, set above; the compose file's own are 5000.
    -e "BULK_USERS=${BULK_USERS}"
    -e "BULK_GROUPS=${BULK_GROUPS}"
    -e "BULK_MEMBERS_PER_GROUP=${BULK_MEMBERS_PER_GROUP}"
    -e "STS_TEST_CONFIG_FILE=${STS_TEST_CONFIG_FILE}"
    -e "LOG_LEVEL=${LOG_LEVEL:-info}"
  )
  if [ -n "${STS_LOG_LEVEL:-}" ];
  then
    RUN_ENV+=(-e "STS_LOG_LEVEL=${STS_LOG_LEVEL}")
  fi
  # TLS ON THE SERVICE THIS RUN STARTS FOR ITSELF, forwarded ONLY when the
  # operator asked for something. tests/tools/service.js defaults it to `true`
  # exactly as every appconfig file and both compose files do, so an ordinary
  # coverage run needs nothing here; `-e STS_HTTPS=` would set it to the EMPTY
  # STRING, which is neither `true` nor an absent variable and would quietly
  # produce a plain-HTTP service under a report that says nothing about it.
  if [ -n "${STS_HTTPS:-}" ];
  then
    RUN_ENV+=(-e "STS_HTTPS=${STS_HTTPS}")
  fi

  RUN_CMD=(node tests/tools/run-report.js ${ARGS[@]+"${ARGS[@]}"})
  if [ "${RENDER_ONLY}" = "1" ];
  then
    RUN_CMD=(node tests/tools/coverage-report.js
             --out=/usr/src/sts/coverage)
  fi
  docker_compose -f "${COMPOSE_FILE}" run --rm --no-deps \
    -v "$(hostPath "${COVERAGE_DIR}"):/usr/src/sts/coverage" \
    "${RUN_ENV[@]}" \
    tests "${RUN_CMD[@]}"
  RC=$?

  # -----------------------------------------------------------------------
  # HAND THE OUTPUT BACK, AND DO IT WITH DOCKER RATHER THAN WITH sudo.
  #
  # The container runs as root, so everything it wrote through the two bind
  # mounts is root-owned on this machine. That is not a tidiness problem: the
  # NEXT HOST RUN of this script dies in run-report.js clearing
  # coverage/raw/protocol with `EACCES: permission denied, rmdir` — a message
  # about a path, from a run that has nothing to do with the container run that
  # caused it days earlier. This was found by doing exactly that.
  #
  # A second throwaway container does the chown, because it is already root
  # inside and this script is not: `sudo` here would prompt in the middle of
  # something somebody walked away from, and passwordless sudo is not
  # something to require for a coverage run. It costs about a second.
  #
  # || true, and the notice below, because a machine where this fails must say
  # what to do rather than fail a run whose tests passed.
  # -----------------------------------------------------------------------
  # THE SAME -v AS THE RUN ABOVE, and leaving it off is the mistake this
  # comment exists to prevent: without the mount, `chown` cheerfully succeeds
  # against the image's OWN empty /usr/src/sts/coverage and the host directory
  # stays root-owned, with nothing said.
  #
  # NOT ON WINDOWS (#512): Docker Desktop writes the host's files as the
  # Windows user whatever the container ran as, so there is nothing to hand
  # back, and Cygwin's uid is no user the image has.
  if [ "${HOST_WINDOWS}" != "1" ];
  then
    docker_compose -f "${COMPOSE_FILE}" run --rm --no-deps \
      -v "$(hostPath "${COVERAGE_DIR}"):/usr/src/sts/coverage" \
      --entrypoint chown tests -R "$(id -u):$(id -g)" \
      /usr/src/sts/coverage /usr/src/sts/tests/report > /dev/null 2>&1 || true
  fi

  # The network `run` created, and nothing else — this project has its own
  # name, so `down` here can never reach the stack ./run-tests.sh or a
  # `docker compose up` in this directory is holding.
  docker_compose -f "${COMPOSE_FILE}" down --remove-orphans > /dev/null 2>&1 || true

  if [ "${HOST_WINDOWS}" != "1" ] &&
     [ -n "$(find "${COVERAGE_DIR}" -user root -print -quit 2>/dev/null)" ];
  then
    echo ""
    echo "Some of ./coverage is still owned by root — the chown-back container"
    echo "did not run. To read or delete it as yourself:"
    echo "    sudo chown -R \"$(id -u):$(id -g)\" coverage tests/report"
  fi
fi

echo ""
if [ -f "${COVERAGE_DIR}/index.html" ];
then
  echo "Coverage:  ${COVERAGE_DIR}/index.html"
  echo "LCOV:      ${COVERAGE_DIR}/lcov.info"
  echo "Raw V8:    ${COVERAGE_DIR}/raw/"
  if [ -f "${COVERAGE_DIR}/summary.json" ];
  then
    node -e '
      const s = require(process.argv[1]);
      console.log("           " + s.linesPct + "% of lines in the " + s.files +
                  " files loaded, " + s.functionsPct + "% of functions; " +
                  s.neverLoaded + " file(s) loaded by nothing.");
    ' "$(hostPath "${COVERAGE_DIR}/summary.json")"
  fi
  if [ "${OPEN}" = "1" ];
  then
    # Best effort: a headless machine has no opener, and failing to open the
    # report must not change the exit code of the run it describes.
    (hostOpen "${COVERAGE_DIR}/index.html" > /dev/null 2>&1 &) || true
  fi
else
  echo "No coverage report was written; see the run output above."
fi
echo "Report:    ${CURRENT_DIR}/tests/report/latest/report.html"

# Propagate the suite result: a coverage run that passed is still a test run
# that passed, and a failing one must not go green because the picture rendered.
if [ "${RENDER_ONLY}" = "1" ];
then
  if [ "${RC}" -ne 0 ];
  then
    echo "The render FAILED (exit ${RC}); no job was run."
  else
    echo "Rendered; no job was run."
  fi
elif [ "${RC}" -ne 0 ];
then
  echo "Test suite FAILED (exit ${RC})."
else
  echo "Test suite passed."
fi
exit ${RC}
