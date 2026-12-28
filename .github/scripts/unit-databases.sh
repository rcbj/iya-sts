#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: .github/scripts/unit-databases.sh
#
# ---------------------------------------------------------------------------
# THE IN-PROCESS FILES THAT NEED A DATABASE, AGAINST REAL ONES (rcbj,
# 2026-12-28). tests.yml's `unit-databases` job.
#
#   .github/scripts/unit-databases.sh up     start PostgreSQL and MariaDB
#   .github/scripts/unit-databases.sh run    run the files, then check them
#   .github/scripts/unit-databases.sh down   keep their logs, remove them
#
# The `unit` job runs every tests/*.js file with no database, so each file
# that reads STS_TEST_POSTGRES_URL or STS_TEST_MARIADB_URL skips the
# sections that need one, and nothing ran them on a pull request. This
# starts the SAME two servers the compose stack runs — the `postgres`,
# `mariadb-tls` and `mariadb` services of docker-compose-run-tests.yml,
# their images, settings, TLS and users, nothing restated here — and runs
# those files in the tests image on their network with both variables set.
#
# THE ONE DIFFERENCE IS max_prepared_transactions, set with ALTER SYSTEM and
# a restart: the compose stack's PostgreSQL prepares none (the default, 0),
# and a file that asks whether a prepared transaction holds a change-log
# gap open skips that question on such a server. The service itself never
# prepares a transaction, so the stack has no reason to allow it.
#
# EVERY KEY IS MADE HERE, at run time, by the services' own scripts
# (postgres/generate-tls.sh, openbao/generate-tls.js): nothing is committed
# and no secret is read. The files verify both servers — chain and host
# name — against the certificates those scripts publish without their keys.
#
# THE FILES ARE FOUND, NOT LISTED: every tests/*.js that names either
# variable. `run` FAILS when one of them did not pass, or when one reported
# a section skipped for want of a database (`[skip] … — STS_TEST_…_URL names
# no database`, summary.json's sectionsSkipped): a file that skips instead
# of running is the thing this job exists to catch. Other skipped sections
# are listed and do not fail it.
# ---------------------------------------------------------------------------
set -euo pipefail

IMAGE_REGISTRY="${IMAGE_REGISTRY:-ghcr.io/rcbj/iya-sts}"
IMAGE_TAG="${IMAGE_TAG:?IMAGE_TAG must be set}"
PROJECT="${STS_UNIT_DATABASES_PROJECT:-sts-unit-databases}"
REPORT_DIR="tests/report/unit-databases"
COMPOSE=(docker compose -p "${PROJECT}" -f docker-compose-run-tests.yml)
PREPARED_TRANSACTIONS=64

ACTION="${1:?usage: unit-databases.sh up|run|down}"

# The in-process files that name a database variable, by job name.
databaseFiles()
{
  echo "Entering databaseFiles()." >&2
  grep -lE 'STS_TEST_(POSTGRES|MARIADB)_URL' tests/*.js |
    sed -e 's#^tests/##' -e 's#\.js$##' | sort
  echo "Leaving databaseFiles()." >&2
}

waitForPostgres()
{
  echo "Entering waitForPostgres()."
  local _
  for _ in $(seq 1 60);
  do
    if "${COMPOSE[@]}" exec -T postgres pg_isready -q -U sts -d sts;
    then
      echo "Leaving waitForPostgres()."
      return 0
    fi
    sleep 2
  done
  echo "::error::PostgreSQL did not accept connections after its restart."
  echo "Leaving waitForPostgres(). Timed out."
  return 1
}

startDatabases()
{
  echo "Entering startDatabases()."
  # --no-build: the images are the `build` job's (mariadb-tls runs the
  # service image) or the mirror's.
  "${COMPOSE[@]}" up -d --no-build --wait --wait-timeout 300 \
    postgres mariadb
  "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U sts -d sts \
    -c "ALTER SYSTEM SET max_prepared_transactions = ${PREPARED_TRANSACTIONS}"
  # The cluster lives in the container's writable layer, so a restart keeps
  # it, and generate-tls.sh keeps the key pair it already made.
  "${COMPOSE[@]}" restart postgres
  waitForPostgres
  local prepared
  prepared="$("${COMPOSE[@]}" exec -T postgres psql -tA -U sts -d sts \
    -c 'SHOW max_prepared_transactions')"
  if [ "${prepared}" != "${PREPARED_TRANSACTIONS}" ];
  then
    echo "::error::max_prepared_transactions is ${prepared}, not" \
      "${PREPARED_TRANSACTIONS}."
    echo "Leaving startDatabases(). Not prepared."
    return 1
  fi
  "${COMPOSE[@]}" ps
  echo "Leaving startDatabases()."
}

runFiles()
{
  echo "Entering runFiles()."
  local files
  files="$(databaseFiles | paste -sd, -)"
  if [ -z "${files}" ];
  then
    echo "::error::no tests/*.js file names STS_TEST_POSTGRES_URL or" \
      "STS_TEST_MARIADB_URL."
    echo "Leaving runFiles(). Nothing to run."
    return 1
  fi
  echo "The files: ${files}"
  mkdir -p tests/report
  local status=0
  # The two certificates, never their keys, as the compose `tests` service
  # mounts them. NODE_EXTRA_CA_CERTS is the bundle of both, for a file that
  # hands a URL with sslmode=verify-full straight to the driver; the _CA
  # variables are for the files that read a CA themselves.
  #
  # NODE_PATH: the service declares mysql2 an OPTIONAL PEER and does not
  # install it (tests/package.json says why), so Knex, at the package root,
  # cannot find it, and every MariaDB section threw STS-STORE-0028 on the
  # first run. The service image is given it on NODE_PATH from
  # STS_CLOUD_SDKS; the tests image has it in tests/node_modules, which is
  # put on NODE_PATH the same way.
  docker run --rm --shm-size=2g \
    --network "${PROJECT}_default" \
    -v "${PROJECT}_sts-db-ca:/run/secrets/database-ca:ro" \
    -v "${PROJECT}_sts-mariadb-ca:/run/secrets/mariadb-ca:ro" \
    -e STS_TEST_SERVICE_URL= -e STS_LDAP_URL= \
    -e STS_TEST_444 -e STS_TEST_RUN_KIND=unit \
    -e "STS_TEST_POSTGRES_URL=postgres://sts:sts@postgres:5432/sts?sslmode=verify-full" \
    -e STS_TEST_POSTGRES_CA=/run/secrets/database-ca/postgres.crt \
    -e "STS_TEST_MARIADB_URL=mariadb://root:sts@mariadb:3306/sts" \
    -e STS_TEST_MARIADB_CA=/run/secrets/mariadb-ca/server.crt \
    -e NODE_EXTRA_CA_CERTS=/tmp/database-cas.pem \
    -v "${PWD}/tests/report:/usr/src/sts/tests/report" \
    "${IMAGE_REGISTRY}/iya-sts-tests:${IMAGE_TAG}" \
    sh -c 'cat /run/secrets/database-ca/postgres.crt \
             /run/secrets/mariadb-ca/server.crt > /tmp/database-cas.pem &&
           export NODE_PATH="/usr/src/sts/tests/node_modules${NODE_PATH:+:${NODE_PATH}}" &&
           exec node tests/tools/run-report.js --no-protocol \
             --unit-concurrency=4 --timeout=1200000 \
             --only="$0" --report-dir=tests/report/unit-databases' \
    "${files}" || status=$?
  # The container wrote the report as root through the bind mount.
  sudo chown -R "$(id -u):$(id -g)" tests/report || true
  checkReport || status=1
  echo "Leaving runFiles(). status=${status}"
  return "${status}"
}

checkReport()
{
  echo "Entering checkReport()."
  local summary="${REPORT_DIR}/latest/summary.json"
  if [ ! -s "${summary}" ];
  then
    echo "::error::the run wrote no ${summary}."
    echo "Leaving checkReport(). No summary."
    return 1
  fi
  local bad=0 name status skips line
  {
    echo "### The database files"
    echo
    echo "| file | status | assertions | seconds | sections skipped |"
    echo "|---|---|---|---|---|"
  } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  while read -r name;
  do
    status="$(jq -r --arg n "${name}" \
      '[.jobs[] | select(.name == $n) | .status][0] // "absent"' \
      "${summary}")"
    skips="$(jq -r --arg n "${name}" \
      '[.jobs[] | select(.name == $n) | .sectionsSkipped[]] | join("; ")' \
      "${summary}")"
    jq -r --arg n "${name}" --arg s "${skips:-—}" \
      '.jobs[] | select(.name == $n) |
       "| \(.name) | \(.status) | \(.assertions) | \(.ms / 1000 | floor) | \($s) |"' \
      "${summary}" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
    if [ "${status}" != "passed" ];
    then
      echo "::error::${name}: ${status}, not passed."
      bad=1
    fi
    while IFS= read -r line;
    do
      if grep -qE 'STS_TEST_(POSTGRES|MARIADB)_URL|names? no database' \
           <<< "${line}";
      then
        echo "::error::${name} skipped for want of a database: ${line}"
        bad=1
      elif [ -n "${line}" ];
      then
        echo "::notice::${name} skipped a section: ${line}"
      fi
    done < <(jq -r --arg n "${name}" \
      '.jobs[] | select(.name == $n) | .sectionsSkipped[]' "${summary}")
  done < <(databaseFiles)
  echo "Leaving checkReport(). bad=${bad}"
  return "${bad}"
}

stopDatabases()
{
  echo "Entering stopDatabases()."
  mkdir -p tests/report
  "${COMPOSE[@]}" logs --no-color --timestamps postgres mariadb-tls mariadb \
    > tests/report/unit-databases-servers.log 2>&1 || true
  "${COMPOSE[@]}" down --volumes --remove-orphans || true
  echo "Leaving stopDatabases()."
}

case "${ACTION}" in
  up)   startDatabases ;;
  run)  runFiles ;;
  down) stopDatabases ;;
  *)    echo "unit-databases.sh: no action \"${ACTION}\" (up, run or down)." >&2
        exit 2 ;;
esac
