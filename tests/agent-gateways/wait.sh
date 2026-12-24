#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# Starts a gateway once a job has written its configuration: the job makes
# the realm, the client and every secret, writes them beside this file, and
# writes `ready` last. `environment` is shell assignments; GATEWAY_CONFIG in it
# is where the image looks for `config.json`. The arguments are the image's own
# command.
#
# ANOTHER JOB WRITES ANOTHER `ready`, and the gateway starts again for it with
# nothing left of the last one: every process is ended and what GATEWAY_STATE
# names is emptied. It is done here and not by a restart of the container,
# because the runner ends the stack when a container stops.
set -u
generation()
{
  cat /gateway/ready 2>/dev/null || true
}
stop()
{
  kill -s TERM -- -1 2>/dev/null
  exit 0
}
# One configuration's gateway. A product that ends by itself is started again
# with what it has: one of them starts its own database and does not always
# wait for it.
start()
{
  trap - TERM INT
  set -ea
  . /gateway/environment
  set +a
  for state in ${GATEWAY_STATE:-}
  do
    rm -rf "${state:?}"/* "${state:?}"/.[!.]*
  done
  if [ -n "${GATEWAY_CONFIG:-}" ]
  then
    cp /gateway/config.json "${GATEWAY_CONFIG}"
  fi
  set +e
  while :
  do
    "$@"
    echo "wait.sh: the gateway ended ($?); starting it again" >&2
    sleep 2
  done
}
trap stop TERM INT
while :
do
  until [ -f /gateway/ready ]
  do
    sleep 1
  done
  now="$(generation)"
  start "$@" &
  while [ "$(generation)" = "${now}" ]
  do
    sleep 1
  done
  echo "wait.sh: another configuration is ready; starting again" >&2
  kill -s KILL -- -1 2>/dev/null
  wait
done
