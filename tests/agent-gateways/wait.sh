#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# Starts a gateway once its job has written its configuration: the job makes
# the realm, the client and every secret, writes them beside this file, and
# writes `ready` last. `environment` is shell assignments; GATEWAY_CONFIG in it
# is where the image looks for `config.json`. The arguments are the image's own
# command.
set -eu
until [ -f /gateway/ready ]
do
  sleep 1
done
set -a
. /gateway/environment
set +a
if [ -n "${GATEWAY_CONFIG:-}" ]
then
  cp /gateway/config.json "${GATEWAY_CONFIG}"
fi
exec "$@"
