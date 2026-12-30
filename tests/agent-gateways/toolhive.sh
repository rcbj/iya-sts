#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ToolHive's image is one program: one configuration, one port. This starts it
# once for each of the two tool servers, as wait.sh's command.
set -u
/ko-app/vmcp serve --config /gateway/docs.yaml --host 0.0.0.0 --port 4483 &
/ko-app/vmcp serve --config /gateway/calendar.yaml --host 0.0.0.0 \
  --port 4484 &
wait
