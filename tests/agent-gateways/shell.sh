#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# Run in the busybox image: puts its shell, one static program and a link for
# each of its commands, in the directory of a gateway whose own image has no
# shell to run wait.sh with. The image stays as its project ships it.
set -eu
mkdir -p /gateway/bin
cp /bin/busybox /gateway/bin/busybox
/gateway/bin/busybox --install -s /gateway/bin
chmod 0755 /gateway/bin /gateway/bin/busybox
