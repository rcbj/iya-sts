#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# THE GATEWAYS' DIRECTORIES (#3028, section 19; #3257), made before any gateway
# starts. Each is a volume of its own: the gateway mounts only its own, and
# only to read. The runner writes there, as root, and a file takes the
# directory's group, which is the group the gateway's image runs as.
#
# agentgateway watches its configuration file and has no shell to wait in, so
# it starts on an empty one and reads the real one when its job writes it.
# So does the second one, which asks by external authorization.
# The others wait for a file named `ready` (wait.sh). ToolHive's image has no
# shell to wait in: shell.sh puts one in its directory.
set -eu
own()
{
  chown "0:$2" "/gateways/$1"
  chmod 2750 "/gateways/$1"
}
own agentgateway 65532
own contextforge 10001
own toolhive 65532
own envoy 101
own agentgatewaygrpc 65532
own litellm 0
cp "$(dirname "$0")/wait.sh" /gateways/contextforge/
cp "$(dirname "$0")/wait.sh" /gateways/envoy/
cp "$(dirname "$0")/wait.sh" /gateways/litellm/
for file in wait.sh toolhive.sh shell.sh
do
  cp "$(dirname "$0")/${file}" /gateways/toolhive/
  chmod 0750 "/gateways/toolhive/${file}"
done
for name in agentgateway agentgatewaygrpc
do
  printf '{}\n' > "/gateways/${name}/config.yaml"
  chmod 0640 "/gateways/${name}/config.yaml"
done
chmod 0750 /gateways/contextforge/wait.sh /gateways/envoy/wait.sh \
  /gateways/litellm/wait.sh
