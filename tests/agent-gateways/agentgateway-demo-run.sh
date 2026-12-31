#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# THE DEMONSTRATION'S DRIVER, INSIDE ITS CONTAINER (#3028). Started by
# agentgateway-demo.sh, or contextforge-demo.sh, in a container of the
# service's own image that shares the service's network namespace, so
# `https://localhost:<port>` is the same address here, in the service and in
# the person's browser.
#
# It does what the protocol suite's runner does before a job (the trust of the
# service's chain, its key pin, an /admin-api token) and then hands over to
# the driver (agentgateway_demo.js or contextforge_demo.js), which builds the
# world and keeps the assistant's page up. Node reads NODE_EXTRA_CA_CERTS only when it starts, which is why this is
# a script of its own and not the first lines of the driver.
set -eu
B="${DEMO_BASE_URL:?DEMO_BASE_URL names the service}"
cd /usr/src/sts
U="${B#https://}"
HOSTPORT="${U%%/*}"
# The chain the service presents, as the anchors every later request trusts.
# Its certificate is made by the service itself, so nothing else could vouch
# for it: the chain is read off the handshake, and the service is then asked
# over TLS VERIFIED against it, so a chain that changed while it started is
# read again. Up when /admin-api answers anything but a server error.
i=0
while :; do
  if openssl s_client -connect "$HOSTPORT" -servername localhost -showcerts \
       </dev/null 2>/dev/null | awk '/-----BEGIN CERTIFICATE-----/,
       /-----END CERTIFICATE-----/' > /tmp/ca.pem && [ -s /tmp/ca.pem ] &&
     NODE_EXTRA_CA_CERTS=/tmp/ca.pem node -e "
       require('https').get('$B/admin-api/openapi.json', (r) =>
         process.exit(r.statusCode < 500 ? 0 : 1))
         .on('error', () => process.exit(1))" 2>/dev/null
  then
    break
  fi
  i=$((i + 1))
  if [ "$i" -ge 300 ]; then
    echo "the service did not start" > /state/failed
    exit 9
  fi
  sleep 1
done
export NODE_EXTRA_CA_CERTS=/tmp/ca.pem
STS_SPKI_PIN=$(node -e '
const c = require("crypto");
const x = new c.X509Certificate(require("fs").readFileSync("/tmp/ca.pem"));
console.log(c.createHash("sha256").update(x.publicKey.export({ type: "spki",
  format: "der" })).digest("base64"));')
export STS_SPKI_PIN
export STS_LDAP_URL=ldap://localhost:389 WSTRUST_STS_URL="$B/sts" \
  OID4VCI_ISSUER_URL="$B" STS_TEST_SERVICE_URL="$B" MOCK_STS_DIR=/usr/src/sts \
  NODE_PATH=/usr/src/sts/node_modules:/usr/src/sts/tests/node_modules
STS_ADMIN_API_TOKEN=$(node tests/tools/admin-api-token.js "$B" \
  2>/tmp/token.err) || true
if [ -z "$STS_ADMIN_API_TOKEN" ]; then
  { echo "no /admin-api access could be minted"; cat /tmp/token.err; } \
    > /state/failed
  exit 8
fi
export STS_ADMIN_API_TOKEN
export NODE_OPTIONS="--require /usr/src/sts/tests/tools/attach-admin-token.js"
export CONFIG_FILE=./env/local.js
cd tests/protocol
# The driver: agentgateway's unless the script that started this names
# another (contextforge-demo.sh names contextforge_demo.js).
exec node "${DEMO_DRIVER:-/usr/src/sts/tests/agent-gateways/agentgateway_demo.js}"
