#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# TEMPORARY (#3028), with ci-3028.yml: one service in memory, and one share of
# the agent protocol jobs. ci-3028-jobs.sh <share> <shares>
set -uo pipefail
SHARD=$1 OF=$2 N=job-3028; mkdir -p job-logs
JOBS=$(cd tests/protocol && cat ../../.github/scripts/ci-3028-more.txt | sort -u | awk -v s="$SHARD" -v n="$OF" 'NF && NR%n==s')
[ -n "$JOBS" ] || { echo "no jobs"; exit 2; }
SEC=$(head -c 24 /dev/urandom | base64 | tr -dc a-zA-Z0-9); echo "::add-mask::$SEC"
V=agw-files; docker volume create $V >/dev/null
docker run --rm -v $V:/g "$IMAGE" sh -c 'chown 0:65532 /g; chmod 2770 /g; printf "{}\n" > /g/config.yaml; chown 0:65532 /g/config.yaml; chmod 0660 /g/config.yaml'
docker build -q -t companion:ci companion >/dev/null
docker run -d --name $N --hostname sts -v $V:/run/agent-gateways/agentgateway -e PKI_DISTRIBUTION_BASE_URL=http://sts:8082 -e STS_TRANSACTIONS_ENFORCE=warn -e CONFIG_FILE=./env/test.js -e ADMIN_API_CLIENT_SECRET=$SEC -e STS_ADMIN_API_CLIENT_SECRET=$SEC -e STS_PUBLIC_BASE_URL=https://localhost:8081 "$IMAGE" node server.js >/dev/null
docker run -d --name comp --network container:$N -e COMPANION_STS_URL=https://localhost:8081 -e COMPANION_PUBLIC_URL=http://localhost:9700 -e COMPANION_KRB5_SERVICE_PORT=off -e COMPANION_AGENT_ORIGINS=http://localhost:3000,http://localhost:3001,http://localhost:4000,http://localhost:9800 companion:ci >/dev/null
docker run -d --name agw --network container:$N -v $V:/gateway -e SSL_CERT_FILE=/gateway/ca.pem -e RUST_LOG=info cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695 -f /gateway/config.yaml >/dev/null
cat > in.sh <<'I'
export STS_COMPANION_URL=http://localhost:9700 E2E_GATEWAYS=agentgateway AGENT_GATEWAYS_DIR=/run/agent-gateways AGENT_GATEWAY_AGENTGATEWAY_URL=http://localhost:3000
export NODE_TLS_REJECT_UNAUTHORIZED=0 B=https://localhost:8081
mkdir -p /tmp/logs; cd /usr/src/sts
for i in $(seq 90); do node -e "require('https').get('$B/admin-api/openapi.json',{rejectUnauthorized:false},r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))" 2>/dev/null && break; [ $i = 90 ] && { echo "service did not start"; exit 9; }; sleep 1; done
prep() {
node -e 'const t=require("tls"),u=new URL(process.env.B);const c=t.connect({host:u.hostname,port:u.port||443,servername:u.hostname,rejectUnauthorized:false},()=>{let p=c.getPeerCertificate(true),o="",seen={};while(p&&p.raw&&!seen[p.fingerprint256]){seen[p.fingerprint256]=1;o+="-----BEGIN CERTIFICATE-----\n"+p.raw.toString("base64").replace(/(.{64})/g,"$1\n").trim()+"\n-----END CERTIFICATE-----\n";p=p.issuerCertificate;}require("fs").writeFileSync("/tmp/ca.pem",o);c.end();});'
export STS_SPKI_PIN=$(node -e 'const c=require("crypto"),x=new c.X509Certificate(require("fs").readFileSync("/tmp/ca.pem"));console.log(c.createHash("sha256").update(x.publicKey.export({type:"spki",format:"der"})).digest("base64"))')
export STS_ADMIN_API_TOKEN=$(cd /usr/src/sts; NODE_OPTIONS= node tests/tools/admin-api-token.js $B 2>/tmp/tok.err)
[ -n "$STS_ADMIN_API_TOKEN" ] || { echo "no admin token"; cat /tmp/tok.err; exit 8; }
}
export NODE_EXTRA_CA_CERTS=/tmp/ca.pem
export STS_LDAP_URL=ldap://localhost:389 WSTRUST_STS_URL=$B/sts OID4VCI_ISSUER_URL=$B STS_TEST_SERVICE_URL=$B MOCK_STS_DIR=/usr/src/sts NODE_PATH=/usr/src/sts/node_modules:/usr/src/sts/tests/node_modules
prep
export NODE_OPTIONS="--require /usr/src/sts/tests/tools/attach-admin-token.js"
export CONFIG_FILE=./env/local.js; cd tests/protocol
one() { b=$(date +%s); timeout 1500 node $1 > /tmp/logs/$1.log 2>&1; rc=$?; echo "== $1 exit=$rc $(($(date +%s)-b))s"; [ $rc = 42 ] && { echo "   $1 SKIPPED itself: it needs the companion or another container"; case " $NAMED " in *" ${1%.js} "*) echo "   NOT TESTED: $1 was named by hand, so its skip fails the run"; echo "$1 (skipped itself)" >> /tmp/logs/FAILED;; esac; return; }; [ $rc = 0 ] || { tail -12 /tmp/logs/$1.log | cut -c1-900; echo $1 >> /tmp/logs/FAILED; }; }
# These two change what every other job stands on (the tokens, the root):
# each runs alone, after the rest.
last=() rest=(); for j in "$@"; do case "$j" in admin_api) one "$j"; prep;; sts_admin_api_operations|sts_agent_svid.js|sts_agent_wstrust.js) last+=("$j");; *) rest+=("$j");; esac; done
export -f one; [ ${#rest[@]} = 0 ] || printf '%s\n' "${rest[@]}" | xargs -P 1 -I{} bash -c 'one {}'
for j in $(printf '%s\n' "${last[@]}" | grep . | sort -r); do prep; one "$j"; done
[ ! -s /tmp/logs/FAILED ]
I
docker cp -q in.sh $N:/tmp/in.sh
NAMED=$(sed "s/[.]js$//" .github/scripts/ci-3028-more.txt | tr "\n" " ")
docker exec -e NAMED="$NAMED" $N bash /tmp/in.sh $JOBS; RC=$?
docker cp -q $N:/tmp/logs/. job-logs/ || true
for x in $N comp agw; do docker logs $x > job-logs/$x.log 2>&1; done; tail -40 job-logs/agw.log | cut -c1-600
[ $RC = 0 ] || { echo "--- failed:"; cat job-logs/FAILED 2>/dev/null || tail -30 job-logs/$N.log | cut -c1-400; }
exit $RC
