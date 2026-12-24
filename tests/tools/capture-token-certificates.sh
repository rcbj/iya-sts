#!/bin/bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# THE X.509 HALF OF docs/v1.2.x/token-samples.md (#3229): each certificate,
# the CRL and the OCSP response of one throwaway service, as OpenSSL's text
# and as files, with their sizes in sizes.json for token-samples-page.js.
#
#   tests/tools/capture-token-certificates.sh root.pem out ML-DSA-65
#
# The authorities' algorithm is fixed when they are built, so each family is
# a container started with it: nothing for the classical one,
# STS_PKI_ALTERNATIVE_KEY_ALGORITHM=ml-dsa-65 for the hybrid one and
# STS_PKI_KEY_ALGORITHM=ml-dsa-65 for the post-quantum one. It needs
# OpenSSL 3.5, which the tests image has. The addresses are STS_SAMPLE_BASE,
# STS_SAMPLE_REVOCATION and STS_SAMPLE_SPIFFE.
set -euo pipefail

root="$1"
out="$2"
alg="$3"
here="$(cd "$(dirname "$0")" && pwd)"
base="${STS_SAMPLE_BASE:-https://127.0.0.1:38081}"
revocation="${STS_SAMPLE_REVOCATION:-http://127.0.0.1:38082}"
spiffe="${STS_SAMPLE_SPIFFE:-127.0.0.1:38092}"

# It signs in and enrolls certificates, so a loopback service only: asked
# before anything is sent or written.
for address in "$base" "$revocation" "$spiffe"; do
  host="${address#*://}"
  case "${host%%/*}" in
    127.0.0.1:*|localhost:*|\[::1\]:*) ;;
    *)
      echo "capture-token-certificates.sh: $address is not loopback" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch() {
  curl -sSf --cacert "$root" "$@"
}

fetch "$revocation/pki/ca/service/root.cer" |
  openssl x509 -inform DER -out "$out/root.pem"
fetch "$revocation/pki/ca/default/jose.cer" |
  openssl x509 -inform DER -out "$out/jose-ca.pem"
token="$(fetch "$base/oauth2/token" -d grant_type=password -d client_id=demo \
  -d username=alice -d password=x -d scope=openid |
  node -p 'JSON.parse(require("fs").readFileSync(0)).access_token')"
chain="$(node -p 'JSON.parse(Buffer.from(process.argv[1].split(".")[0],
  "base64url")).x5u' "$token")"
fetch "$chain" | openssl x509 -out "$out/jose-leaf.pem"
openssl s_client -connect "${base#https://}" </dev/null 2>/dev/null |
  openssl x509 -out "$out/tls.pem"

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$work/key.pem" -subj /CN=alice -outform DER 2>/dev/null |
  base64 -w0 > "$work/csr"
fetch -u alice:x -X POST "$base/.well-known/est/simpleenroll" \
  -H 'content-type: application/pkcs10' \
  -H 'content-transfer-encoding: base64' --data-binary "@$work/csr" |
  base64 -d | openssl pkcs7 -inform DER -print_certs |
  openssl x509 -out "$out/est.pem"

node "$here/capture-token-enrollments.js" "$base" "$spiffe" "$out" "$alg"
openssl x509 -inform DER -in "$out/svid.der" -out "$out/svid.pem"

fetch "$revocation/pki/crl/default/jose.crl" -o "$out/crl.der"
openssl crl -inform DER -in "$out/crl.der" -noout -text \
  -nameopt oneline > "$out/crl.txt"
openssl ocsp -issuer "$out/jose-ca.pem" -cert "$out/jose-leaf.pem" \
  -url "$revocation/pki/ocsp/default/jose" -noverify -resp_text \
  -respout "$out/ocsp.der" > "$out/ocsp.txt" 2>&1

for name in root jose-leaf tls est acme scep svid; do
  openssl x509 -in "$out/$name.pem" -outform DER -out "$out/$name.der"
  openssl x509 -in "$out/$name.pem" -noout -text -nameopt oneline \
    > "$out/$name.txt"
done

node -e '
const fs = require("fs");
const out = process.argv[1];
const sizes = {};
for (const name of ["root", "jose-leaf", "tls", "est", "acme", "scep", "svid",
                    "crl", "ocsp"]) {
  const text = fs.readFileSync(out + "/" + name + ".txt", "latin1");
  const both = name !== "ocsp" &&
    text.includes("X509v3 Alternative Signature Algorithm");
  sizes[name] = { bytes: fs.statSync(out + "/" + name + ".der").size,
    algorithm: /Signature Algorithm: (\S+)/.exec(text)[1] +
               (both ? " and ML-DSA-65" : "") };
}
fs.writeFileSync(out + "/sizes.json", JSON.stringify(sizes, null, 2));
console.log(JSON.stringify(sizes));
' "$out"
