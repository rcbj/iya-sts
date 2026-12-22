---
title: "The compose file's remote PEP verifies the service, and the debugger follows the mode"
kind: behaviour-change
issue: 2403
pr: 2409
---
`docker-compose.yml`'s remote PEP no longer turns off verification of this
service's certificate (rcbj's decision, 2026-12-01): `PEP_TLS_INSECURE` is
`false` unless `XACML_PEP_TLS_INSECURE` says otherwise, and the anchor is read
from `/certs/service-ca.pem`, the file `register-remote-pep.js --ca` writes
(`XACML_PEP_TLS_CA` names another). Both compose files now leave the embedded
debugger at `auto`, which is off in product mode, the files' default mode;
set `STS_DEBUGGER_ENABLED=on` to keep it. See
[Docker Compose](docker-compose.md).

**Upgrading.** A 1.1.0 stack running the `xacml` profile has no
`service-ca.pem` unless `register-remote-pep.js` was run with `--ca`, and its
PEP then cannot reach the service. Before `docker compose up`, do one of:

* put the service Root where the PEP reads it, from the plain-HTTP
  revocation listener on port 8082:
  `curl -fsS http://localhost:8082/pki/ca/service/root.cer | openssl x509 -inform DER -out "${XACML_PEP_CERT_DIR:-./xacml-pep/certs}/service-ca.pem"`
  (or run `register-remote-pep.js` again with `--ca`);
* or set `XACML_PEP_TLS_INSECURE=true` in `.env` to keep the old,
  unverified behaviour.

A stack that keeps the debugger sets `STS_DEBUGGER_ENABLED=on` in `.env`.
