---
title: "the compose file's remote PEP verifies the service, and the debugger follows the mode"
kind: behaviour-change
issue: 2403
---
`docker-compose.yml`'s remote PEP no longer turns off verification of this
service's certificate: `PEP_TLS_INSECURE` is `false` unless
`XACML_PEP_TLS_INSECURE` says otherwise, and the anchor is read from
`/certs/service-ca.pem`, the file `register-remote-pep.js --ca` writes
(`XACML_PEP_TLS_CA` names another). Both compose files now leave the embedded
debugger at `auto`, which is off in product mode, the files' default mode;
set `STS_DEBUGGER_ENABLED=on` to keep it. See
[Docker Compose](docker-compose.md).
