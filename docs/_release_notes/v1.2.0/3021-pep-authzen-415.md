---
title: "The remote PEP's AuthZEN document declares its 415 answer"
kind: fixed
issue: 3021
pr: 3030
---

The remote PEP answers `415` (STS-AUTHZEN-0117) to a `POST` to
`/access/v1/evaluation` or `/access/v1/evaluations` that carries no
`Content-Type: application/json`, after the caller is admitted. Its OpenAPI
document, `xacml-pep/openapi/pep-authzen.json`, mentioned that status only in
an operation's prose. Both operations now declare the `415` response with the
`Error` schema. The PEP answers exactly as before.
