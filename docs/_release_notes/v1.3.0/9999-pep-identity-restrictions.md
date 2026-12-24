---
title: "Conditional access's limits apply to the token a remote PEP is given"
kind: security
issue: 9999
backport: "1.2.x"
---
A `restrict-token` policy did not shorten the access token, or narrow the
scopes, that `POST /xacml/pep/identity` issues for an application behind a
remote PEP's proxy. It does now, as at every other endpoint that issues one.
