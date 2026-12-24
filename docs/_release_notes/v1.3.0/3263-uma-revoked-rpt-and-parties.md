---
title: "UMA: a revoked RPT is not upgraded, and only an ID Token names a party"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A client could present a requesting party token it had revoked, and the
`uma-ticket` grant upgraded it into a new one. The grant now refuses it. A
pushed `claim_token` signed by the realm has to be an ID Token: a logout token
was accepted too. A realm policy that permits everybody no longer answers a
request that names nobody with an error 500.

Changes to one owner's sharing, resources and waiting requests are now made one
at a time across nodes, so one no longer overwrites another and the limits per
owner hold. A change that cannot wait any longer is refused and can be tried
again.
