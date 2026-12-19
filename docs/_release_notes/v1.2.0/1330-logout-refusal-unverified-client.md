---
title: "A refused sign-out hint is not shown as the application"
kind: fixed
issue: 1330
pr: 2428
---

The sign-out refusal page no longer labels the audience of an
`id_token_hint` whose signature did not verify as **Application
(client_id)**. That row is the request's own `client_id`. A client id
read only from a hint this service refused, and whose signature did not
verify, is a separate diagnostics row that says it is unverified. The
OpenID Foundation's `oidcc-rp-initiated-logout-bad-id-token-hint`
screenshot is unchanged until a later submission.
