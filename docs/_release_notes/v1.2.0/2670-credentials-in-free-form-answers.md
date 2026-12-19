---
title: "A credential inside a relayed value is not sent"
kind: security
issue: 2670
pr: 2676
backport: "none — a new defensive check; no answer of 1.1.0 is known to leak"
---

The management, account, sign-in and report APIs hold every answer to its
model, and a value whose shape is a partner's or another specification's
(a JWK Set, a partner's metadata, an audit row's detail) is free-form there.
Such a value is now read for credentials: a member named `password`,
`client_secret`, `private_key` or `refresh_token`, in any spelling, holding
a string that is not a mask, and a JWK's private members (`d`, `p`, `q`,
`dp`, `dq`, `qi`, `oth`, AKP's `priv`, and `k` of an `oct` key) in an object that has
`kty`. By default such an answer is not sent: the caller gets `500`, and the
log records `STS-API-0149` with the operation, the place and the member's
name, never its value. A free-form value nested more than 64 levels deep or
holding more than 250000 members and elements is sent and logged as
`STS-API-0150`.

**Upgrading.** Nothing to run. To send such answers and only log them, set
`security.freeFormCredentials` to `log`. See [the management
API](management-api.md#every-answer-matches-the-document).
