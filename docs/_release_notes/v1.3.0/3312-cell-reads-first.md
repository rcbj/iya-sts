---
title: "What one cell answers another includes what it has just stored"
kind: security
issue: 3312
pr: 3317
backport: "1.2.x, 1.1.x"
---

In a service deployed as cells, some questions one cell asks another were
answered from the copy held by the process that received them. That copy could
be a moment behind what another process or node of the same cell had stored.
The process now reads what its cell has stored first, for two seconds at most.
If it cannot, it gives no answer (`STS-CELL-0229`), and what is sent as a
delivery is tried again. This covers a person's state, attributes and sign-out,
federation links and partner sign-outs, directory binds, GNAP grants, SAML
queries, pushed authorization requests, ACME accounts, published DID documents
and the outbound SCIM client.

When a person's home cell tells another cell to end what it holds for them, that
cell now reports success only once everything is ended and stored. Otherwise it
is told again.

**A changed answer.** Where a person's home cell does not answer, a refresh or a
token exchange at another cell is refused with 503 `temporarily_unavailable`. It
was 400 `invalid_grant`, which made clients discard a refresh token that was
still good. A client that treats 503 as final should try again instead.
