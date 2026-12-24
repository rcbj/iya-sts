---
title: "What one cell answers another includes what it has just stored"
kind: security
issue: TICKET
backport: "1.2.x, 1.1.x"
---

In a service deployed as cells, some questions one cell asks another were
answered from the copy held by the process that received them. That copy could
be a moment behind what another process or node of the same cell had stored.
The process now reads what its cell has stored first, for two seconds at most.
If it cannot, it gives no answer (`STS-CELL-0229`). This covers whether a
person may still be issued tokens, where a GNAP grant or token is held and its
hand-over, which cell holds a SAML session, and the removal of a pushed
authorization request.

Where a person's home cell does not answer, a refresh or a token exchange is now
refused with 503 `temporarily_unavailable`, not `invalid_grant`, so a client
keeps its refresh token and tries again.
