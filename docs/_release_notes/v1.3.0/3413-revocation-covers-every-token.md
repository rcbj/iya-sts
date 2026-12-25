---
title: "A revocation covers every token"
kind: security
issue: 3413
pr: 3331
backport: "1.2.x, 1.1.x"
---

A revocation covers every token of a grant or session, however many there
are. A store that holds many rows not yet written stays fast.
