---
title: "A slow OpenID Federation peer no longer holds up the realm's register"
kind: fixed
issue: 9999
backport: "1.2.x"
---
An administrator's `resolve` wrote to the realm's federation register before
it asked the other entities, so while a peer was slow every other change of
that register waited, and could be answered 503. It writes after they have
answered now.
