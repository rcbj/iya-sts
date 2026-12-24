---
title: "A Kerberos ticket is refused before its start time"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A Kerberos ticket whose start time is ahead by more than `krb5.clockSkew`, or
that carries the INVALID flag, is refused wherever one is presented: at the
sign-in, at the KDC, as FAST armor and in a user-to-user request.
