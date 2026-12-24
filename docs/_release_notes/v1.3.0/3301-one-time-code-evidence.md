---
title: "A one-time code counts as a hardware token's only for the token's holder"
kind: security
issue: 3301
pr: PRNUM
backport: "1.2.x"
---

A code from an imported OATH token can earn the sign-in the `hwk` method. The
token register is asked whose token it is, as it is for a certificate. The
sign-in itself is unchanged.
