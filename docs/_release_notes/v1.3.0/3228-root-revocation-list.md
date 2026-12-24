---
title: "A revocation on the Root's list is recorded on that list wherever it is asked for"
kind: security
issue: 3228
pr: 3252
backport: "1.2.x, 1.1.x"
---

A revocation, or the release of a hold, with `ca` = `root` is now recorded on
the Root CA's own list whichever realm it is asked for in or names, so the
Root's published CRL and its OCSP responder carry it. Both are a service
administrator's acts.

**After upgrading, look for `STS-PKI-0338` in the log at start.** It names the
revocations an earlier release kept elsewhere. They are not published by
themselves: revoke each one again on **Certificate authority** if it should be
revoked. The console's own Revoke control was not affected.
