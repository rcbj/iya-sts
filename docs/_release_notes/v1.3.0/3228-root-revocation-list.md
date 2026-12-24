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

**The first start after the upgrade puts the revocations an earlier release
kept elsewhere on the Root's list**, where they were kept for the default realm
or the process branch: each with its own date and reason, an audit row, and
`STS-PKI-0339` in the log. The certificates they name are revoked for every
relying party that checks from then on, so look at that line after upgrading.
Those kept for another realm are only named, as `STS-PKI-0338`: revoke each one
again on **Certificate authority** if it should be revoked.
