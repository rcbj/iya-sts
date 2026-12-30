---
title: "An operation barred by name is barred however its scope is written"
kind: security
issue: 0
backport: "none — develop only, unreleased"
---

An operation on the realm's `agents.neverOperations`, or on an agent's own
`forbiddenOperations`, is refused whether a delegation, a token or a question
writes it by its bare name or as the whole identifier of the permission an
application declares for it (`https://api.example/shred` for `shred`). The
identifier is compared as an address is, so a scheme or host in another case,
or a trailing `/`, is refused as well.

This holds at every door: when a token is issued, renewed or approved, when
a person would be asked to approve it, and at every use of a token already
issued, at introspection, AuthZEN and external authorization: a token that
carries such a scope is no longer good for it.

**Upgrading.** Nothing to run.
