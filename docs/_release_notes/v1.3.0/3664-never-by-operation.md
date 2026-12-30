---
title: "An operation on a never list is barred however its scope is written"
kind: security
issue: 3664
backport: "none — develop only, unreleased"
---

An operation on the realm's `agents.neverOperations`, or on an agent's own
`forbiddenOperations`, is refused whether a delegation, a token or a question
writes it by its bare name or as the whole identifier of the permission an
application declares for it (`https://api.example/shred` for `shred`). The
identifier is compared as an address is: a scheme or host in another case, a
default port, a trailing dot on the host, a trailing `/`, a query, a
fragment, user information or `//` in the path do not change it.

An entry written as a permission's whole identifier names that one API's
permission. It refuses that permission however it is written, its bare name
asked for at that API's audience, at its permission base or at a resource
beneath either included, and leaves a permission of the same name at another
API alone. An entry written as a bare name refuses that operation at every
API.

This holds at every door: when a token is issued, renewed or approved, when
a person would be asked to approve it, and at every use of a token already
issued, at introspection, AuthZEN and external authorization: a token that
carries such a scope is not good for it. Where the declared permissions
cannot be read, the question is refused.

**Upgrading.** Nothing to run.
