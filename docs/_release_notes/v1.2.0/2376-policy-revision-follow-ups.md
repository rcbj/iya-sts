---
title: "Policy revisions hold under sign-in load and outages"
kind: changed
issue: 2376
pr: 2378
---

A policy pull that finds nothing changed costs no work, even under a heavy
sign-in load: the directory writes a sign-in makes no longer invalidate the
policy revision cache. While the service's database cannot be reached, a pull
still answers when no policy change is waiting. When another node is
still assigning a change its revision, a pull waits at most three seconds and
then answers `503` with `Retry-After`, rather than holding every pull for up
to thirty-five seconds; concurrent pulls share the one wait. Revisions survive
a restart only on a database store, as
[The remote Policy Enforcement Point](remote-pep.md#revisions-knowing-you-hold-the-newest-policy)
now says.
