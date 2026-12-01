---
title: "The remote PEP holds the newest policy revision and reports it"
kind: changed
issue: 2360
---

The remote XACML PEP container now uses the policy revisions the service
assigns (#2352). It never installs a policy set whose revision is lower than
the one it holds, or that would take one of its policies back to an older
revision, and keeps enforcing the set it has; a set at the same revision
under a new sync token is installed as before. A 304's `Policy-Revision`
raises the revision it holds and never lowers it. Every heartbeat carries
`policyRevision`, so the service counts the PEP current only while it holds
the repository's revision as well as its sync token. `GET /` shows
`holding.revision` and `holding.olderSetsRefused`, and every decision shows
`decidedBy.policyRevision`. A `503 temporarily_unavailable` while the service
numbers a change keeps the set held and is asked again shortly, without
counting as a failed pull. Against a service that sends no revisions, the PEP
works by its sync token alone, as before. See
[The remote Policy Enforcement Point](remote-pep.md#revisions-knowing-you-hold-the-newest-policy).
