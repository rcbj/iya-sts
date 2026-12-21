---
title: "XACML policies carry a server-assigned revision"
kind: added
issue: 2352
pr: 2359
---

Every change to a realm's XACML policy repository — an add, an edit, an
enable or disable, a deletion, a change of root — is given a revision, a
whole number the service assigns from a counter every process and node
shares, so it never goes backwards and is never reused, across a restart or
a failover. Each policy records the revision of its last change, and
`ou=policies` the repository's; policies stored before this are numbered the
first time the repository is read. `GET /xacml/pep/policies` adds `revision`
on each policy and at the top, in every scope, and a `Policy-Revision`
header on the 200 and the 304; the sync token, `ETag`, `?since=` and 304 are
unchanged. `GET /xacml/policies`, the console's Policies tab and
`/admin-api/xacml/policies` and `/admin-api/xacml/peps` show them too. A
remote PEP may report the revision it holds on its heartbeat as
`policyRevision`; one that does is current only when it holds the
repository's revision as well as its sync token, and one that does not is
current by its token alone, as before. A PEP must never install a set whose
revision is lower than the one it holds. See
[The remote Policy Enforcement Point](remote-pep.md#revisions-knowing-you-hold-the-newest-policy).
