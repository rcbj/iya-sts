---
title: "More of the console finds what a field names"
kind: added
issue: 3028
---

More fields of the console now have its search: type a part of the name, and
choose from the results.

* The settings `delegation.protectedGroups` (groups), `delegation.actorRole`
  (roles), and `xacml.accessPolicy`, `xacml.issuancePolicy`,
  `xacml.riskResponsePolicy` and `xacml.signalResponsePolicy` (the realm's
  policies).
* The person whose values the claims pages show.
* The account of a RISC event, and the subject of an event sent on a stream.
* In a policy, the owner of a resource and an agent's owner, sponsor, delegator
  and principal. A person who is compared by subject is found by name, and the
  name stands beside the stored subject.

A value can still be typed. The reason for a stream's status, and the two
reasons a CAEP or RISC event carries, are chosen from a list; *Other* takes a
text.
