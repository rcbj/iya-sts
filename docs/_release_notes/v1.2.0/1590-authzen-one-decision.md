---
title: An AuthZEN access request is decided once, on every node
kind: security
issue: 1590
pr: 2869
backport: "1.1.x"
---

On several nodes over one store, an AuthZEN access request approved at one
node and denied at another was answered OK at both, and whichever node's
write reached the store last decided it. An approver told their denial had
worked could find the request approved, and a revocation could be undone by
a callback's write-back of the copy before it.

Each approval, denial or cancellation now takes the request's one decision
claim on the cluster first, and a second is refused (`STS-AUTHZEN-0089`; a
claim store that cannot be asked decides nothing, `STS-AUTHZEN-0161`). Two
nodes' copies of a request are merged: a finished request beats a pending
one, the decision made under the claim stands, and a revocation is final.
An approval counts only while its request is approved. A PEP's cancellation
of a bulk request takes each item's claim. A person deleted from the
directory at one node revokes an approval decided for them at another, and
a callback delivered for one outcome is never taken for another's.
