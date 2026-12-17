---
title: A held administrator act is decided once
kind: fixed
issue: 1590
---
With two-person approval (`admin.dualControl`) on a service of several nodes,
or of one node with several workers, two administrators deciding one held act
at the same moment could both be told it worked. An act could then run twice,
or run although its requester had been told it was withdrawn or refused.

Now the first decision stands everywhere. Whoever decides second is answered
`409` with how the act was decided (`STS-ADMIN-0978`), or `STS-ADMIN-0983`
while that decision is not yet readable at their node. If the decision cannot
be recorded, it is refused with `503` (`STS-ADMIN-0984`) and nothing runs.

If an approved act fails, or the service stops while it runs, the request is
listed as `failed` with the reason (`STS-ADMIN-0985`, `STS-ADMIN-0986`), and
it cannot be approved again. Ask for the act again, after checking whether a
stopped act made its change.
