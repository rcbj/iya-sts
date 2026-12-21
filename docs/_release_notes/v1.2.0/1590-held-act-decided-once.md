---
title: A held administrator act is decided once
kind: fixed
issue: 1590
pr: 2809
backport: "none — two-person approval (#2166) is not in 1.1.x"
---
With two-person approval (`admin.dualControl`) on a service of several nodes,
or of one node with several workers, two administrators deciding one held act
at the same moment could both be told it worked. An act could then run twice,
or run although its requester had been told it was withdrawn or refused.

Now the first decision stands everywhere. Whoever decides second is answered
`409` with how the act was decided (`STS-ADMIN-0978`), or `STS-ADMIN-0983`
while that decision is not yet readable at their node. If the decision cannot
be recorded, it is refused with `503` (`STS-ADMIN-0984`) and nothing runs.

If an approved act fails, it is undone and the request is listed as
`failed` with that reason (`STS-ADMIN-0988`, `STS-ADMIN-0986`). If the
service stops while the act runs, the reason says the outcome is not known
(`STS-ADMIN-0985`). Either way it cannot be approved again. Ask for the act
again, after checking whether a stopped act made its change.

An act still running after two minutes is not undone. The approval answers
`202` (`STS-ADMIN-0987`), and the request stays approved until the act ends
and records how it ended.
