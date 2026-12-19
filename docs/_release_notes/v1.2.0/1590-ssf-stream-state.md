---
title: A federation partner's rotated or deleted Shared Signals stream stays so on every node
kind: security
issue: 1590
pr: 2879
backport: "1.1.x"
---

On several nodes over one store, a federation partner's Shared Signals
stream state was written whole by every stream act, push and poll. A node
that had not yet heard of a push secret replaced, or of a stream deleted,
at another node could write its older copy back. The old push secret was
then accepted again, and a deleted stream's events acted on.

Each write now changes only the fields it set, stamped, and two nodes'
copies are merged field by field, the later change standing. A forgotten
relationship leaves a marker for a day, which a late write cannot bring back.
During a rolling upgrade, a node still on an older build reads that marker
as a relationship with no stream, and a change it makes may not stand until
every node runs this build.
