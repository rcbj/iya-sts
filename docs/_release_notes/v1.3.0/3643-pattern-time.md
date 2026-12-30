---
title: "A regular expression runs for a bounded time"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
A match against a regular expression in a policy, a federation relationship, a
SPIFFE setting or an access type's schema is stopped after a quarter of a
second, and the slow matches of one decision after a second together. A stopped
match in a policy is Indeterminate, which product mode refuses on; elsewhere the
value does not match. Each pattern stopped is named in the log once
(`STS-CORE-0196`). No pattern accepted before is refused, and an ordinary one is
matched as it was.
