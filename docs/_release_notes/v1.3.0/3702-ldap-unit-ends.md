---
title: "Every way an LDAP operation finishes ends its unit of work"
kind: security
issue: 3702
backport: "1.2.x"
---

An LDAP operation is one unit of work, and every way it can finish ends that
unit, in the main process and in a request worker alike: a result, a refusal,
a throw and a rejected promise. A refusal is decided by its result code in
both places: `operationsError`, `busy`, `unavailable` and `other` roll back
what the operation wrote, and any other code keeps it. In a request worker, a
refusal is now answered once the commit is done, as a result is, so while the
store is unavailable it may be answered `unavailable` instead of with its own
code. Nothing needs to be configured.
