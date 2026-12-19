---
title: "A rolled-back operation no longer undoes another node's change"
kind: security
issue: 1590
pr: 2780
backport: "none — the rollback of units of work (#1590) is new in 1.2.0"
---

In a cluster, or with several request workers, an operation that failed after
its changes had been written put each entry back as it was before the
operation. A change another node had made to the same entry in the meantime
was lost, even in attributes the operation had not touched. In the worst
case a password an administrator had just reset returned to the old one: a
sign-in had upgraded the old password's stored hash, and then failed.

A rollback now undoes only what its own operation changed. Where another
node has replaced the same value since, that newer value stays.
