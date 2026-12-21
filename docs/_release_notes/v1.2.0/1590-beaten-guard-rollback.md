---
title: "A rolled-back operation leaves the value that beat its own"
kind: security
issue: 1590
pr: 2782
backport: "none — the rollback of units of work (#1590) is new in 1.2.0"
---

A password hash upgraded at sign-in and a rotated Kerberos service key are
written only if no other node has replaced them first. Where another node
had, and the operation was rolled back while its save was still at the
database, the value from before both was written over the other node's: a
password an administrator had just reset returned to the old one, or a
service key another node had just rotated was replaced by the old key.

The other node's value now stands, whenever the operation is rolled back.
