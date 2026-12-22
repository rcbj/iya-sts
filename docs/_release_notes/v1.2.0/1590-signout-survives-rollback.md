---
title: "A rolled-back operation no longer brings back a session signed out at another node"
kind: security
issue: 1590
pr: 2786
backport: "none — the rollback of units of work (#1590) is new in 1.2.0"
---

In a cluster, or with several request workers, a session could be signed out
at one node while an operation that had changed it was still open at another.
If that operation then failed, its node put the session back as it had been
and honoured it until its next save to the database was refused. That is
normally a few milliseconds, and longer while the database is slow to take
changes. The database itself, and every other node, kept the session
signed out.

A rollback now leaves such a session signed out. The same holds for a
single-use value, such as an authorization code, that another node spent in
the meantime.
