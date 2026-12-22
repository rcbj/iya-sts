---
title: An attribute source's scheduled refresh keeps its place on several nodes
kind: fixed
issue: 1590
pr: 2902
---

A scheduled refresh of an attribute source kept its place in the list of
people on the source's status row. A lookup refused by the source in any
request at any node also wrote that row, whole, from its own copy, which
could put the refresh's place back. The refresh then read the same people
again, or its pass never ended. The place is now a row of its own that only
the scheduled refresh writes.
