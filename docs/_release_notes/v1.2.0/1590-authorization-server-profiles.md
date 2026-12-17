---
title: A named authorization server keeps every change made to it on several nodes
kind: fixed
issue: 1590
---
Where several nodes share one database, two administrators changing one named
authorization server at the same moment could both be told it was changed and
only one change was kept. A member lost that way could be a security profile
such as `fapi`. A change made while another node deleted the server could also
bring it back without its other settings. Now both changes are kept, and a
deleted one stays deleted. If a change cannot be made in turn it is refused,
with `409` or `503`.

A client that still asks for a deleted authorization server no longer makes it
appear again on the **Authorization servers** page. Its URLs answer as before.

**After upgrading a service of several nodes**, check that each named
authorization server still has the members you set, `fapi` first
(`GET /admin-api/authorization-servers`).
