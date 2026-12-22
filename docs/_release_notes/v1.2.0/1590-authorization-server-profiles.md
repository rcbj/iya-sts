---
title: A named authorization server keeps every change made to it on several nodes
kind: fixed
issue: 1590
pr: 2844
---
Where several nodes share one database, two administrators changing one named
authorization server at the same moment could both be told it was changed and
only one change was kept. A member lost that way could be a security profile
such as `fapi`. A change made while another node deleted the server could also
bring it back without its other settings. Now both changes are kept, and a
deleted one stays deleted while clients still ask for it and for a day after
the deletion; a day after the last request for the name, a client's next
request can create it again, with the defaults. If a change cannot be made in
turn it is refused, with `409` or `503`.

A client that still asks for a deleted authorization server no longer makes it
appear again on the **Authorization servers** page. Its URLs answer as before.

**Finish upgrading every node before changing or deleting a named
authorization server.** While some nodes run the older version, a change
made at one of them can still be lost, and a server deleted at one of them
can come back.

**After upgrading a service of several nodes**, check that each named
authorization server still has the members you set, `fapi` first
(`GET /admin-api/authorization-servers`).
