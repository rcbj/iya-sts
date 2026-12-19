---
title: "SCIM servers and SCIM clients, in one video"
kind: added
issue: 2976
pr: 2977
---

A new page, [SCIM servers and SCIM clients, in one video](scim-video.md),
shows both ends of SCIM 2.0 on the admin console in product mode: one
realm's outbound SCIM client pushes two people, a group and a custom
attribute to another realm's `/scim/v2`; the group membership and the
custom attribute arrive, once the target defines the attribute; the
client keeps the realm's administrators and role groups out, and the target
refuses SCIM writes to its own by default. The client works with any SCIM
2.0 service provider, and `/scim/v2` with any SCIM client.
