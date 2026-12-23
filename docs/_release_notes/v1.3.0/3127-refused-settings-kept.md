---
title: "A stored setting this version refuses is no longer deleted"
kind: fixed
issue: 3127
pr: 3141
backport: "1.2.x, 1.1.x"
---

A stored setting that this version does not know, or whose value it does not
accept, is reported at the start (`STS-CORE-0008`) and left in the store. The
next change of any other setting deleted it, so an installation that went back
a version and forward again lost it. It now stays, for the service and for each
trust realm, on PostgreSQL, MariaDB and LDIF files, until it is set to a valid
value, cleared, or removed by a reset of all settings.
