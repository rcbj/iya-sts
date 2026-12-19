---
title: "The directory keeps memberOf and stsMemberOfRole on every member"
kind: behaviour-change
issue: 1622
pr: 2963
---

Every entry now carries `memberOf`, the DN of each group that lists it, and
the new `stsMemberOfRole`, the DN of each role that names it. The directory
keeps both in step with every membership change, whichever door made it, and
an LDAP client can no longer write either (`STS-LDAP-0076`). A new scheduler
job, `ldap.back-link-repair`, sets every link to what the groups and roles
say once a day. Its first run in a realm upgraded from 1.1 adds each person
to every group their own `memberOf` named, so the same people keep the same
access. See [LDAP](ldap.md#groups).
