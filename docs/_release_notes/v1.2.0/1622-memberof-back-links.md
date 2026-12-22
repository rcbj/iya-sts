---
title: "A memberOf an entry carries for itself grants nothing"
kind: security
issue: 1622
pr: 2963
backport: "1.1.x"
---

**A `memberOf` value on a person's own entry no longer grants anything.**
Until now one naming a group that did not list the person counted as
membership: it could give a console role, and with
`groups.claimFromMemberOf` on it was put into the groups claim. In
development mode a person could write it over LDAP to their own entry.
Membership is now what the group lists, and nothing else.

The directory keeps `memberOf` itself now, with the new `stsMemberOfRole`
(the DN of each role that names the entry), in step with every membership
change, whichever door made it, and an LDAP client can no longer write
either (`STS-LDAP-0076`). A new scheduler job, `ldap.back-link-repair`, sets
every link to what the groups and roles say once a day.

**After upgrading**, the job's first run in a realm from 1.1 drops every
`memberOf` value no group backs, never promoting one, and records each in
the audit log (`directory.memberof-dropped`: the entry and the group).
Check those records, and add back through the group any membership that was
real. The `groups.claimFromMemberOf` setting and the
`appGroupsClaimFromMemberOf` application attribute are retired and ignored
(a configuration naming either still starts, `STS-REG-0381`), and
`/admin/groups` no longer has a Claimed column. See [LDAP](ldap.md#groups).
