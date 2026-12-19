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
say once a day.

**A `memberOf` a person's entry carries no longer grants anything.** Until
now one naming a group that did not list the person back counted as
membership — for a console role too. Membership is what the group lists,
and nothing else. The job's first run in a realm upgraded
from 1.1 drops every `memberOf` value no group backs and records each in the
audit log (`directory.memberof-dropped`: the entry and the group), so an
administrator can add back a membership that was real. The
`groups.claimFromMemberOf` setting and the `appGroupsClaimFromMemberOf`
application attribute are retired and ignored (a configuration naming either
still starts, `STS-REG-0381`), and `/admin/groups` no longer has a Claimed
column. See [LDAP](ldap.md#groups).
