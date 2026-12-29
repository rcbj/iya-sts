---
title: "Every group that carries a built-in role is closed to its owners and to a partner's token"
kind: security
issue: 3274
backport: "1.2.x, 1.1.x"
---

A setting names the group through which a built-in role or a console role is
held. Such a group is not administered by its owners, and a federation
relationship with `fedProvisionGroups` on neither creates it nor adds anybody
to it. The list of those settings lacked `admin.securityGroup` and, from 1.2.0
on, `roles.pivKeyRecoveryGroup`. It is now taken from the roles themselves, so
no setting of that kind can be missing.

Members of the Security Administrator's group are never acted for, as members
of the other two console groups are not. A delegation that acts for one of them
stops working.

**After upgrading:** look at the members and the owners of the two groups,
`security-admin` and `piv-key-recovery` unless the settings name others, in
every realm, and take out whoever does not belong there. An audit record
`federation.group-ignored` with `STS-FED-0164` shows a partner whose tokens
name such a group.
