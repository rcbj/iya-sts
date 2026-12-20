---
title: "Owners can again add and remove the members of roles and groups they own"
kind: fixed
issue: 3072
pr: 3074
---

Protected directory fields (#2971) had stopped the owners of a role or a
group from changing its members on the user portal or with an `owner:write` token on
`/admin-api/roles/add-member` and `remove-member`. An owner can do this
again for a role or a group they own, while it is open to its owners
(`/admin-api/groups/add-member` and `remove-member` for a group). The
Security Administrator role (`SECURITY_ADMIN`) and the console's roster
groups are the exception: their members can still be changed only with
Admin Write (or by a Security Administrator), even by one of their
owners. A Security Administrator adds and removes other Security
Administrators without holding Admin Write, in their own realm only. The
realm's last Security Administrator can no longer be removed, by anybody
or through any door, LDAP and SCIM included (`STS-ADMIN-1135`). Two
removals of the last two at once make only one (`STS-ADMIN-1136`). Every other protected field is unchanged. See [LDAP, Protected fields](ldap.md#protected-fields).
