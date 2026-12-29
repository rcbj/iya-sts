---
title: "The Security Administrator's role is asked for at every door"
kind: security
issue: 3128
pr: 3129
backport: "1.2.x, 1.1.x"
---

In product mode, only a Security Administrator may make a change that gives
somebody that role. It is now asked for when the role's group is named by its
DN; when an LDAP client adds, renames, moves or changes a group so that it
has the group's name, or changes `cn=SECURITY_ADMIN,ou=roles`; when an entry
is moved into a policy container; when a SCIM client renames a group to the
role's group's name; and when an LDIF import names a policy, however its
lines are written. A group kept under another group no longer goes by that
group's name. Two-person approval recognises an administrator's group by its
DN as well. Before, Admin Write was enough in these cases.

Over LDAP, an administrator's role is now their entry's own, not that of the
username it carries. A modify or a rename that would give an entry a username
another person holds is refused, as an add already was (`STS-LDAP-0005`).

After upgrading, look at who is in the groups named by `admin.securityGroup`,
`admin.writeGroup` and `admin.readGroup`, for another group of the same name,
for groups kept under those, and at the members of `SECURITY_ADMIN`.
