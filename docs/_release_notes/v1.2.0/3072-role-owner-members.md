---
title: "Role owners can again add and remove the members of roles they own"
kind: fixed
issue: 3072
pr: 3074
---

Protected directory fields (#2971) had stopped a role's owners from
changing its members on the user portal or with an `owner:write` token on
`/admin-api/roles/add-member` and `remove-member`. An owner can do this
again for a role they own, while the role is open to its owners. The
Security Administrator role (`SECURITY_ADMIN`) is the exception: its
members can still be changed only with Admin Write (or by a Security
Administrator), even by one of its owners. Every other protected field is
unchanged. See [LDAP, Protected fields](ldap.md#protected-fields).
