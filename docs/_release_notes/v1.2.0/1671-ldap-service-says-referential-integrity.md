---
title: "The directory's service description says it keeps referential integrity"
kind: fixed
issue: 1671
pr: 2743
---
`GET /admin/ldap/service` and `GET /admin-api/ldap/service` now answer
`referentialIntegrity: true`. Group membership has been kept to entries
that exist since 1.0.0. Deleting a person, group or application removes it
from every group, and a member that names nothing is refused. The field
still said `false`, so a client reading it expected a deleted member to
stay listed.

The console note beside it now says the same in every language. The
descriptions of `POST /admin-api/groups/{action}`, SCIM's `DELETE
/scim/v2/Users/{id}` and SCIM's group members are corrected too. A
person's `manager`, `seeAlso` and `secretary` are still DNs checked for
their shape only.
