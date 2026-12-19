---
title: "Protected directory fields: memberships and names need Admin Write, in every mode"
kind: security
issue: 2971
backport: "none — it stands on the 1.2.0 data model's marks and #1622's back-links, which 1.1.x does not have"
---

Some fields of an existing directory entry are now **protected**: a group's
and a role's members, a person's `uid`, `cn` and `sn`, and the name of each
kind of entry. Changing one needs a principal holding ADMIN_WRITE in the
realm (or a management API token carrying `admin:write` whose subject holds
it), **in every mode, development included**. The list is the data model's;
[Directory models](data-model-directory.md#protected-fields)
draws it.

- **LDAP**: a modify or modifyDN changing a protected field needs a bind as
  Admin Write; an anonymous connection is refused even in development
  (`insufficientAccessRights`, `STS-LDAP-0309`).
- **SCIM**: a caller needs ADMIN_WRITE to change a Group's members or a
  User's name. A provisioning application holds it as a member of the
  realm's ADMIN_WRITE role
  ([how](scim.md#setting-up-a-provisioning-application)).
  Creating resources and changing ordinary fields still need only
  `scim:write` (`403`, `STS-SCIM-0093`).
- **`/admin-api`**: an owner's token and the development open API no longer
  change memberships (`403`, `STS-API-0152`). A Security Administrator's
  token (`admin:security`) changes who holds SECURITY_ADMIN (the role's
  members and the Security Administrator group's) and no other protected
  field.
- **The user portal**: a person can no longer change their own `cn` or `sn`
  (`403`, `STS-SREG-0048`), and Overview no longer offers the surname. A
  person's name is changed by an administrator or by provisioning.

Creating and deleting entries keep each door's existing rule.

**Upgrading**: a SCIM client that manages group memberships needs its
application added to the ADMIN_WRITE role before it upgrades, or its
membership changes are refused.
