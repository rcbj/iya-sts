---
title: "Two-person approval holds every change that makes an administrator"
kind: security
issue: 3279
backport: "1.2.x"
---

With [two-person approval](admin-console.md#two-person-approval)
(`admin.dualControl`) on:

* The group of an administrator role is created with nobody in it. With members
  the create is refused (`STS-ADMIN-1142`), and each member is added
  afterwards, which a second administrator approves.
* Changing which group holds an administrator role now waits for a second
  administrator too: `admin.readGroup`, `admin.writeGroup` or
  `admin.securityGroup`, set, saved with other settings or reset, whoever is in
  the group.
* LDAP and SCIM, where a change cannot wait for a second administrator, refuse
  one that would give somebody an administrator role (`STS-LDAP-0310`,
  `STS-SCIM-0097`). The answer says to make the change on the console, where it
  is held. Provisioning that puts people in those groups over LDAP or SCIM has
  to be changed to the console or the management API.
* A person or an application is not made under a name an administrator role
  already lists, by any door (`STS-LDAP-0311`). Take the name off the role
  first.
* Turning `scim.protectAdministrators` off waits for a second administrator.

An approval is checked again when it is given:

* An act that gives an administrator role does not run if the role, its group,
  or the members of a group about to hold it have changed since it was asked
  for. It is listed as `failed`, recorded as `STS-ADMIN-1140`, and is asked for
  again.
* The administrator who approves holds the authority the act needs then:
  Admin Write, or Security Administrator for a security change.

After upgrading, in every realm where two-person approval is on, look at who is
in the three groups on **Admin roles** (`/admin/rbac`), and at the three
settings.
