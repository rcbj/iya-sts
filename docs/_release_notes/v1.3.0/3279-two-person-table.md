---
title: "Two-person approval holds every change that makes an administrator"
kind: security
issue: 3279
backport: "1.2.x"
---

With [two-person approval](admin-console.md#two-person-approval)
(`admin.dualControl`) on, these now wait for a second administrator too:

* Creating the group of an administrator role with members in it.
* Changing which group holds an administrator role: `admin.readGroup`,
  `admin.writeGroup` or `admin.securityGroup`, set, saved with other settings
  or reset, whoever is in the group.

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
