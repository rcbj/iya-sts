---
title: "Two-person approval covers every way an administrator is added"
kind: security
issue: 3279
backport: "1.2.x"
---

With [two-person approval](admin-console.md#two-person-approval)
(`admin.dualControl`) on, it now covers every way a holder of an administrator
role can be added, and a change of the realm's Agent Supervisors
(`roles.agentSupervisorGroup`). What it cannot hold for a second administrator
is refused, and the answer says how to make the change so that it is held.
The two-person approval section lists what is held and what is refused.

* The group of an administrator role, or of the Agent Supervisors, is created
  with nobody in it. With members the create is refused (`STS-ADMIN-1142`),
  and each member is added afterwards, which a second administrator approves.
* Changing which group holds an administrator role waits for a second
  administrator: `admin.readGroup`, `admin.writeGroup` or
  `admin.securityGroup`, set, saved with other settings or reset, whoever is
  in the group.
* Naming the Agent Supervisors, or adding a member to their group, waits the
  same way, inside the realm and from outside it.
* Switching `scim.protectAdministrators` off is held. LDAP and SCIM cannot
  hold an act, so they refuse a change that would give somebody an
  administrator role.

An approval is also checked again when it is given: an act is not run if what
it concerns has changed since it was asked for (`STS-ADMIN-1140`), or if the
administrator who approves no longer holds the authority it needs.

If you automate changes to administrator roles, read that section before you
upgrade. With two-person approval off, nothing changes.
