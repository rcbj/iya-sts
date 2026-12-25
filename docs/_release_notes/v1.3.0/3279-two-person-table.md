---
title: "Two-person approval covers every way an administrator is added"
kind: security
issue: 3279
backport: "1.2.x"
---

With [two-person approval](admin-console.md#two-person-approval)
(`admin.dualControl`) on, it now covers every way a holder of an administrator
role can be added. What it cannot hold for a second administrator is refused,
and the answer says how to make the change so that it is held. The
two-person approval section lists what is held and what is refused.

An approval is also checked again when it is given: an act is not run if what
it concerns has changed since it was asked for, or if the administrator who
approves no longer holds the authority it needs.

If you automate changes to administrator roles, read that section before you
upgrade. With two-person approval off, nothing changes.
