---
title: "Resetting a setting is held to the checks for changing it"
kind: security
issue: 3175
backport: "1.2.x, 1.1.x"
---

A reset of a setting on **Settings**, or through `/admin-api/config`, now needs
what a change of that setting needs, in whichever form it is sent. A reset of
every setting needs a Security Administrator where `admin.securityGroup` has
been changed. The checks of a reset by a trust realm's administrator, and of a
reset of `admin.dualControl` under two-person approval, read its request the
same way.

A reset of every setting by a trust realm's administrator now clears only the
settings that administrator may change. The others keep their values, and the
answer names them.

After upgrading, check that `admin.securityGroup` names the group you mean, and
who is in it.
