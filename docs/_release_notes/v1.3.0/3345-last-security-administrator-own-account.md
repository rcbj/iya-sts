---
title: "The last Security Administrator cannot close their own account"
kind: fixed
issue: 3345
backport: "1.2.x"
---
A person who asks in the user portal for their own account to be deleted is
refused when nobody else who can sign in holds the Security Administrator
role in that realm. Before, the account was disabled at once and the realm
was left with nobody able to grant the role. Grant the role to somebody else
first; a holder whose account is disabled does not count.
