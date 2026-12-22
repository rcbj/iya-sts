---
title: "An SPN two applications list gives a ticket neither one's claims"
kind: fixed
issue: 2737
pr: 2742
---

When two applications listed the same Kerberos service principal name, the
KDC treated it as belonging to neither, but the claims a ticket carried for
the application and the dynamic-role eligibility were still read from the
first one listed. Every reader now resolves the name the same way: to the
service's own entry if it has one, and otherwise to no application until all
but one application drop it.
