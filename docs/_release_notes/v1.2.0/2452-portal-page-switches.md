---
title: "An administrator can hide any user-portal page"
kind: added
issue: 2452
pr: 2453
---

Server configuration → Portal pages follows the user portal's column: a
section, then each page, with that page's settings under it. Each page's
show switch is on by default, so a realm that changes nothing keeps the
portal it has today.

Off leaves that page out of the column, and a direct visit draws none of it,
even when the person already holds a credential that would otherwise keep the
page. On does not bring back a page a protocol switch has turned off. Hiding
the page does not turn the protocol off.

Every section on that page starts collapsed. Resources I own, Sharing and
How I sign in each have a switch of their own, on by default. Off hides
every page in that section. Your account has no section switch.

Overview can also allow two edits, both off by default (#2484). Update
core LDAP attributes lets a person change the attributes their account is
required to hold, except uid, dn and cn. Update extended LDAP attributes
lets them change the other attributes that page shows. A password, a binary
value, mail and every attribute an access decision rests on stay out of
reach.

Activation, a password reset, address verification, the language chooser and
Sign out are not in that column and stay. See
[Hiding a portal page](user-facing-pages.md#hiding-a-portal-page) and
[Every setting](configuration.md#portal-pages).
