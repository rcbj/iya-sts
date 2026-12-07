---
title: "An administrator can hide any user-portal page"
kind: added
issue: 2452
---

Server configuration → Portal pages is one checkbox per page of the user
portal's column. Each is on by default, so a realm that changes nothing keeps
the portal it has today.

Off leaves that page out of the column, and a direct visit draws none of it,
even when the person already holds a credential that would otherwise keep the
page. On does not bring back a page a protocol switch has turned off. Hiding
the page does not turn the protocol off.

Activation, a password reset, address verification, the language chooser and
Sign out are not in that column and stay. See
[Hiding a portal page](user-facing-pages.md#hiding-a-portal-page) and
[Every setting](configuration.md#portal-pages).
