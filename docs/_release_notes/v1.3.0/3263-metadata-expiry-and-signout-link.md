---
title: "Relying party metadata with an unreadable expiry is refused, and a sign-out links to registered addresses"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A SAML or WS-Federation metadata document whose `validUntil` is not a date is
refused; it could hide that another part of the document had expired. In product
mode the WS-Federation sign-out page links back only to an address the relying
party registered.
