---
title: "A browser LogoutRequest under the wrong NameID Format no longer ends another account's session"
kind: security
issue: 2767
pr: 2768
backport: "none — the Format comparison that caused it came with #2744, in 1.2.0"
---

A LogoutRequest that arrived through the browser, naming a signed-in
person's NameID under a Format that session was not given, ended the
browser's default session and answered `Success`. Where one browser held
several accounts (`authn.multipleAccounts`), that could be somebody else's.
It now ends nothing and is answered `UnknownPrincipal` (`STS-SAML-0090`),
as a back-channel one already was.

In a service deployed as cells, an attribute query is now sent to the cell
whose session gave the NameID under the Format asked for, instead of being
refused by a cell holding the same value under another one.
