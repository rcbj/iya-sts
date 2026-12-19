---
title: "The sign-in and consent screens ask before an outside link"
kind: security
issue: 2321
pr: 2367
backport: "none — the feature is new in 1.2.0"
---
On the sign-in screen, its steps and the consent screen, a client's privacy
policy and terms of service links, and the realm logo's link, now open the
leaving notice before going to the outside site (ASVS 5.0.0 3.7.3). Every
outside site asks there; the trusted-host list is not published on those
pages. Links to a wallet or a federation partner, and every protocol
redirect, are unchanged. See
[Security in product mode](product-security.md#browser-pages).
