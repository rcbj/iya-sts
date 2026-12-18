---
title: "The verifier, UMA and the portal's provider links ask before leaving too"
kind: security
issue: 2588
pr: 2591
backport: "none — the feature is new in 1.2.0"
---
With `security.protocolLeavingNotice` on (the product default), three more
hops that take a browser to an address outside this service now stop on the
"you are leaving" page first, with **Continue** and **Cancel**: the OpenID4VP
and SIOPv2 verifier's return to the completion page a verification named
(`response_mode=form_post`), UMA's return to a client's claims redirect URI,
and, on the user portal, connecting an account to a sign-in provider or
linking a claim source. A completion page on this service's own address, a
program that sends no browser navigation headers, and the setting turned off
still leave at once. See
[Security in product mode](product-security.md#browser-pages).
