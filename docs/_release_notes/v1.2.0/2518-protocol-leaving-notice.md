---
title: "A protocol redirect that leaves this service asks first"
kind: security
issue: 2518
pr: 2519
backport: "none — the feature is new in 1.2.0"
---
In product mode, a browser navigation to a registered relying party or a
federation partner stops on a page that shows the address, with Continue
and Cancel, and nothing is sent until Continue (ASVS 5.0.0 3.7.3). That
covers an authorization redirect, a form post, a SAML or WS-Federation
reply, a federation hand-off, a post-logout redirect and an
identity-provider-initiated launch. Development mode leaves at once, and
so does a program that does not send a browser's navigation headers. An
address on this service does not ask. The setting is
`security.protocolLeavingNotice`. See
[Security in product mode](product-security.md#browser-pages).
