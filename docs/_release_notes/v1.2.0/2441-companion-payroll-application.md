---
title: "The companion's payroll application"
kind: added
issue: 2441
pr: 2442
---

The development companion has a dummy **Payroll** application at
`/payroll`, an OpenID Connect public client you register in a realm, for
demonstrations that need an application people sign in to which is not the
service: a passkey policy that requires a post-quantum passkey for payroll
alone, for example. It checks the ID Token's signature, issuer, audience,
nonce and expiry, and shows how the person signed in.
