---
title: "A Kerberos ticket from before a sign-out no longer signs in"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
After a sign-out, this service refuses a Kerberos service ticket its person
obtained before it, at `/authn/spnego` and where a Kerberos token is presented
to WS-Trust or token exchange. A front end can no longer use one as evidence to
act for that person by constrained delegation (S4U2Proxy). A new `kinit` gives a ticket that is accepted.
`logout.kerberosSignOut` turns this off with the rest of the Kerberos sign-out.
