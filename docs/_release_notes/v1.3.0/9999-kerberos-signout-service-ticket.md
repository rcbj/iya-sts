---
title: "A Kerberos ticket from before a sign-out no longer signs in"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
After a sign-out, this service refuses a Kerberos service ticket its person
obtained before it, at `/authn/spnego` and where a Kerberos token is presented
to WS-Trust or token exchange. A new `kinit` gives a ticket that is accepted.
`logout.kerberosSignOut` turns this off with the rest of the Kerberos sign-out.
