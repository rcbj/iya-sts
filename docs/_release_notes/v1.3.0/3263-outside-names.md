---
title: "A partner's bob@partner.example is not this realm's bob"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
In product mode, a name that a declared assertion issuer or a trusted Kerberos
realm gives is no longer matched by the part before its `@`. Before this,
somebody whose name at the partner was `admin@partner.example` was given
tokens, or a session at the ticket sign-in, as this realm's `admin`. It
applied to the RFC 7523 and RFC 7522 grants, token exchange, UMA claim tokens
and `/authn/spnego`. Such a name now names a person only where their name here
is that whole string, or, from an assertion issuer, at the realm's own domain.
**Upgrade if you declare an assertion issuer or trust another Kerberos realm.**
If a partner names your people by an address at another domain, give each of
them that address as a sign-in name, or have the partner send their name.
