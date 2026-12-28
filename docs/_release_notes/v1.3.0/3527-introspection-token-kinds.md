---
title: "Introspection answers about access tokens and refresh tokens only"
kind: security
issue: 3527
backport: "1.2.x, 1.1.x"
---

`POST /oauth2/introspect` and the remote PEP's introspection answer
`{"active": false}` for an ID Token, and for anything else this service signs
that is neither an access token nor a refresh token (RFC 7662 section 2).
Introspection and token exchange tell a token of this service by its signed
`typ` header (RFC 8725 section 3.11).

A GNAP access token is asked about at GNAP's own `/gnap/introspect`, which
also checks the token's grant.

A software statement is issued with client metadata only: a member that is a
token's own claim (`typ`, `username`, `azp`, `cnf`, `act` and the like) is
refused (`STS-ADMIN-0648`).

**Upgrading.** A client that introspected ID Tokens has to verify them itself
instead, as OpenID Connect Core section 3.1.3.7 describes, with the keys at
the realm's `jwks_uri`.
