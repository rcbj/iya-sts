---
title: "A token exchange about nobody known returns no ID Token"
kind: behaviour-change
issue: 3711
backport: "1.2.x, 1.1.x"
---

An ID Token says that a person signed in (OpenID Connect Core 1.0 section 2).
In development mode a token from elsewhere may be exchanged (RFC 8693) without
being verified. Where its subject is nobody Iya-STS knows, the answer carries
no `id_token`, whatever `scope` or `requested_token_type` is asked for, and nor
does a refresh of the result. Known is a person in the realm's directory, or
one a configured issuer vouches for; an exchange about them returns an ID Token
as before. The access token is issued as before. Product mode exchanges only a
token it can verify, as before.
