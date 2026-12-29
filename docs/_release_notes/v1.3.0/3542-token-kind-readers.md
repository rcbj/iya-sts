---
title: "A token presented as an ID Token is one, wherever it is presented"
kind: security
issue: 3542
backport: "1.2.x, 1.1.x"
---

A token exchange (RFC 8693) whose `subject_token` or `actor_token` is declared
`urn:ietf:params:oauth:token-type:jwt` takes an access token or an ID Token of
this service, or an assertion from a declared issuer. Anything else this
service signs, such as a signed UserInfo response, a Logout Token or a
software statement, is refused with `invalid_request` (`STS-OAUTH-0628`), and
is not taken for an ID Token either.

In product mode WS-Trust asks the same of a JWT presented as the requester's
credential or inside `OnBehalfOf` or `ActAs` (`STS-WSTRUST-0026`), and
Validate answers invalid for one.

A GNAP `id_token` assertion about the user (RFC 9635 section 2.4), a UMA
`claim_token` and an `id_token_hint` are ID Tokens, and no other document this
service signs.

**Upgrading.** A client that exchanged a signed UserInfo response or a
software statement exchanges its access token or ID Token instead.
