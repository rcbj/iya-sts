---
title: "A realm's own assertion ends at token exchange with its application"
kind: security
issue: 3426
backport: "1.2.x, 1.1.x"
---
A SAML 2.0 or SAML 1.1 assertion that this realm issued now ends with the
application it was issued for, as an ID Token does, when a token exchange
reads it as a `subject_token` or an `actor_token` through an issuer declared
with this realm's own name or signing key. Once that application's entry is
deleted or its registration withdrawn, an assertion issued before is refused
with `invalid_request`, logged as `STS-OAUTH-1060`, including when another
application has since been given the same SAML entity ID. One issued after the
application is registered again is exchanged. The application is the one the
assertion's audience names, or else the client that presents it. An assertion
under this realm's name that does not say when it was issued is refused.
Assertions from other issuers are not affected.

An application's end is now also recorded, for this check alone, under its
SAML entity ID, its WS-Trust AppliesTo values and its WS-Federation realms,
apart from its client IDs: deleting an application never ends the tokens of
another application whose client ID is the same string. A deletion or a
withdrawal adds up to that many more records toward
`applications.tokenEndsMax`.
