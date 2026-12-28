---
title: "An ID-JAG is redeemed at a Resource Authorization Server"
kind: added
issue: 3028
---

An identity assertion is redeemed at the authorization server whose issuer
identifier is the assertion's audience. That server is a named
authorization server configured as a Resource Authorization Server, and it
is the recommended place to redeem one. It has its own policy. The identity
provider's decision to issue the assertion is not the decision to allow the
API. It issues one from an ID Token or a refresh token it issued to the
authenticated client. An access token is not that subject, and nor is an identity assertion, a
Logout Token or a signed UserInfo response. An ID Token that is expired,
revoked, bound to a key without a proof from it, or from an ended sign-on
session is refused, and a refresh token is held to the refresh grant's own
checks. The answer has
`token_type` `N_A` and does not include a refresh token. Scopes in the
assertion are inputs: the Resource Authorization Server may narrow them
or refuse with `access_denied`.

The subject is the person linked on the federation relationship that
Resource Authorization Server configured for the assertion's issuer. A name
or a mail address in the assertion links nobody. `client_id` in the
assertion is the client at the Resource Authorization Server and need not
be the client used at the identity provider. Redeeming an assertion still
does not create a delegation and does not show consent.

The Resource Authorization Server's discovery document advertises the
ID-JAG grant profile and the JWT bearer grant. The identity provider's
document advertises issuance and does not advertise redemption unless that
same server is also configured as a Resource Authorization Server. Which
issuers a Resource Authorization Server trusts is not published.
