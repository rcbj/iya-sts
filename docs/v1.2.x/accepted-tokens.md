---
title: Accepted tokens
nav_order: 16
---

# Accepted tokens

Every door on this service that takes a token from a caller, what it must be to
get through, and what happens in each mode. It is a companion to
[What is not checked](what-is-not-checked.md), which covers passwords,
assertions, certificates and everything else. This page covers the one question
that page used to answer badly: **will a token this service did not issue get
through?**

The short answer is **no, except at the three OpenID4VCI endpoints and in
token exchange, in development mode.** Every other door below verifies.

"Verifies" here means the signature verifies against the realm's own signing
key (the one published at `/oauth2/jwks`, or the realm's own under
`/realm/{id}/`), the token is inside its `exp` and `nbf`, and — unless the row
says otherwise — its `jti` has not been revoked on `/admin/tokens`. Every
token this service signs is signed with the same key, so a door that needs an
*access* token also reads `typ` to tell one from an ID Token or a refresh
token. An access token also meets RFC 9068 section 4 wherever it is presented:
an `at+jwt` header, an issuer this service publishes at the address the request
arrived on, and this resource server in `aud`.

This list was made by reading the code. It is not generated, and a door added
since may not be on it. The live list of endpoints is
[`/admin/sts-metadata`](endpoints.md).

## Access tokens at a resource

| Door | Must be | Development | Product |
|---|---|---|---|
| `GET`/`POST /oauth2/userinfo` | Verified, `typ` `Bearer`, not revoked, carrying `openid` | The same | The same |
| `/scim/v2` (Bearer or DPoP) | Verified, `typ` `Bearer`, not revoked, carrying `scim:read` or `scim:write`. SCIM's other five credential schemes are separate | The same | The same |
| The Shared Signals endpoints | Verified, `typ` `Bearer`, carrying the read scope (`ssf.read`) or the write scope (`ssf.manage`), which includes read | The same | The same |
| `/admin-api` | Verified against the default realm's key, or the ambient realm's under a realm prefix, audienced to the API, carrying `admin:read` or `admin:write` (or `admin:console`, for the console's own operations). A realm's token is confined to that realm | The same | The same |
| `/account-api` | Verified, issued by this realm and audienced to its `/account-api`, DPoP-bound with its proof, carrying `account:manage` (or, for a GET, `account:read`), not revoked, its account not disabled and its sign-on session live. The person is found by `sub` first. See [Account API](account-api.md#getting-a-token) | The same | The same, and a token whose `sub` names a person who no longer exists is refused (`invalid_token`) |
| `/report-api` | Verified, issued by this realm (or the default realm, for a service administrator) and audienced to its `/report-api`, carrying `report:use` or `report:admin` (or, for a GET, `report:read`), with its subject's roles asked again. The person is found by `sub` first. See [Reporting](reporting.md) | The same | The same, and a token whose `sub` names a person who no longer exists is refused (`invalid_token`) |
| The UMA protection API (`/uma/rreg`, `/uma/perm`) and RPT introspection | The PAT: verified, an access token of this realm audienced to its `/uma`, carrying `uma_protection`, its client an application declared for `uma` that holds the delegated permission grant. See [User-Managed Access](uma.md#the-protection-api) | The same | The same |
| The OpenID4VCI credential, deferred credential and notification endpoints | A token this realm issued is verified like any other | **A token this realm cannot verify is read without verifying**, because OpenID4VCI lets the authorization server be somebody else. A credential issued that way can never be used to sign in | Refused, and so is a revoked one (`invalid_token`) |

Any of the OAuth rows above that is presented with the DPoP scheme also needs
a proof that verifies against the token's `cnf.jkt`, and a certificate-bound
token needs the certificate on the connection (RFC 8705). Four settings make
one of the two mandatory; see *Require DPoP or mutual TLS* in
[What is not checked](what-is-not-checked.md).

## Tokens handed to the authorization server

| Door | Token | Development | Product |
|---|---|---|---|
| `POST /oauth2/introspect` | `token` | A token that does not verify, was revoked, or is neither an access token nor a refresh token, or is about a person who was deleted, is `{"active": false}`. The caller authenticates for an RFC 9701 JWT response | The same, and the caller authenticates for a JSON response too |
| `POST /oauth2/revoke` | `token` | An access or refresh token is revoked if it verifies (a refresh token with its whole grant); otherwise nothing is revoked and the answer is still 200, as RFC 7009 says. Any other token this realm signed, an ID Token for one, is `unsupported_token_type`. A caller with no credential is not authenticated; one that presents a credential is, and may revoke only its own client's tokens (`invalid_grant` otherwise) | The client authenticates, or a public client names its registered `client_id`, and may revoke only its own tokens |
| `POST /oauth2/token`, `grant_type=refresh_token` | `refresh_token` | Opened, verified, not revoked. Whether it was issued to the client presenting it, and whether the scope asked for is no wider than the one granted, is checked only in RFC 9700 or OAuth 2.1 mode | Product implies RFC 9700 mode, so both are checked, and a refresh token presented twice revokes its whole family. A chain of refreshes ends 30 days after its first token (`oauth2.refreshTokenMaxChainS`) |
| `POST /oauth2/token`, token exchange (RFC 8693) | `subject_token`, `actor_token` | **Read without verifying** if they do not verify, so a client under test can exchange a token from anywhere. An `actor_token` must still have been issued to the exchanging client and be addressed to it or to this authorization server (#550) | Verified and not revoked, or refused with `invalid_request`; an `actor_token` is also held to #550's two rules. In both modes a token that verifies is held to its declared `subject_token_type` or `actor_token_type`: an ID Token declared an access token is refused (`STS-OAUTH-0628`) |
| `POST /oauth2/token`, JWT or SAML bearer grant; JWT client authentication | `assertion`, `client_assertion` | Verified against a key registered for a declared issuer, accepted once ever. See [JWT assertions](jwt-assertions.md) and [SAML 2.0 assertions](saml-assertions.md) | The same |
| `GET`/`PUT`/`DELETE /oauth2/register/{client_id}` (RFC 7592) | The registration access token | Compared with the one issued at registration, in constant time; an empty one never matches | The same |
| `GET`/`POST /oauth2/authorize` | `id_token_hint` | Verified as an ID Token this authorization server issued to the client (an expired one still counts). A Logout Token, an access token or anything else this realm signs that is not an ID Token is refused as a hint even when signed for the same client, and so is an encrypted hint | The same |
| `GET`/`POST /oauth2/logout` (RP-Initiated Logout) | `id_token_hint` | Verified as an ID Token this authorization server issued (an expired one still counts); its audience is the client, and a `client_id` it was not issued to is refused. A hint for the current session signs out at once; otherwise the person confirms (#124, #115) | The same |

## Other tokens

| Door | Token | Development | Product |
|---|---|---|---|
| SPIFFE `ValidateJWTSVID` | A JWT-SVID | Verified against the bundle of the trust domain its `sub` names, with the audience the caller gives and no clock leeway. A trust domain with no bundle is refused | The same |
| The console's and portal's own SSF receivers | A Security Event Token | The stream's own authorization secret, and this receiver in `aud`. An unverified one is recorded unless `ssf.receiveRequireSignature` is on, and is never acted on. A verified one the `signal-response` policy permits is recorded as what it would have ended, unless `ssf.actOnSignalsInDevelopment` is on | An unverified one is refused (400 `invalid_key`, #117); a verified one the `signal-response` policy permits ends the surface's own sessions for the person named |
