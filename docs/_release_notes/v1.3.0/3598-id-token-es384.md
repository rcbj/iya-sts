---
title: "An ID Token is signed ES384 by default, and a setting puts RS256 back"
kind: changed
issue: 3598
pr: 3599
---
An ID Token whose client registered no `id_token_signed_response_alg` is
signed with ES384, where it was RS256. The new setting
`oauth2.idTokenSigningAlg` (per realm, **OAuth 2.0 / OIDC** at
`/admin/oauth2`) chooses this default, and it is `ES384`. This departs from
OpenID Connect on purpose: Dynamic Client Registration 1.0 section 2 makes
RS256 the default when a client omits the member.

A client that registered an algorithm keeps it, RS256 included. RS256 is
still offered in `id_token_signing_alg_values_supported`, and the P-384 key
that verifies an ES384 ID Token is in `/oauth2/jwks`, as it already was.
Back-Channel Logout Tokens, Command Tokens and the groups endpoint's signed
answer are signed as the client's ID Token is, so they follow the new
default too. Under FAPI 1.0 Advanced and FAPI 2.0 the default stays PS256. A
realm whose `keys.signingAlgorithms` leaves ES384 out, or that runs with
`keys.pqcOnly` on, signs these ID Tokens RS256 and logs `STS-KEYS-0302` once.
See [ID Tokens](oauth-oidc.md#id-tokens).

**At an upgrade.** An upgraded install signs with ES384 too: every client
with no `id_token_signed_response_alg` gets ES384 ID Tokens from its next
sign-in. A relying party that verifies only RS256 stops accepting them. To
keep RS256 for everybody, set `oauth2.idTokenSigningAlg` to `RS256` before
or straight after the upgrade, on the console, through `POST
/admin-api/config/set` (`{"key": "oauth2.idTokenSigningAlg", "value":
"RS256"}`, in each realm that needs it), or with
`STS_OAUTH2_ID_TOKEN_SIGNING_ALG=RS256`. To keep RS256 for one relying party
only, set its application's `oauthIdTokenSignedResponseAlg` to `RS256`, or
have it register `id_token_signed_response_alg: RS256`. ID Tokens issued
before the upgrade still verify: the RSA key stays published.
