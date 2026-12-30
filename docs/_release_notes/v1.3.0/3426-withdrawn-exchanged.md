---
title: "What another application was issued from a withdrawn application's token ends with it"
kind: security
issue: 3426
backport: "1.2.x, 1.1.x"
---
**A token one application was issued from another application's token ends
with that other application**, in every mode. If application B exchanges a
token of application A (RFC 8693 token exchange), uses A's ID Token in a
Native SSO exchange, presents A's ID Token as an UMA claim token or a GNAP
user assertion, or derives a GNAP token from A's (RFC 9767), what B is issued
ends when A's registration is withdrawn or its entry is deleted. That covers B's access and refresh tokens, their
renewals, an UMA persisted claims token, a GNAP grant's tokens and an identity
assertion issued from them. A chain ends at its first application: what C is
issued from B's token ends at A's end. It stays ended when A registers again.
What B is issued from a token A got after it registered again is not affected,
and neither is anything from B's own grants. The same minute applies as to A's
own tokens. Each application a token descends from is checked when the token
is used, and a token may descend from at most 16 applications. An issuance
that would go past that is refused: `invalid_request` for a token exchange,
a Native SSO exchange and a GNAP grant or derivation, `invalid_grant`
otherwise. At an upgrade, tokens another application got from A's token before
the upgrade carry no such list and run until they expire.

The list of applications a token descends from is the claim
`sts_origin_clients` of the access token, the ID Token and an identity
assertion, readable by a resource server or relying party that holds the
token. A new setting,
`oauth2.sealOriginClients` (off by default), carries it instead as `sts_oc`,
encrypted under the realm's refresh-token encryption keys so that only this
service can read it; a token whose `sts_oc` does not decrypt is treated as
ended. Either form is read whatever the setting says, so changing it strands
no token already issued.
