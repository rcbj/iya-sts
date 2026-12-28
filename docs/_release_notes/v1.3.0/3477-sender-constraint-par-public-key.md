---
title: "A product install requires bound tokens, pushed requests, and public-key client authentication"
kind: behaviour-change
issue: 3477
pr: 3484
---

In product mode an access token is issued only when the request binds it, by
a DPoP proof or the client certificate of the connection, either one. A
resource refuses a presented token bound to neither (`STS-OAUTH-1056`). The
authorization endpoint refuses a response type that would mint a token in the
browser (`STS-OAUTH-1014`), and the token endpoint refuses a request that
sends neither binding (`STS-OAUTH-1013`). The two settings that require one
named binding stay off.

The same install requires every authorization request to be pushed to
`/oauth2/par`. RFC 9396 `authorization_details` must come through that push
(`STS-OAUTH-1015`). A signed request object passed by value is refused too. A
request with no `authorization_details` is unaffected.

A client authenticates with a replay-resistant public-key method. A shared
secret and a public client are refused `invalid_client` (`STS-OAUTH-1057`),
except `sts-admin-console`, `sts-user-portal`, `sts-report` and
`sts-remote-pep` while their method is `none`. Those four stay public and do
not meet ASVS 5.0.0 10.4.16: the three browsers cannot hold a private key, and
the remote PEP proves its key on the grant assertion rather than as client
authentication. Device authorization and revocation refuse any other public
client. The seeded `sts-api-client` uses a shared secret and is issued a
bearer token, so it stops working until the settings below are off. The
console remains the way in.

Development mode is unchanged. An upgraded deployment picks the new defaults
up with no store grandfather. To keep the previous product behaviour, set:

```
STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false
STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=false
STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR=false
STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false
```

An operator can turn each setting off, and the four public clients stay
public, so a later assessment can still find these controls incomplete. The
test suite and the deployed test environments set the four to false. See
[Requiring a sender constraint](oauth-security.md#requiring-a-sender-constraint--six-settings)
and [Getting a token](management-api.md#getting-a-token).
