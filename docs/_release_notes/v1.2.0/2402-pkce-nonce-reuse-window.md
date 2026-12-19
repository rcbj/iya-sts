---
title: "In product mode, a PKCE challenge or nonce can be reused after 2 minutes, down from 10"
kind: behaviour-change
issue: 2402
pr: 2422
---

In RFC 9700 mode, this service refuses an authorization request that reuses
a PKCE `code_challenge` or a `nonce` from another transaction. A value is held
for twice the authorization code's lifetime,
`oauth2.authorizationCodeTtlS`. That setting now defaults to 60 seconds in
product mode, so the window there drops from 10 minutes to 2. After 2 minutes,
a client that reuses a value is no longer refused. Development mode keeps 300
seconds and the 10-minute window. Setting `oauth2.authorizationCodeTtlS`
explicitly sets both, as before.
