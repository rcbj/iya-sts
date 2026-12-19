---
title: "A plain OAuth 2.0 partner's JWT access token is held to its type and audience"
kind: security
issue: 2980
pr: 2984
backport: "1.1.x"
---
A plain OAuth 2.0 federation relationship that reads the person off a JWT
access token (`fedJwks` or `fedJwksUri` set) checked the token's signature
and issuer only, so a token the partner minted for any of its other APIs
signed a person in. The relationship is that token's resource server, and
RFC 9068 section 4 now holds in every mode: the header `typ` must be
`at+jwt` (`STS-FED-0272`), and `aud` must contain the relationship's new
`fedAccessTokenAudience` (`STS-FED-0273`).

**Action needed**: a relationship of this kind is not ready until
`fedAccessTokenAudience` is set to the audience the partner addresses its
tokens for this relationship to. There is no default, because RFC 9068
leaves the default audience to the authorization server. When the value is
an absolute URI it is also sent as RFC 8707's `resource` parameter in the
authorization and token requests, so a partner that supports resource
indicators addresses the token to it. A relationship that reads an opaque
token through `fedUserinfoUrl` is unchanged
([Configuring federation → OAuth 2.0](configure-federation.md#oauth-20)).
