---
title: "WS-Trust asks a token of this service the same standing as every other endpoint"
kind: security
issue: 3509
backport: "1.2.x, 1.1.x"
---

WS-Trust accepts a JWT this service issued, an access token among them, as
the requester's credential and inside `OnBehalfOf` and `ActAs`. It now asks
of such a token what every other door that takes this service's access
tokens asks: that it has not been revoked, that its account is not disabled
and may sign in, and that the sign-on session it was issued on is still
live. A SAML 2.0 or SAML 1.1 assertion this service issued, presented in
the same places, is asked the same: its Issuer is this service's (the name
at the address the request arrived on, or at the configured public address
where one is set), and it has not been revoked, its person is not disabled,
and the session it names has not ended. One that fails is refused
(`STS-WSTRUST-0089`), as `wst:FailedAuthentication` for the credential and
`wst:InvalidRequest` inside `OnBehalfOf` or `ActAs`; when that cannot be
read it is refused too (`STS-WSTRUST-0090`). In development mode a token
that does not verify is still believed, as before; one that verifies is
asked the same.

WS-Trust Validate answers valid only for a token this service issued that is
still good. A SAML 2.0 or SAML 1.1 assertion is valid only when its
signature verifies under this service's own key, its Issuer is this
service's, it is within its validity period, and it has not been revoked,
its person is not disabled, and the session it names has not ended. A JWT is
valid only when it verifies under this service's key, has not expired, was
issued by this service as a token (not a logout token, a signed response, a
software statement, a verifiable credential, a GNAP access token or another
signed document; an ID token bound to a DPoP key is a token), and is still
good in the same way. An assertion about a person who has since been deleted
is invalid, and a `ValidateTarget` holding more than one token is answered
invalid. In a deployment of several cells, a Validate whose token is about a
person held in another cell is refused rather than answered valid. Anything
else in the `ValidateTarget`, including text or a token of another kind, is
answered invalid. This holds in development mode as well as product.
Kerberos tokens are validated as before.

Without a configured public address (`global.publicBaseUrl`), an assertion
issued under one host name and presented under another is refused.

**Upgrading:** an assertion revoked before this release is enforced once it
is revoked again; until then it lapses at its own expiry.
