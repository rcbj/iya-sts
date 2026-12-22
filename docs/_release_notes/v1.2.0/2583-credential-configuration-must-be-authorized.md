---
title: "A credential configuration must be authorized by the access token"
kind: security
issue: 2583
pr: 2589
backport: "1.1.x"
---

In product mode, the OpenID4VCI credential endpoint now issues a
`credential_configuration_id` only when the access token authorizes it: the
token's `scope` carries that configuration's `scope`, or its
`authorization_details` hold an `openid_credential` entry for it
(OpenID4VCI 1.0 section 8.2). Until now any access token this realm issued
for the person, such as one a relying party got for `openid profile`, could
obtain any credential about them. Anything else is now refused
`unknown_credential_configuration` (`STS-VC-0188`). A token from a
pre-authorized code carries the scopes of the configurations the offer named.
A wallet that names a client gets only the credential scopes that client
declares, so a registered wallet must declare them. Development mode still
issues any configuration the issuer offers. See
[The Credential Request](oid4vci.md#the-credential-request).
