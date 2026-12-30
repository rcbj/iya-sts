---
title: "An assertion's audience is one of this service's own names"
kind: security
issue: 3666
backport: "1.2.x, 1.1.x"
---

An assertion another party signed names the server it was made for, and
this service accepts it only when that server is this one: an RFC 7523 or
RFC 7522 grant (and the RFC 7522 `Recipient`), an RFC 8693 assertion or
actor token, a client assertion at the token endpoint, pushed
authorization requests, introspection, revocation, device authorization
and backchannel authentication, a Client Attestation PoP, an OpenID
Federation registration request or proof, a JWT-SVID, a partner's SAML or
WS-Federation response at `/federation/acs/{id}` (its `Audience`,
`Recipient` and `Destination`) for a relationship with no
`fedLocalEntityId`, the `Destination` of a partner's signed sign-out
message and the address an answer to an OAuth 2.0, OpenID Connect, OpenID
2.0 (Steam), Discourse or AT Protocol relationship returns to, whatever
the relationship holds, and an assertion WS-Trust takes as addressed to
itself.

* With `global.publicBaseUrl` (or a listener's `publicBaseUrl`) set, the
  names are built from it, and a pinned `oauth2.issuer` is one too.
* With nothing pinned, in product mode, the address a request arrived at
  counts only when its host is one this service names itself by: one
  `tls.hostnames` or `tls.ips` names, or the host of a pinned base, on one
  of this service's ports; an address with no port counts where the
  service, or the trusted proxy that named the host, listens on the
  scheme's default port, and a port a trusted proxy names counts only
  where `X-Forwarded-Host` holds one value. A wildcard in `tls.hostnames`
  makes every host one label below it an own name (`*.example.org` names
  every `<label>.example.org`). A trailing dot is no different name.
  Development mode takes the address as it comes.
* Where nothing is pinned, a `Host`, or a trusted proxy's
  `X-Forwarded-Host`, that is not a bare host and port, or an
  `X-Forwarded-Proto` that is not `http` or `https`, is refused at those
  doors: `invalid_request` (`STS-OAUTH-1132`), and a 401 or 403 page at
  `/federation/acs/{id}` and `/federation/slo/{id}` (`STS-FED-0276`),
  which in product also refuses a message that arrived under a name that
  is not this service's.

**Upgrading.** A product deployment reached under a name that is not in
`tls.hostnames` should set `global.publicBaseUrl` (`STS_PUBLIC_BASE_URL`),
which is what the shipped Terraform does. Without it, federation and
WS-Trust refuse what arrives under such a name: a SAML or WS-Federation
relationship is answered again once it has its `fedLocalEntityId`, while a
sign-out message, an answer to an OAuth 2.0, OpenID Connect, OpenID 2.0,
Discourse or AT Protocol relationship, and an assertion WS-Trust takes as
addressed to itself need the pinned base or the name in `tls.hostnames`.
