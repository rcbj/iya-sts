---
title: iya-sts documentation
---

# iya-sts documentation

iya-sts is an identity service in a single container: OAuth 2.0 and OpenID
Connect, SAML, WS-Trust and WS-Federation, Kerberos, LDAP, SCIM, SPIFFE,
OpenID4VC, certificate enrollment and more. Development mode exercises
clients; product mode is deployable.

**It supports post-quantum cryptography**: ML-DSA (FIPS 204, RFC 9964),
SLH-DSA (FIPS 205) and composite ML-DSA signatures, and ML-KEM key
establishment, across OAuth 2.0 and OpenID Connect, SAML, passkeys, the
certificate authority, TLS and more. See [Post-quantum cryptography
support](v1.3.x/post-quantum.md) and [Supported
algorithms](v1.3.x/supported-algorithms.md).

The documentation is kept per release line (1.3.x, 1.2.x, 1.1.x). Read the version
that matches the service you run: its console and portal link to their own version's pages,
and every page of a version links only inside that version. The box in
the header searches the version of the page you are reading. From this
page it searches the latest.

| Version | |
|---|---|
| [1.3.x](v1.3.x/index.md) | **Pre-release: 1.3.0 is not released yet.** The documentation of the version in development. New in it: [identities for AI agents](v1.3.x/agent-identity.md), and [Envoy external authorization](v1.3.x/external-authorization.md) for gateways. |
| [1.2.x](v1.2.x/index.md) | **LTS.** The 1.2.x line: release 1.2.0 and its patch releases. It is the first long-term support line: see the [support policy](v1.2.x/support-policy.md). |
| [1.1.x](v1.1.x/index.md) | The 1.1.x line, a standard line: release 1.1.0 and its patch releases. Its text is not changed after the release; its patch releases have their own release notes. |
| [1.0.0](v1.0.0/index.md) | The 1.0.0 release, as it was published. It is not changed after the release. |

Each version carries its own API reference, generated from that release's
source comments: [1.3.x](v1.3.x/api/), [1.2.x](v1.2.x/api/),
[1.1.x](v1.1.x/api/) and [1.0.0](v1.0.0/api/).
