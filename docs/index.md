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
support](v1.2.0/post-quantum.md) and [Supported
algorithms](v1.2.0/supported-algorithms.md).

The documentation is kept per release. Read the version that matches the
service you run: its console and portal link to their own version's pages,
and every page of a version links only inside that version. The box in
the header searches the version of the page you are reading. From this
page it searches the latest.

| Version | |
|---|---|
| [1.2.0](v1.2.0/index.md) | **Prerelease.** The documentation of the current development line. |
| [1.1.0](v1.1.0/index.md) | The 1.1.0 release, as it was published. It is not changed after the release. |
| [1.0.0](v1.0.0/index.md) | The 1.0.0 release, as it was published. It is not changed after the release. |

Each version carries its own API reference, generated from that release's
source comments: [1.2.0](v1.2.0/api/), [1.1.0](v1.1.0/api/) and
[1.0.0](v1.0.0/api/).
