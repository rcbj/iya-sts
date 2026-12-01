---
title: "XML signatures from RSA keys under 2048 bits are refused in product"
kind: behaviour-change
issue: 2404
---
**Read this before upgrading a product deployment that has a partner signing
with a 1024-bit RSA key.** In product mode an XML signature this service
verifies (a SAML service provider's requests or metadata, a federation
partner's Response, an RFC 7522 assertion, WS-Trust, WS-Federation, the
Redirect and SimpleSign bindings) must now be made with an RSA key of at
least 2048 bits, the floor JOSE, certificates and PKINIT already hold (ASVS
5.0.0 11.2.3). A signature from a smaller key is refused before any
cryptography, under `STS-KEYS-0255`, so that partner's sign-ins and logouts
stop working after the upgrade. Development mode has no floor.

The refusal is logged once per key, naming the certificate's subject and the
key's digest. To keep one old partner working, add that digest to
`saml.xmlSignatureRsaExemptKeys`. To restore the old behaviour for every
partner of a realm, set `saml.xmlSignatureMinRsaBits` to `0`. Nothing is
migrated automatically: which partners sign with a small key is only known
when they sign. See [Peers' RSA keys](key-management.md#peers-rsa-keys).
