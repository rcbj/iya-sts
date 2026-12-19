---
title: "XML signatures from RSA keys under 2048 bits are refused in product"
kind: behaviour-change
issue: 2404
pr: 2408
---
**Read this before upgrading a product deployment that has a partner signing
with a 1024-bit RSA key.** In product mode an XML signature this service
verifies (a SAML service provider's requests or metadata, a federation
partner's Response, an RFC 7522 assertion, WS-Trust, WS-Federation, the
Redirect and SimpleSign bindings) must now be made with an RSA key of at
least `saml.xmlSignatureMinRsaBits`: 3072 bits in product (#2461), 2048 for
a key registered before the upgrade (ASVS 5.0.0 11.2.3). A signature from a
smaller key is refused before any
cryptography, under `STS-KEYS-0255`, and a SAML, RFC 7522 or federation
signing certificate with such a key is refused where it is registered
(`STS-KEYS-0256`). A person's stored certificate is not refused when it is
stored, because it is also a TLS sign-in binding; a WS-Trust request it
signs meets the floor. Development mode has no floor.

**The break is deferred for partners already registered.** When 1.2.0 first
runs in a realm, the job `saml.xml-rsa-grandfather` records the digests of the
RSA keys under 2048 bits that the realm's SAML applications, RFC 7522
issuers, federation partners, SAML metadata trust anchors and people's
stored certificates hold at that moment. It runs only where the record
survives a restart (product on a database store). A realm created on 1.2.0
grandfathers nothing. A grandfathered key can be registered again on the
partner that holds it, never on a new one. Those keys keep
verifying through the 1.2.x releases, with a warning (`STS-SAML-0122`) in the
log and on `/admin/saml2`, `/admin/federation` and the mode page, which name
each partner and the exact value to keep it. A key registered after the
upgrade is not grandfathered.

**Grandfathered keys stop verifying in 1.3.0 unless added to
`saml.xmlSignatureRsaExemptKeys`.** 1.3.0 turns
`saml.xmlSignatureRsaHonourGrandfathered` off by default. Before then, ask each
partner for a key of at least `saml.xmlSignatureMinRsaBits` (3072 bits in
product, #2461), or add the digest the console shows to
`saml.xmlSignatureRsaExemptKeys`. To restore the old behaviour for every
partner of a realm, set `saml.xmlSignatureMinRsaBits` to `0`. See
[Peers' RSA keys](key-management.md#peers-rsa-keys).
