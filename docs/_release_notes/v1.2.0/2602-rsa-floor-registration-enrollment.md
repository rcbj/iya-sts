---
title: "A stored or enrolled certificate under the realm's RSA floor is refused"
kind: behaviour-change
issue: 2602
pr: 2604
---

Following #2595, the doors that register or enroll a certificate are held to
the realm's RSA floors too:

- **`add-certificate`** (a person's or an application's stored certificate,
  on the console and `/admin-api`) refuses an RSA key under
  `keys.peerRsaMinBits` or `saml.xmlSignatureMinRsaBits`, the floors the
  certificate meets at a certificate sign-in and on a signed WS-Trust
  request (`STS-ADMIN-1102`). The new setting
  `keys.storedCertificateRsaFloor` (per realm, on by default) turns this
  off. A certificate already stored, or grandfathered, is never re-judged.
  This replaces the earlier rule that a stored certificate was not held to
  the floor.
- **ACME, EST and SCEP** refuse a certificate request whose RSA key is under
  `keys.peerRsaMinBits` (`STS-ENROLL-0099`; ACME `badPublicKey`, EST 400,
  SCEP `badAlg`), since every enrolled certificate is presented back to the
  realm. In product mode that is 3072 bits: send RSA-3072 or an
  elliptic-curve key.
- **EST `/serverkeygen`** generates RSA for `key-encipherment` at the
  smallest size the realm admits (RSA-3072 in product) instead of RSA-2048.

Development mode, whose floor is 2048, is unchanged.
