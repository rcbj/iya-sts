---
title: "A key under the RSA floor is named as such: ACME badPublicKey, and no sub-floor key pair issued"
kind: fixed
issue: 2542
pr: 2544
---

In product, where `keys.peerRsaMinBits` is 3072:

- **ACME** answers an account key under the floor (an RSA-2048 key, the
  default of certbot and of lego's `RSA2048`) with RFC 8555 section 6.7's
  `badPublicKey`, naming the floor, instead of `malformed` "The JWS
  signature does not verify with the account key", which sent people
  looking for a broken signature (`STS-ACME-0102`, #2542).
- **`/admin-api/pki/issue`**, the console's issue form and the portal no
  longer issue an RFC 7523 or RFC 7522 key pair the realm would refuse at
  every use. A named size under `keys.peerRsaMinBits` (or, for an RFC 7522
  key, `saml.xmlSignatureMinRsaBits`) is refused with `STS-PKI-0328`; with
  no size named, an Issuing CA's RSA-2048 is raised to the smallest size the
  floor admits (#2543). Development, which holds no key to a size, is
  unchanged.
