---
title: "Hybrid post-quantum keys for OpenID Federation, DIDs, pinned signers, policy exports and EST"
kind: added
issue: 2634
pr: 2641
---
The hybrids `ML-DSA-87-ES384` and `ML-DSA-65-ES384` (ML-DSA with ECDSA
P-384; a signature verifies only when both halves do) can now be chosen
wherever this service already offered the pure ML-DSA sets:

* the OpenID Federation Entity Key (`oidfed.signingAlg`);
* an application's DID document key (an AKP JWK in `didPublicKeyJwk`);
* a pinned key pair as a realm's JOSE signer, from its RFC 10073 PKCS#8;
* a policy export's signing key (`pki.policyExportAlgorithm`), certified
  under RFC 10073;
* EST: `csrattrs` offers their RFC 10073 OIDs, and a request signed with one
  is verified.

None is the default. See [OpenID Federation](oidfed.md),
[pinned key pairs](pki.md#a-pinned-key-pair-as-the-realms-signer-off-by-default)
and [EST](est.md#what-csrattrs-says).
