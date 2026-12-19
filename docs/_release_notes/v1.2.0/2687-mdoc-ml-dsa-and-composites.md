---
title: "An mdoc signed and verified with ML-DSA and the five COSE composites"
kind: added
issue: 2687
pr: 2693
---
An ISO/IEC 18013-5 mdoc (`mso_mdoc`) can now be signed with ML-DSA-44,
ML-DSA-65 or ML-DSA-87 (RFC 9964) or one of the five composites of
draft-ietf-jose-pq-composite-sigs-07 that have a COSE identifier
(`ML-DSA-87-ES384`, `ML-DSA-65-ES384`, `ML-DSA-65-ES256`, `ML-DSA-44-ES256`,
`ML-DSA-44-Ed25519`, at provisional numbers -57 to -54 and -58).

* **Verified by default:** the OpenID4VP verifier accepts all eight on an
  mdoc's `issuerAuth` and `DeviceAuth`, with a document signer's certificate
  or a device key of that kind, while `keys.postQuantumSigning` is on and
  `oid4vc.walletCompatibility` is off. An ML-DSA or composite device key
  signs only in the algorithm it names.
* **Issued only when chosen:** the new realm setting
  `oid4vci.mdocSigningAlgorithm` is `ES256` by default. Set to one of the
  eight, the Mobile Security Object is signed by a document signer of that
  key under a second, ML-DSA-87 Issuing Authority CA, published at
  `GET /oid4vci/mdoc-iaca` after the ECDSA one. The metadata names the
  algorithm first, then `-7` and `-9`, so an offer can still give a stock
  wallet an ES256 mdoc. A wallet's ML-DSA or composite key is accepted as
  the device key.
* **The status list** of a post-quantum mdoc is signed in the same
  algorithm, at `/oid4vci/status-lists/mdoc?alg=<name>`. A request in an
  algorithm nothing is signed in is answered 404 (`STS-VC-0196`).
* A post-quantum choice while `keys.postQuantumSigning` is off is refused
  (`STS-VC-0195`), as it is under wallet compatibility mode (`STS-VC-0152`);
  no mdoc is signed with ES256 in its place.

**ISO/IEC 18013-5 lists none of these algorithms, so a stock wallet or reader
will not verify such an mdoc.** See
[OpenID4VCI, post-quantum support](oid4vci.md#post-quantum-support).
