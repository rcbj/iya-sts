---
title: "Signed metadata can be ML-DSA, and keys.pqcOnly applies to it"
kind: fixed
issue: 2531
pr: 2532
---

`oauth2.signedMetadataAlgorithm` now offers ML-DSA-44, ML-DSA-65 and
ML-DSA-87 for the `signed_metadata` of the authorization server metadata, the
OpenID Provider Configuration and the OpenID4VCI credential issuer metadata.
A realm with `keys.pqcOnly` on no longer signs those documents RS256: a value
the realm may not sign with is replaced by the realm's default algorithm, as
it already was for access tokens.
