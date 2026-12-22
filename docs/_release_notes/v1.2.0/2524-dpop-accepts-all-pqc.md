---
title: "DPoP proofs may be signed with every post-quantum algorithm"
kind: behaviour-change
issue: 2524
pr: 2525
---

A DPoP proof may now be signed with any of the twelve post-quantum JWS
algorithms this service supports, not only ML-DSA-44, ML-DSA-65 and
ML-DSA-87: SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s and the seven composites
(ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384,
ML-DSA-44-Ed25519, ML-DSA-65-Ed25519, ML-DSA-87-Ed448) are accepted too, and are listed in
`dpop_signing_alg_values_supported` and the `WWW-Authenticate` header's
`algs`. Each is an `AKP` key, bound through its RFC 7638 thumbprint like
ML-DSA. Nine of the names come from Internet-Drafts and may change.
Turning `keys.postQuantumSigning` off still removes all of them, and
`keys.acceptedSigningAlgorithms` still narrows the list.
