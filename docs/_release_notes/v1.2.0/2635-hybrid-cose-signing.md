---
title: "Hybrid post-quantum COSE signatures (ML-DSA-87-ES384, ML-DSA-65-ES384)"
kind: added
issue: 2635
pr: 2642
---
A realm can now sign a COSE_Sign1 with a hybrid of ML-DSA and ECDSA P-384,
`ML-DSA-87-ES384` or `ML-DSA-65-ES384`, under
draft-ietf-jose-pq-composite-sigs-07's provisional COSE identifiers. Nothing
signs with one until an administrator names it in `cose.algorithms`, and
`keys.postQuantumSigning` off refuses it (`STS-KEYS-0282`). The VC API gains
two issuers, `cose-ml-dsa-87-es384` and `cose-ml-dsa-65-es384`, which sign
`vc+cose` credentials with a key of the VC API's own, named by its `did:jwk`;
they are listed only once their algorithm is turned on. mdoc and the
status-list CWTs never sign with a hybrid. See
[Hybrid COSE signatures](crypto.md#hybrid-cose-signatures).
