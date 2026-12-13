---
title: "The portal names each signing-key algorithm it offers"
kind: changed
issue: 2713
---
The key-algorithm choice on the portal's signing-key cards showed raw
identifiers such as `ml-dsa-65`. Each choice is now the algorithm's name and
what kind of key it is — classical, post-quantum ML-DSA or SLH-DSA, or
composite ML-DSA with ECDSA, EdDSA or RSA — in every language the portal
speaks, and the first choice names the algorithm the certificate
authority's default stands for. ML-KEM, which cannot sign an assertion, is
no longer offered there. `GET /account-api/signing-key` adds
`keyAlgChoices` and `defaultKeyAlg` to each profile
([JWT assertions](jwt-assertions.md#post-quantum-support)).
