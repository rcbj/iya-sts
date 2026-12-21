---
title: "An application's generated DID key may be post-quantum"
kind: added
issue: 2714
pr: 2721
---
*Generate a key pair* on an application's DID tab, and
`POST /admin-api/applications/generate-did-key`, now take ML-DSA-44,
ML-DSA-65 and ML-DSA-87 (RFC 9964) and the seven JOSE composites of
draft-ietf-jose-pq-composite-sigs, chosen per application. ES256 is still
the default, and nothing changes for an application that does not ask.

* **The DID document** publishes the key as an AKP JWK, its `kid` the RFC
  7638 thumbprint over `alg`, `kty` and `pub`.
* **The private key** is shown once, as an AKP JWK whose `priv` is the
  ML-DSA seed and as PKCS#8 PEM holding the same seed, and kept sealed like
  a classical one.
* **The Domain Linkage Credential** (`did-configuration.json`) is signed
  with it, under its own algorithm.
* **While `keys.postQuantumSigning` is off**, the page offers only ES256,
  ES384 and EdDSA, a request for a post-quantum key is refused
  (`STS-ADMIN-0837`) rather than made with another algorithm, and a
  post-quantum kept key signs no Domain Linkage Credential: a classical one
  kept beside it does, and with none the request is refused
  (`STS-VC-0115`).

See [Applications](applications.md#a-did-describing-an-application).
