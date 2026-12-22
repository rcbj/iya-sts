---
title: "An algorithm choice for every token and assertion the service signs"
kind: behaviour-change
issue: 2694
pr: 2700
---
Everything the service signs now has an algorithm you can choose, drawn and
set like the access token's, with a default that is what it signed before.
Each choice offers ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964) and, where
the format allows, the seven composite ML-DSA algorithms. A post-quantum
choice needs `keys.postQuantumSigning` on; while it is off the default signs
instead and `STS-KEYS-0178` is logged once.

* **Refresh tokens.** `oauth2.refreshTokenSigningAlg`, beside the
  refresh-token encryption settings, signs the JWT inside every refresh
  token; a named authorization server may carry its own
  `refresh_token_signing_alg`. `access-token`, the default, is the access
  token's algorithm. The encryption settings still choose the JWE around
  it, ML-KEM and HPKE included, and the two never drive each other. A token
  signed under an earlier choice still redeems
  ([OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support)).
* **The access-token status list**: `oauth2.accessTokenStatusListSigningAlg`,
  RS256 by default, classical or ML-DSA.
* **`signed_metadata`**: `oauth2.signedMetadataAlgorithm` also offers the
  seven composites.
* **Software statements this realm issues**:
  `oauth2.softwareStatementSigningAlg`, RS256 by default.
* **GNAP JWT access tokens**: `gnap.accessTokenSigningAlg`. `GET /gnap/keys`
  now names the algorithm and key that sign; it said RS256 whatever signed
  ([GNAP](gnap.md#post-quantum-support)).
* **This service as a FAPI or Bluesky client**: a relationship's
  `fedFapiSigningAlg` (PS256 by default) signs its `private_key_jwt` and
  request object, and `fedDpopAlg` (ES256 by default) is the algorithm of
  its DPoP keys. A Bluesky server that does not list the DPoP algorithm
  refuses the sign-in by name, `STS-FED-0270`
  ([Federation](federation.md#post-quantum-support)).
* **A person's keys**: `did.personKeyAlgorithm` offers ML-DSA and the
  composites, and the portal's signing-key card offers every key algorithm
  the realm admits, post-quantum ones included
  ([JWT assertions](jwt-assertions.md#post-quantum-support)).
