---
title: "Every JOSE surface takes ML-DSA and the seven JOSE composites"
kind: behaviour-change
issue: 2685
pr: 2691
---
Wherever the service verifies a JWS, it now accepts all three ML-DSA sets
(RFC 9964) and all seven composite algorithms of
draft-ietf-jose-pq-composite-sigs: ML-DSA-44-ES256, ML-DSA-65-ES256,
ML-DSA-65-ES384, ML-DSA-87-ES384 and ML-DSA-44-Ed25519 from draft -07, and
ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 from draft -03. This holds while
`keys.postQuantumSigning` is on, which is the default. Nothing the service
sends by default changes; the new algorithms can be chosen, but none is
chosen for you.

* **Federation partners.** An OpenID Connect partner's ID Token verifies
  under its post-quantum AKP key. The default of `federation.jwtAlgorithms`
  now names every post-quantum algorithm, and an AKP key admits only the
  `alg` it names. A list you set yourself is kept
  ([Federation](federation.md#post-quantum-support)).
* **ACME account keys** may be post-quantum: ML-DSA, SLH-DSA or any JOSE
  composite. The account is named by the key's RFC 7638 thumbprint over
  `alg`, `kty` and `pub` ([ACME](acme.md#post-quantum-support)).
* **The VC API** has a `vc+jwt` and a `vc+sd-jwt` issuer for each ML-DSA set
  and each JOSE composite, and verifies those envelopes under any
  post-quantum JOSE algorithm ([VC API](vc-api.md#post-quantum-support)).
* **Access tokens.** `oauth2.accessTokenSigningAlg` and a named
  authorization server's `access_token_signing_alg` offer the post-quantum
  algorithms ([OAuth and OpenID Connect](oauth-oidc.md)).
* **More choices.** `oauth2.httpSignatureResponseAlg` offers the JOSE
  composites. So do `oidfed.signingAlg`, `pki.policyExportAlgorithm`, the
  pinned signer slots, federation keys and an application's DID keys.
  A pinned key pair (`pki.pinnedSigners`) may now fill any of the seven
  composite slots, not only ML-DSA-87-ES384 and ML-DSA-65-ES384; a classical
  key in one is refused `STS-PKI-0207`, and only a composite JOSE has no
  name for stays unpinnable (`STS-PKI-0208`).
* **Composite PKI leaves.** A leaf for one of the seven composite key types
  is published as an AKP JWK under its JOSE name, because its RFC 10073
  octets are the same as the JOSE composite's. A composite that JOSE has no
  name for (RSA, brainpool, P-521) is still refused `STS-PKI-0269`
  ([PKI](pki.md#post-quantum-support)).

**Corrected.** A post-quantum verification key is now refused, rather than
failing as a bad signature, in three cases: an AKP key with no `alg`
(`STS-KEYS-0272`), a bare `pub` string given where a key belongs, and a
`pub` of the wrong length for its algorithm (both `STS-KEYS-0295`).

**Upgrading.** Nothing to run, but check the keys you have stored. RFC 9964
requires an `alg` member on every AKP key, and 1.1 verified an AKP key
without one. From 1.2.0, any token, client assertion, request object or
partner ID Token checked against such a key is refused, and the refusal is
recorded under `STS-KEYS-0272`. A key with a `pub` of the wrong length is
recorded under `STS-KEYS-0295`.

* **Find one.** Look for `"kty": "AKP"` with no `"alg"` in the key sets you
  have stored: an application's `jwks` on `/admin/applications`, a
  federation relationship's `fedJwks` on `/admin/federation`, and any key set
  pasted into a truststore (**Protocols → PKI trust**, `/admin/pki/trust`, the **Truststores** tab)
  ([Truststores](truststores.md)). After the upgrade, search the log and the
  audit log for `STS-KEYS-0272` and `STS-KEYS-0295`.
* **Fix it.** Add `"alg"` naming the key's one algorithm. For pure ML-DSA,
  the length of `pub` tells you which set it is: 1,750 base64url characters
  (1,312 bytes) is `ML-DSA-44`, 2,603 (1,952 bytes) is `ML-DSA-65`, and
  3,456 (2,592 bytes) is `ML-DSA-87`. For a composite key, ask whoever made
  it. A key the service fetches from a `jwks_uri` or `fedJwksUri` has to be
  fixed by the party that publishes it.
