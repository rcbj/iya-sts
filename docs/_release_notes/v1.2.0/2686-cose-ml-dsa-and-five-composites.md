---
title: "ML-DSA and five composite algorithms on every COSE surface"
kind: added
issue: 2686
pr: 2690
---
Every COSE surface now takes ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964)
and the five composites of draft-ietf-jose-pq-composite-sigs-07 that have a
COSE identifier: `ML-DSA-87-ES384` (-57), `ML-DSA-65-ES384` (-56),
`ML-DSA-65-ES256` (-55), `ML-DSA-44-ES256` (-54) and `ML-DSA-44-Ed25519`
(-58). The numbers are the ones the draft asks for; IANA has not yet
assigned them, and a passkey records its algorithm's name, so a later
renumbering costs nothing already registered. The draft's two older
composites, `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`, stay JOSE only.

* **Passkeys:** the three new composites appear on `webauthn.algorithms`,
  unticked, and count as post-quantum for `webauthn.pqcOnly`,
  `postQuantumRequired` and the passkey report. A packed attestation whose
  certificate holds a composite key now verifies; it was refused before.
* **`vc+cose`:** a credential signed with ML-DSA or a composite verifies
  while `keys.postQuantumSigning` is on. The VC API gains a `vc+cose` issuer
  for each, offered only where `cose.algorithms` names the algorithm.
* **Status lists in CWT form** are signed in the credentials' algorithm,
  a composite included. Where the credentials use an algorithm with no COSE
  identifier (SLH-DSA, or a -03 composite), the list is published as a JWT
  only and a request for the CWT is answered 406 (`STS-VC-0189`).

mdoc is unchanged. See [Hybrid COSE signatures](crypto.md#hybrid-cose-signatures)
and [Hybrid (composite) passkeys](passkeys.md#hybrid-composite-passkeys).
