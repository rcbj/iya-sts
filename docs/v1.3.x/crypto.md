---
title: Signature algorithms
nav_order: 7
---

# Signature algorithms

Every realm decides which signature algorithms it signs with and accepts, surface by surface. **Everything here is optional.** With nothing configured, a realm does what it always did, and the certified OpenID Connect output does not change.

To see what a realm does now, open **Cryptography** at `/admin/crypto-metadata` and its **Algorithms, by surface** tab, or read `signaturePolicy` in `GET /admin-api/crypto`. Each row says whether the realm signs with an algorithm and accepts it, and why not. `GET /crypto/metadata` publishes the same answer, with no sign-in.

## The settings

Each is per realm and takes effect at once. Set them on `/admin/config` or with `POST /admin-api/config/set`. Each list holds algorithm names, as the Algorithms tab shows them.

| Surface | What it covers | Signs with, in order | Accepts |
|---|---|---|---|
| JOSE | Tokens, ID Tokens, client assertions, DPoP, request objects, wallet proofs, federation statements | `keys.signingAlgorithms` | `keys.acceptedSigningAlgorithms` |
| HTTP Message Signatures | RFC 9421, from OAuth and GNAP clients | | `oauth2.httpSignatureAcceptedAlgorithms` |
| COSE | Status-list CWTs, `vc+cose` credentials, mdoc | `cose.algorithms` | `cose.acceptedAlgorithms` |
| XML | SAML, WS-Security | `saml.signatureAlgorithms` | `saml.acceptedSignatureAlgorithms`, `saml.acceptedDigestAlgorithms` |
| Data Integrity | VC API, status lists, zcap, bbs-2023 | `vc.cryptosuites` | `vc.acceptedCryptosuites` |
| X.509 | Certificates in a path this realm validates | | `pki.acceptedSignatureAlgorithms` |

Passkeys have their own settings, `webauthn.algorithms`, `webauthn.pqcOnly` and `webauthn.insecureAlgorithms`, and none of the settings above change them.

The SSH user certificate authority has its own settings too: `pki.sshUserCaAlgorithms`, `pki.sshUserCaPqcOnly` and `pki.sshUserCaPqcAlongsideClassical` ([PKI](pki.md#the-signature-algorithms)). **Stock OpenSSH cannot verify an ML-DSA certificate yet**: `ssh-mldsa-65` is this service's own wire name, so a certificate it signs is accepted only by an SSH server built to verify it. With `pki.sshUserCaPqcOnly` on and no ML-DSA authority, a certificate request is refused (`STS-PKI-0297`) rather than answered classically.

[Every setting](configuration.md) has its full description.

## How a list behaves

**Empty means today.** An empty list leaves every algorithm the surface otherwise has, in the order it uses now, and each use case keeps its own default. There are two exceptions, both in product mode. The first is ES256K: secp256k1 is not an approved curve, so product mode signs with it only where `keys.signingAlgorithms` names it, and accepts it only where that list or `keys.acceptedSigningAlgorithms` does, and an XML signature on that curve follows the same rule. The other is a weak XML algorithm in product mode: RIPEMD-160, SHA-224 or SHA3-224, as a SignatureMethod or a DigestMethod, is refused (`STS-KEYS-0275`) unless `saml.acceptedSignatureAlgorithms` or `saml.acceptedDigestAlgorithms` names it. Naming it accepts it, still recorded as weak, and the service logs a warning once (`STS-KEYS-0276`). SHA-1 is not admitted by a list: product refuses it whatever the lists say.

**A configured signing list is a preference.** Its first usable algorithm becomes the default, and discovery publishes the list in that order.

**A specification's default still wins.** A client that registered no ID Token algorithm gets RS256, as OpenID Connect requires, whatever the list puts first. FAPI 1.0 Advanced keeps PS256 or ES256.

**A signature outside an accept list is refused before any key is used.** A signature the realm is asked to make outside its signing list is refused too, unless a setting chose the algorithm. Then the realm signs with its default and says so once in its log (`STS-KEYS-0178`).

**Some writes are refused**, so a realm cannot lock itself out:

- A list may not name an algorithm twice (`STS-KEYS-0189`).
- An accept list must include what the realm signs with, or it would refuse its own tokens (`STS-KEYS-0190`). Where no signing list is set, that means RS256 on JOSE and XML.
- A setting that names one algorithm, such as `saml.signatureAlgorithm`, must name one in its list (`STS-KEYS-0192`). To change both, send them together with `POST /admin-api/config/set-many`.

**The family switches still apply.** Listing an algorithm does not turn its family on. `keys.postQuantumSigning` and `keys.eddsaSigning` cover JOSE, and `keys.postQuantumSigning` also covers HTTP signatures that use a JWS name. Neither changes passkeys, XML, TLS or certificates.

## Signing post-quantum only

`keys.pqcOnly` narrows the JOSE, COSE, XML and Data Integrity signing lists to their post-quantum algorithms, or to all of them where a list names none.

- **RS256 stays for ID Tokens**, because OpenID Connect Discovery requires it. It is used only for a client that registered it or registered no algorithm.
- **What the realm accepts does not change**, so a classical client assertion still verifies.
- **Certificate algorithms and DKIM do not change.** XML signatures need a post-quantum key, which only a realm in the `hybrid-groups` signer model holds.

> **Warning:** a relying party that cannot verify ML-DSA cannot read what the realm signs. Every [Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms) can. A relying party outside that set may not, so try `keys.pqcOnly` in a test realm first.

`keys.pqcOnly` cannot be on while `keys.postQuantumSigning` is off.

## Hybrid COSE signatures

A realm can sign a COSE_Sign1 with a hybrid of ML-DSA and a classical algorithm:

| Algorithm | COSE (provisional) | Halves |
|---|---|---|
| `ML-DSA-87-ES384` | -57 | ML-DSA-87 and ECDSA P-384 |
| `ML-DSA-65-ES384` | -56 | ML-DSA-65 and ECDSA P-384 |
| `ML-DSA-65-ES256` | -55 | ML-DSA-65 and ECDSA P-256 |
| `ML-DSA-44-ES256` | -54 | ML-DSA-44 and ECDSA P-256 |
| `ML-DSA-44-Ed25519` | -58 | ML-DSA-44 and Ed25519 |

A signature verifies only when both halves do. The draft's two older composites, `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`, are JOSE only: no draft gives them a COSE identifier. They follow [draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/), whose COSE identifiers IANA has not yet assigned. The identifiers are provisional, and a later draft may change them.

**Nothing signs with a hybrid until you choose one.** To turn one on:

1. Keep `keys.postQuantumSigning` on. While it is off, a hybrid COSE signature is refused (`STS-KEYS-0282`), whatever the list says.
2. Name the hybrid in `cose.algorithms`, for example `ML-DSA-87-ES384,ES256`. An empty list never signs with a hybrid, and a list that leaves it out refuses it (`STS-KEYS-0186`).
3. If `cose.acceptedAlgorithms` is set, include the hybrid there too, or the write is refused (`STS-KEYS-0190`).

The hybrids sign `vc+cose` credentials and presentations from the [VC API](vc-api.md#issuing)'s `cose-ml-dsa-87-es384`, `cose-ml-dsa-65-es384`, `cose-ml-dsa-65-es256`, `cose-ml-dsa-44-es256` and `cose-ml-dsa-44-ed25519` issuers (and ML-DSA from `cose-ml-dsa-87`, `cose-ml-dsa-65` and `cose-ml-dsa-44`, on the same terms). Each signs with a key of the VC API's own, named by its `did:jwk`. The key is derived from the VC API's P-384 key, so it is the same in every worker and node and never rotates. A `vc+cose` credential signed with a hybrid verifies on the same realm while `keys.postQuantumSigning` is on.

A **credential status list in CWT form** is signed with the key and algorithm the credentials are, `oid4vci.credentialSigningAlgorithm`. When that is a hybrid, the CWT is signed with it too: choosing it for the credentials counts as choosing it here, so an empty `cose.algorithms` does not refuse it, but a list that names other algorithms does. An algorithm with no COSE identifier (SLH-DSA, or `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`) leaves the list in JWT form only, and a request for the CWT is answered 406 (`STS-VC-0189`). The list is never signed in another algorithm instead.

**mdoc** never signs with a hybrid, because ISO/IEC 18013-5 fixes its algorithm list.

Passkeys have their own hybrid settings: see [Hybrid (composite) passkeys](passkeys.md#hybrid-composite-passkeys).

## What is published

Discovery, the authorization server document, the JWK Set, OpenID4VCI metadata and the Entity Configuration all follow these settings. A signing list narrows what the realm says it signs with and which keys it publishes. An accept list narrows what it says it accepts.

**SAML metadata** carries `<alg:SigningMethod>` and `<alg:DigestMethod>` from the [SAML V2.0 Metadata Profile for Algorithm Support](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-metadata-algsupport-v1.0-cs01.html). They say what this realm can verify, strongest first, and never a weak method. A partner that does not know the profile ignores them. Turn them off with `saml2.publishAlgorithmSupport`.

## Related

- [Post-quantum JWT signatures](post-quantum-jwt-signatures.md) for ML-DSA on access tokens and ID tokens, step by step and in a video
- [Certificate authority](pki.md) for `pki.signatureAlgorithm`, which chooses what the CA issues with
- [PKI use cases](pki-use-cases.md) for how a certificate is validated
- [Error codes](error-codes.md) for what each refusal means
