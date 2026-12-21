---
title: "Cryptography: the post-quantum tab reads each signature surface from the signature policy"
kind: fixed
issue: 2755
pr: 2758
---

The **Post-quantum readiness** tab of **Cryptography** (`/admin/crypto-metadata`)
listed its signature surfaces by hand, and the list was out of date. It said
access tokens were always RS256, and that DPoP proofs, every XML signature,
X.509 certificates, verifiable credentials and WebAuthn were classical only.
In fact each of them can sign or accept ML-DSA, SLH-DSA or a composite
algorithm. It also said there were six composite algorithms; there are seven.

- **Signatures, surface by surface** is now read from the realm's signature
  policy and from the choice each signer makes. This is the same answer
  **Algorithms, by surface** draws. Each surface is **in force** (the realm
  signs with a post-quantum or composite algorithm there now), **available**
  (one is available or accepted, or the other party chooses), or
  **classical**. Each row also shows what the realm signs with now, the
  post-quantum algorithms the surface takes, and the settings that decide
  it. There is one row for each XML surface.
- `GET /admin-api/crypto`'s `postQuantum.signatures` rows carry the same
  members: `key`, `state` (`in-force`, `available` or `classical`, where it
  used to be `pq` or `classical`), `inForce`, `postQuantum` and `settings`.
- The composite count is read from the algorithm table.
- **Key establishment, surface by surface**: the TLS row names the ML-KEM
  hybrid groups that `tls.groups` holds. It no longer assumes the default.
  A new row shows which XML surfaces enable a composite ML-KEM
  (`<surface>.xmlComposites`).

See [Endpoints](endpoints.md) and
[Post-quantum migration](post-quantum-migration.md).
