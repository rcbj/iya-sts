---
title: "Cryptography: the post-quantum tab shows what each surface signs with now, outside the default settings too"
kind: fixed
issue: 2767
pr: 2769
---

In some configurations, **Signatures, surface by surface** on the
**Post-quantum readiness** tab of **Cryptography** (`/admin/crypto-metadata`)
showed an algorithm as **in force** that the realm refused or replaced, or
left out one it used. What the realm signs with has not changed, only what the
tab and `GET /admin-api/crypto` say about it.

- **JWKS**: `keys.signingAlgorithms` withdraws the post-quantum keys it does
  not list, and the row now leaves them out.
- **OpenID4VP request objects**: an algorithm that
  `oid4vc.walletCompatibility` or the signature policy refuses is no longer
  shown as in force.
- **OpenID Federation**: the row shows the algorithm of the current Entity
  Key. A change to `oidfed.signingAlg` applies to the next key.
- **HTTP message signatures**: the row shows `oauth2.httpSignatureResponseAlg`
  itself. `keys.signingAlgorithms` and `keys.pqcOnly` do not apply to it.
- **mdoc**: the row follows `cose.algorithms`, and includes the composite
  algorithms that `oid4vci.mdocSigningAlgorithm` can choose.
- **XML**: while a surface's post-quantum key has no certificate, the row
  shows the algorithm the surface signs with until then, and says so. The
  algorithms a surface accepts now count as **available**.
- **X.509 and SPIFFE**: composite algorithms are no longer listed as available
  for a realm's hierarchy, which cannot be built with one. The SPIFFE row
  shows the keys of the authority that signs an SVID, including the
  alternative key of a hybrid hierarchy, not the SVID's own key.

See [Post-quantum migration](post-quantum-migration.md).
