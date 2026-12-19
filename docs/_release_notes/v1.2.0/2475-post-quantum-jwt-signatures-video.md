---
title: "Post-quantum JWT signatures: ML-DSA on access tokens and ID tokens, in a video"
kind: added
issue: 2475
pr: 2477
---

A new page, [Post-quantum JWT signatures](post-quantum-jwt-signatures.md),
shows the two settings that sign with ML-DSA: the realm's
`keys.signingAlgorithms` for access tokens, and an application's
`oauthIdTokenSignedResponseAlg` for its ID tokens. A narrated video runs the
authorization code flow from idptools.com and verifies both tokens there,
signature and claims, including the `at_hash` an ML-DSA ID token carries.
