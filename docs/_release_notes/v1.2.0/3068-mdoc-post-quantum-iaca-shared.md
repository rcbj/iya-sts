---
title: "A post-quantum mdoc is accepted by every worker as soon as it is issued"
kind: fixed
issue: 3068
pr: 3069
---

With request workers, the ML-DSA-87 Issuing Authority CA and the post-quantum
document signer an mdoc issuance mints could stay in the worker that minted
them, when that worker's view of the realm's keys was a generation behind. A
presentation of the new mdoc answered by another worker was then refused as
not chaining to `oid4vp.mdocTrustAnchors`. The new certificates now reach every
worker and the store whatever that worker's view.
