---
title: "A token signed before its post-quantum key rotated is accepted again"
kind: fixed
issue: 3067
pr: 3069
---

When a realm's ML-DSA or SLH-DSA JOSE signing key rotated, the old key stayed
in the JWKS through its grace, but this service refused every token the old
key had signed. A retired post-quantum key now verifies this service's own
tokens through its grace, as a retired RSA or curve key does.
