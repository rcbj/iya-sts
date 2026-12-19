---
title: "A GNAP key proof by a post-quantum key is accepted"
kind: fixed
issue: 2709
pr: 2953
---

A GNAP client key given as a post-quantum `AKP` JWK was refused by every
proofing method, although the algorithms were advertised and documented.
ML-DSA, SLH-DSA and the composite ML-DSA keys now prove a request by
`httpsig`, `jwsd` and `jws`, and by `mtls` when the client certificate
carries the same key. Such a key may also be given as a `cert`, an X.509
certificate holding it. With `keys.postQuantumSigning` off, a `jwsd` or `jws`
proof in a refused algorithm now gets the policy's own error code, not
"the signature does not verify".
