---
title: "ECDSA, EdDSA and sized RSA TLS server certificates"
kind: added
issue: 2681
pr: 2682
---
`tls.certificateAlgorithms` takes `rsa-2048`, `rsa-3072`, `rsa-4096`,
`ec-p256`, `ec-p384`, `ec-p521`, `ed25519` and `ed448` beside `rsa` and the
three ML-DSA levels. Every certificate is a leaf of the TLS Issuing CA, and
OpenSSL serves the one matching the signature algorithms the client offered:
with `ec-p384,ml-dsa-87`, a client offering only ECDSA P-384 gets the P-384
certificate and one offering only ML-DSA-87 gets the ML-DSA-87 one. The
default is still `rsa`.

OpenSSL holds one certificate per key type, so a list may name at most one
RSA size and one ECDSA curve; two stop the service at startup
(`STS-TLS-0103`).

A custom listener chooses its issued certificates with a new definition
member, `certificateAlgorithms` (an array or a comma-separated string,
`["ec-p256"]` by default, only without `certificateFile`). Each algorithm
gets its own leaf, issued and renewed on its own.

SLH-DSA, composite ML-DSA, Brainpool, DSA and RSA-PSS-only keys are not
offered; [Post-quantum server
certificates](tls.md#post-quantum-server-certificates) says why, and
[Listeners](listeners.md) has the new member.
