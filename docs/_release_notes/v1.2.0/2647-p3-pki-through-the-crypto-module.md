---
title: "The certificate authority's cryptography goes through the crypto module"
kind: changed
issue: 2647
pr: 2652
---

The certificate authority (`common/pki.js`, `pki_revocation.js` and
`pki_authoring.ts`) no longer calls the X.509, key-material and
post-quantum engines itself: every certificate it issues, every CRL and
OCSP response it signs, every chain and PKCS#10 request it verifies and
every key it generates or exports is a call of `common/crypto.js`, which
forwards to the same engine with the same arguments. Across the service, a
key's export, a certificate's signature check and a pkijs CRL, OCSP or
PKCS#10 signature are no longer called as methods on the objects
themselves, but through named `crypto.js` functions; a new test,
`tests/crypto_object_methods.js`, keeps it so. Nothing an operator or a
client sees changes: the certificates, CRLs and OCSP answers are the same,
and a CA key held in a hardware security module signs as before.
