---
title: "The certificate authority's keys are sealed in memory between uses"
kind: security
issue: 2361
pr: 2386
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
The private keys of the certificate authority hierarchy (the Root, each
Intermediate and Issuing CA, and their post-quantum alternative keys) are
now held sealed in each process's memory, encrypted under a key that process
makes at random for itself, and unsealed only for the certificate, CRL or
OCSP answer that needs one: into a `KeyObject` for an RSA, EC or EdDSA key,
into raw bytes for an ML-DSA or composite key, which are zeroed once the
signature is made. An unsealed key is kept for `keys.caKeyIdleS` (60 seconds;
0 unseals it for every signature) after its last use, so an OCSP responder
answering many requests unseals once, and is then sealed again by the
per-process `keys.memory-residency` job or at its next use. Issuing a
certificate and signing a CRL or an OCSP answer no longer make any PEM text of
a CA key, and the hierarchy's row is written to the store from bytes that are
zeroed once sealed. A key in an HSM is unchanged. See
[Keys in memory](key-management.md#keys-in-memory).
