---
title: "The certificate authority's keys are no longer held as text in memory"
kind: security
issue: 2361
---
The private keys of the certificate authority hierarchy (the Root, each
Intermediate and each Issuing CA, and their post-quantum alternative keys)
are now held in memory as node `KeyObject`s, or as raw bytes where OpenSSL
would write the key in another form, rather than as PEM text, which cannot be
wiped. So are a realm's signing key set read back from the store or adopted
from another process, and one generated in memory in development mode. A PEM
is made only when a library that takes nothing else asks for one. Every
certificate, CRL and OCSP answer is signed exactly as before. A CA key in an
HSM is unchanged: the process holds only its reference. See
[Keys in memory](key-management.md#keys-in-memory).
