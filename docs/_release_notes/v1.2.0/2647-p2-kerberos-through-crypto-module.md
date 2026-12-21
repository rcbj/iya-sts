---
title: "Kerberos cryptography through the crypto module"
kind: changed
issue: 2647
pr: 2649
---

Every Kerberos cryptographic operation (encryption and decryption under
RFC 3961, 3962, 8009 and 4757, keyed checksums, string-to-key, random keys
and values, and constant-time comparison) is now made through
`common/crypto.js`. The KDC, the acceptor, FAST, PKINIT, S4U, cross-realm
trusts, stored keys, WS-Trust's Kerberos tokens, and the codecs that make GSS
tokens and PAC signatures no longer reach the RFC 3961 engine themselves. The
Kerberos byte utilities moved out of the hand-written primitives into a module
of their own, so the primitives file holds only cryptography. Nothing changes
on the wire: each operation computes in the same engine as before.
