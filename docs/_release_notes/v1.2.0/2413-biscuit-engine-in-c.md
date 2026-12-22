---
title: "GNAP biscuit tokens run on this service's own Biscuit v3 engine"
kind: security
issue: 2413
pr: 2421
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

The GNAP `biscuit` access token format (RFC 9767 section 5.3.2) now runs on
this service's own implementation of Biscuit v3, written in C and built into
the image, in place of the `@biscuit-auth/biscuit-wasm` package. Its block
signatures are made and checked by OpenSSL (Ed25519 and ECDSA P-256), the
same library that makes every other signature here, where the package signed
inside WebAssembly with no way to hand the signature to anything else (ASVS
5.0.0 11.2.1). Every authorization of a presented biscuit still runs under a
limit on facts, iterations and time, and the time limit now works.

The tokens are unchanged: the same Datalog, the same root key at
`/gnap/keys`, the same revocation identifiers. A biscuit minted before the
upgrade is accepted after it, and any Biscuit v3 implementation reads the
tokens this service mints. A token from elsewhere that calls an `extern::`
host function, or uses regular-expression syntax outside the supported
subset (backreferences, look-around), is refused. The engine is tested against the official Biscuit
samples and against the reference implementation, under AddressSanitizer and
UBSan, and fuzzed.

**Upgrading.** Nothing to run. `@biscuit-auth/biscuit-wasm` is no longer a
dependency of the service. See [GNAP](gnap.md#access-token-formats).
