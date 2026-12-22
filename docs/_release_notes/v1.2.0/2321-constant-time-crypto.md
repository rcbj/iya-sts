---
title: "Constant-time comparisons and a native X25519 for X-Wing"
kind: security
issue: 2321
pr: 2335
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

Every constant-time comparison of a secret, MAC or digest now computes an
HMAC-SHA256 of each side under a random key made once per process and
compares the two 32-byte results, so the comparison itself takes the same
time whatever the lengths of the values and wherever they differ (ASVS
5.0.0 11.2.4). The audit log's integrity check compares its row and head
checksums that way, as do a client secret written to an application, the
RFC 7592 client update's `client_secret` and SCIM's Basic credential
check. X-Wing (`HPKE-10`, ML-KEM-768 + X25519) in the post-quantum engine
now computes its X25519 exchange and its SHA3-256 combiner with the
runtime's OpenSSL instead of JavaScript; the keys, ciphertexts and shared
secrets are unchanged.
