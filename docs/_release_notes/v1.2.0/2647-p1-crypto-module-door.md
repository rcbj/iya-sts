---
title: "Key generation, canonicalization and the time-stamp check pass through the crypto module"
kind: changed
issue: 2647
pr: 2650
---
More of the service's cryptography is now performed through its one
cryptographic module: the key pairs made for enrolled, SPIFFE, mdoc and TLS
client certificates, a realm's and a credential signer's post-quantum JOSE
keys, the RDF canonicalization under Data Integrity proofs, and the check of
an RFC 3161 time-stamp token's signature in passkey evidence records. The
pages that name algorithms read the engines' tables the same way. Each
operation computes exactly what it did before, with the same algorithms and
the same answers. The [cryptographic inventory](crypto-inventory.md) lists
eight fewer files that perform cryptography outside the module.
