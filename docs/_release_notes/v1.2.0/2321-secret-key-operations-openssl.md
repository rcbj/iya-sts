---
title: "Every post-quantum and X25519/X448 secret-key operation runs on OpenSSL"
kind: security
issue: 2321
pr: 2383
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
Six operations on a private or session key still ran in a JavaScript
library whose arithmetic is not constant time, and now run on Node.js's
OpenSSL (ASVS 5.0.0 11.2.4):

* **OpenPGP mail to a post-quantum key** (ML-KEM-768+X25519 or
  ML-KEM-1024+X448): the message's ephemeral X25519 or X448 key and its
  shared secret.
* **OpenPGP mail to a classical X448 key** (RFC 9580 algorithm 26): the
  ephemeral X448 key and the wrapped session key. OpenPGP.js still chooses
  the cipher suite and writes the encrypted data, so the message is the one
  it wrote before; mail to X25519, ECDH and RSA keys is unchanged.
* **OpenPGP mail sealed with AES-OCB**: a message to a key that asks for
  SEIPD v2 and whose cipher suite comes out as OCB (one listing only
  AES-OCB, or no suite at all) was encrypted by OpenPGP.js with a
  table-driven JavaScript AES. The encrypted data packet is now sealed on
  OpenSSL, at the same AES size and chunk size, so the recipient sees the
  same packets as before. Mail sealed with GCM, EAX or the older SEIPD v1
  already used OpenSSL and is unchanged. OCB is not in OpenSSL's FIPS
  provider, so on a Node.js running in FIPS mode such mail is not sent
  (`STS-OPENPGP-0041`) rather than encrypted in JavaScript.
* **ML-DSA and ML-KEM key generation from a seed**: the expanded private
  key is no longer computed. Signing and decapsulation hand OpenSSL the
  seed, which is how these keys are stored, and a key stored in the
  expanded form before still signs and decapsulates.
* **X-Wing** (`HPKE-10`, `HPKE-11`): the expansion of its 32-byte private
  key, and the ML-KEM half, which now takes its seed.
* **The composite ML-KEM and composite ML-DSA engine** behind the PKI
  workbench and the PKINIT KEM table: the classical halves' key
  generation, public keys, ECDH and X25519/X448 agreement and signatures,
  and the composite KEM's SHA3-256 combiner.

Keys, ciphertexts, signatures and encrypted messages are in the same
formats as before, so recipients' existing keys and everything already
issued or stored keep working. The ECDSA half of a composite signature
made by that engine is now always written with the low `s` value, and is
no longer deterministic: signing the same message twice with the same key
gives two different signatures, both valid, where the JavaScript library
used RFC 6979's deterministic nonce. What is still computed in JavaScript,
and why, is a new table on the
[Cryptographic inventory](crypto-inventory.md) page.

**Upgrading.** Nothing to run.
