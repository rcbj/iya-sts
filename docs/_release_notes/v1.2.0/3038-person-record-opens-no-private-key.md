---
title: "Verifying an assertion a person signed no longer unseals their private keys"
kind: security
issue: 3038
pr: 3047
backport: "1.1.x"
---
Reading a person's assertion record opened every sealed private key that
person held. The RFC 7523 grant reads that record to check an assertion a
person signed, so each such token request decrypted all of the person's
stored private keys in the worker that served it, though the check uses
only public keys and certificates (ASVS 5.0.0 11.7.2).

The record now has public halves only, for every reader: the token
endpoint's RFC 7523 and RFC 7522 grants, the portal's signing-key page, the
person's credentials page in the console, and the `/admin-api/pki` issue, revoke and upload operations, which now only
check that the person exists. A sealed private key is opened only when a key
pair is written or revoked, to learn which key pair it belongs to.
Nothing an administrator or a person sees changes.
