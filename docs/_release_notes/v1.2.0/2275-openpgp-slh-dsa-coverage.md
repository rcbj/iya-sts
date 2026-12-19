---
title: "The OpenPGP coverage notes name SLH-DSA"
kind: fixed
issue: 2275
pr: 2315
---

The specification table's notes for OpenPGP (RFC 9580) and
post-quantum OpenPGP (RFC 9980) now say that standalone
SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-256s
(algorithm ids 32, 33 and 34) are read and verified on a v6 key.
`openpgp.minRsaBits` no longer describes SLH-DSA as refused.
This service still does not generate an RFC 9980 key and does not
sign OpenPGP messages. See
[OpenPGP and S/MIME](openpgp.md#settings).
