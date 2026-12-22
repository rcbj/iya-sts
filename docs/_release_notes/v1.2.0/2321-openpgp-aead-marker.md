---
title: "An OpenPGP key that gets no AEAD is marked"
kind: added
issue: 2321
pr: 2333
---

Mail encrypted to a person's classical OpenPGP key is a version 2 SEIPD
packet (AEAD, RFC 9580) only when the key advertises SEIPD version 2 in its
self-signature; otherwise it is a version 1 SEIPD packet (CFB with a
modification detection code). That is unchanged. What is new is that the
portal's **OpenPGP and S/MIME** tab and an administrator's view of the
person's key now say so when the key does not advertise version 2, and that
`GET /account-api/openpgp` and `GET /admin-api/openpgp` carry `key.aead`
(`true` or `false`), read from the stored key each time. A post-quantum
(RFC 9980) key is always `true`. A newer OpenPGP key that advertises SEIPD
version 2 turns AEAD on. See
[OpenPGP keys and encrypted mail](openpgp.md#encrypted-mail) (ASVS 5.0.0
11.3.5).
