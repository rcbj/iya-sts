---
title: "The S/MIME coverage note names AuthEnvelopedData"
kind: fixed
issue: 2274
pr: 2314
---

The specification table's note for S/MIME 4.0 (RFC 8551) now says
what outbound mail sends: a CMS AuthEnvelopedData (RFC 5083) under
AES-256-GCM (RFC 5084) by default, and an EnvelopedData under
AES-256-CBC only when `mail.smimeContentEncryption` is `aes256-cbc`.
RFC 5083 and RFC 5084 are entries of their own, linked from the
OpenPGP and S/MIME endpoints. Signed S/MIME and decryption stay
absent: this service never receives encrypted mail. See
[OpenPGP and S/MIME](openpgp.md#encrypted-mail).
