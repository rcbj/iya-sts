---
title: "Stored encrypted values are held to the whole AES-GCM tag"
kind: security
issue: 2404
pr: 2408
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
A value encrypted at rest under a data encryption key, and a data encryption
key wrapped under the key-encryption key, are now opened only with a full
128-bit AES-GCM authentication tag (ASVS 5.0.0 11.3.3). A shorter tag is
refused before the value is deciphered, under `STS-KEYS-0254`. This service
has only ever written 128-bit tags, so every stored value still opens.
