---
title: "The peer RSA floor is a setting, and an upgrade keeps 2048"
kind: fixed
issue: 2479
pr: 2497
---
The 3072-bit peer RSA floor of #2461 was a constant behind the process's
mode, and refused things 1.1.x accepted with no way back. It is now
`keys.peerRsaMinBits` (per realm, 3072 in product, 2048 in development,
never below 2048), and the 1.1.0 upgrade scripts store 2048 for an upgraded
installation. WebAuthn passkeys and attestation certificates, and this
service's own keys, are held to 2048 in every mode. The grandfather waiver
has its own setting, `keys.peerRsaHonourGrandfathered`, which follows
`saml.xmlSignatureRsaHonourGrandfathered` until set, and a registered key is
honoured until the realm's record is made. PKINIT's group 14 refusal names
the groups a client may retry with.

The floor now also applies to RS256 and PS256 tokens. Until this change
those were held only to 2048 bits, so in product a partner's 2048-bit
client assertion, request object or ID Token was still accepted. Such a key
is now refused (`STS-KEYS-0274`) unless it is grandfathered or
`keys.peerRsaMinBits` is 2048. Google's instance identity tokens, which
the GCP node attestor verifies, are held to 2048.
