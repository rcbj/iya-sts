---
title: "Revoking a live signing certificate rotates to the next key"
kind: fixed
issue: 1392
---

Revoking the certificate of a realm's current signing key now queues
`signing.rotate-now` for that unit. The published next key signs as soon
as the run finishes, the revoked certificate stays in the JWKS and the
metadata until the tokens it signed have expired, and a new next key is
published. Revoking the next key's certificate replaces that next key and
leaves the current signer as it is. A pinned certificate is not rotated.
A unit whose signer is a pinned key is not given a generated next key, and
one minted before the pin is dropped. A next key whose certificate is
revoked is never promoted, by this rotation or the hourly one: it is
replaced. Revoking a live certificate that is already on the list queues
the rotation again.

Every advertised algorithm is published with a current certificate and a
next one. The next key is minted when the key set is made, in every mode,
including development, where the hourly rotation stays off. A unit added
later (a post-quantum algorithm, BBS, a signer group) is given its next
key when it is made.

The reason on the CRL is the one chosen on
[the certificate authority page](pki.md). Sessions are not ended. The
emergency rotation on [the keys page](pki.md#signing-key-generations-and-the-crypto-metadata-document)
is unchanged: it discards the published next key, drops the old keys at
once and signs everybody out.
