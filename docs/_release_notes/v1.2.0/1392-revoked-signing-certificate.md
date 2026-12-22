---
title: "Revoking a live signing certificate rotates to the next key"
kind: fixed
issue: 1392
pr: 2750
---

Revoking the certificate of a realm's current signing key now queues
`signing.rotate-now` for that unit. The published next key signs as soon
as the run finishes if its own certificate is not revoked, and a new next
key is published. If the next key's certificate is revoked too, both keys
are replaced, and both serials stay on the CRL. The same revoke handled
twice, or on two nodes at once, still rotates once. Revoking the next key's certificate replaces that next key and
leaves the current signer as it is. A pinned certificate is not rotated.
A unit whose signer is a pinned key is not given a generated next key, and
one minted before the pin is dropped. A next key whose certificate is
revoked is never promoted, by this rotation or the hourly one: it is
replaced. Revoking a live certificate that is already on the list queues
the rotation again.

A key whose certificate an administrator revoked is never given a new
certificate: it goes on publishing the revoked one until its grace ends.
Revoking a credential-signing certificate on the certificate authority
page moves that credential family to a new key, whatever the reason. A
revoke with the reason `certificateHold` rotates for good: releasing the
hold does not make the old key current again. Two request workers minting
the same next key at once now agree on one, and a revoked next key is
replaced in a single step. A rotation is agreed the same way before it is
used, so one that races another process's change is built again on that
change rather than lost, and is recorded as a rotation only once it is in
place.

Every advertised algorithm is published with a current certificate and a
next one. The next key is minted when the key set is made, in every mode,
including development, where the hourly rotation stays off. A unit added
later (a post-quantum algorithm, BBS, a signer group) is given its next
key when it is made. In development this adds about 120–160 ms per realm
to the first request that makes its keys.

What happens to the old key depends on the revocation's reason. Revoked
for `keyCompromise`, it leaves the JWKS and the metadata at once, every
refresh token and access token it signed is refused (introspection and
UserInfo included), every session holding one of them is ended as a
sign-out ends it (CAEP `session-revoked` and back-channel logout), and RISC
receivers are sent `sessions-revoked` for each person, so they sign in
again. A retired key still in its grace is withdrawn the same way. Revoked
for any other reason, the key stays published so active sessions keep
working while their tokens are refreshed under the new key, but for no
longer than the new setting `signing.revokedKeyGraceLimitHours` (24 hours
by default). After that the hourly `signing.retire` job withdraws it and
ends the sessions still holding its tokens. A failure to end a session or
send a signal is logged with `STS-KEYS-0299`, and a key that could not be
withdrawn at once with `STS-KEYS-0300`; neither undoes the revocation.
Keys that sign only verifiable credentials are out of scope and keep their
grace. The token register now records the id of the key each token was
signed with; no token is kept.

The reason on the CRL is the one chosen on
[the certificate authority page](pki.md). The
emergency rotation on [the keys page](pki.md#signing-key-generations-and-the-crypto-metadata-document)
is unchanged: it discards the published next key, drops the old keys at
once and signs everybody out.
