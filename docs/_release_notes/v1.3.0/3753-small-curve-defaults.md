---
title: "Defaults stop selecting P-256, Ed25519, X25519 and bbs-2023"
kind: behaviour-change
issue: 3753
pr: 3754
---

A new install, and an upgraded install that never stored the old value,
no longer selects the algorithms the 30 December 2026 US government
joint statement says to migrate away from. Each one stays in the allowed
values, so an operator can name it again. RSA, P-384, P-521, Ed448, X448
and a hybrid whose classical half is one of those stay in the defaults.
There is no upgrade script: a realm that saved the old list keeps it.

**What a default no longer names.** P-256 (ES256 and the NIST P-256
names), Ed25519, X25519, and a hybrid whose classical half is one of
those, including X25519MLKEM768, SecP256r1MLKEM768, ML-DSA-44-ES256,
ML-DSA-65-ES256, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519, ML-DSA-65+Ed25519
and ML-KEM-768+X25519. DSA and the deprecated finite-field groups were
already absent. `tls.groups` is `SecP384r1MLKEM1024 / X448:P-384:P-521`.
`tls.signatureAlgorithms` is ML-DSA, then ECDSA on P-384 and P-521,
Ed448, and RSA. An empty TLS list still means node's `auto`, which
offers X25519MLKEM768 and finite-field groups. See
[TLS](tls.md#post-quantum-support).

**What stays, and until when.** Ed448 and X448 are in the statement's
category of prime-field curves other than P-384 or P-521. NIST does not
deprecate a curve of 384 bits or larger, Ed448 included, until after
31 December 2028, so they stay. P-384, P-521 and RSA stay on that same
date. An empty acceptance list still verifies a signature it already
would, a small-curve one included, through 31 December 2027. bbs-2023
is the exception, below.

**Passkeys.** `webauthn.algorithms` requests ML-DSA-87, ML-DSA-65,
ML-DSA-44, ES384 and RS256. It no longer requests or accepts ES256 or
EdDSA until the list names them, so a passkey already enrolled with one
of those stops signing in until an administrator adds the name. See
[Passkeys](passkeys.md#algorithms-classical-and-post-quantum).

**mdoc.** `oid4vci.mdocSigningAlgorithm` is ML-DSA-87. There is no
classical mdoc algorithm on P-384. `keys.postQuantumSigning` is already
on, so the credential is offered and signed that way, and ES256 and
ESP256 stay in the offer after it. A stock ISO/IEC 18013-5 wallet will
not verify ML-DSA-87. Set the algorithm to ES256 for one that must. See
[OpenID4VCI](oid4vci.md#post-quantum-support).

**bbs-2023.** A pairing-based Data Integrity suite is signed only where
`vc.cryptosuites` names it, and accepted only where
`vc.acceptedCryptosuites` names it. Empty, the default, leaves every
other suite as it was and does not sign or accept bbs-2023. To allow
bbs-2023 and keep the other suites, the list has to name bbs-2023 and
those suites. An `ldp_vc` credential is not issued until the signing
list names it. See
[Verifiable credentials](verifiable-credentials.md).

**zcap.** `gnap.zcapCryptosuite` is `mldsa44-jcs-2024`. That suite is a
First Public Working Draft. A zcap already issued under
`eddsa-jcs-2022` is refused until it expires, unless the setting is put
back. See [GNAP](gnap.md#zcap-proof-suites).

**SPIFFE.** `spiffe.x509KeyType` and `spiffe.jwtKeyType` are `ec-p384`,
so a JWT-SVID is ES384. SPIRE and the X509-SVID specification recommend
P-256, which stays selectable. See [SPIFFE](spiffe.md).

**Other defaults.** `oauth2.eddsaCurve` is Ed448, and it is used only
when EdDSA is chosen (`keys.eddsaSigning` stays off).
`oauth2.httpSignatureResponseAlg` and `oid4vp.x509SigningAlgorithm` are
ES384. `oauth2.requestObjectEncryptionCurve` is P-384. An OpenID Connect
federation relationship's encryption key is `ec-p384`.
`oid4vp.responseEncryptionKeyAlgs` is `HPKE-12-KE,ECDH-ES`: ML-KEM-1024
with P-384, then the P-256 key OpenID4VC HAIP requires. X-Wing
(HPKE-10-KE) stays selectable. An SSH user certificate authority no
longer signs `ssh-ed25519` or `ecdsa-sha2-nistp256` unless the list
names them. The line published for `TrustedUserCAKeys` is
`ecdsa-sha2-nistp384`. A list that names only `ssh-mldsa-65` still
publishes `ssh-ed25519`. An EST server key with no `keyAlg` is
`ec-p384`; a key-encipherment profile stays `rsa-2048`. OpenPGP's
default leaves out Ed25519, P-256, X25519 and a hybrid that uses them.

**PKINIT.** The KDC's Diffie-Hellman groups are a constant, not a
setting, and still offer P-256 first, then P-384, P-521 and the RFC
3526 MODP groups. This change does not add a setting for that list. The
deprecated IKE groups 22, 23 and 24 were not in it.

**At an upgrade.** A value this service stored is kept, including a
list that still names ES256. A value never stored is read as the new
default. Put the old name back on the console, or with `POST
/admin-api/config/set`, before the upgrade where a partner, a wallet or
a passkey still needs it.
