---
title: "ES384 is the default classical signing algorithm"
kind: changed
issue: 2529
pr: 2530
---

A new install signs with ES384 (ECDSA P-384, the classical signature NSA's
CNSA 1.0 names) where it signed with RS256 or ES256: access and refresh
tokens (`oauth2.accessTokenSigningAlg`), `signed_metadata`
(`oauth2.signedMetadataAlgorithm`), the WS-Trust JWT
(`wstrust.jwtAlgorithm`), policy exports (`pki.policyExportAlgorithm`), OpenID4VCI credentials and
status lists (`oid4vci.credentialSigningAlgorithm`), OpenID4VP request
objects (`oid4vp.requestObjectSigningAlgorithm`), OpenID Federation
statements (`oidfed.signingAlg`) and the DID keys a realm makes for a person
(`did.personKeyAlgorithm`). The KDC's PKINIT key is EC P-384
(`krb5.pkinitKdcKeyAlgorithm`, `ec-p384`), and a new certificate authority
is built with an EC P-384 key (`pki.keyAlgorithm`, `ec-p384`), except the
TLS listeners' and SCEP's Issuing CAs, which stay RSA-3072 until each moves
on its own. A key pair issued with no key type named follows its Issuing
CA, so it is EC P-384 too: ask for `rsa-3072` where a relying party needs
RSA.

**An upgraded install keeps what it signed with.** `upgrade-1.1.0.sql`
(PostgreSQL and MariaDB) stores each of the ten signing settings
(`ssf.signingAlgorithm` among them) at its
1.1.x value (`default`, `RS256`, `ES256`, `ec-p256`) where no value is
stored, so relying parties, receivers, wallets and federation members that
pinned an algorithm keep verifying; move each when they are ready.
`pki.keyAlgorithm` is not stored: it is read only when an authority is
built, so existing authorities keep their keys, and a realm created after
the upgrade gets an EC P-384 branch under the existing Root.

Unchanged by design: an ID Token is RS256 unless the client registers
another algorithm (OpenID Connect Core 3.1.3.7), and RS256 stays in every
`keys.signingAlgorithms` list. `oid4vp.x509SigningAlgorithm` stays ES256
(OpenID4VC HAIP requires a wallet to accept it), `oauth2.httpSignatureResponseAlg`
stays ES256 (FAPI 2.0 Message Signing does not allow ES384), Security Event
Tokens stay RS256 (`ssf.signingAlgorithm`: the CAEP Interoperability
Profile 1.0 requires it), the SCEP RA key
stays RSA (RFC 8894 key transport) and DKIM has no ECDSA. A realm whose
`keys.signingAlgorithms` leaves ES384 out signs with its first listed
algorithm instead, logged once (`STS-KEYS-0178`). Under FAPI 1.0 Advanced
access tokens are still PS256.
