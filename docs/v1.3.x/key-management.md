---
title: Key management
nav_order: 15
---

# Key management

This page is the key-management policy for iya-sts, and its inventory of keys.
It follows the lifecycle in NIST SP 800-57 Part 1. It describes product mode: in
development mode keys are made anew at every start and not rotated.

The **live inventory** is in the admin console:

* `/admin/crypto-metadata` lists every algorithm the running service performs,
  read from the code that performs it, and every key it holds.
* `/admin/keys` and `/admin/pki` list the keys and certificates of the realm.
* `GET /crypto/metadata` is the public document: every signing generation with
  its `kid`, certificate chain, validity and revocation addresses. Review it on
  your own schedule and whenever a certificate is changed. The pages are built
  from the running service, so they cannot go out of date.

The inventory below adds what those pages do not say: where each key must not
be used, and what kinds of data it may protect. The levels are those of
[Data classification](data-classification.md).

[Cryptographic inventory](crypto-inventory.md) lists every place the service
performs cryptography with those keys, and with which algorithms.

## Lifecycle

| Stage | What happens |
|---|---|
| **Generation** | Keys come from the operating system's random source. RSA keys are 3072 bits in product by default; a new certificate authority is EC P-384 (`pki.keyAlgorithm`). The service does not generate a key-encryption key: you, or your key management service, do. |
| **Distribution** | Public halves are published in JWKS, metadata and certificates. A private key leaves the service only in the reply that creates or exports it: to the person it was made for, or to a caller holding Admin Write. Data keys move between nodes wrapped, through the database. |
| **Storage** | Private keys and secrets are sealed at rest. The key-encryption key is held outside the database. In memory, `keys.plaintextRetention` sets how long a decrypted private key is kept after use, and `keys.dataKeyIdleS` how long an unused data key is. See [Keys in memory](#keys-in-memory). |
| **Use** | Each key is used only for the purposes in the inventory below. A signing unit is one use case and one algorithm. |
| **Rotation** | A new signing key is published before it signs (`signing.rotate`). Data keys rotate on a schedule and values are re-encrypted in the background. Every key's schedule is in [Rotation schedule](#rotation-schedule). |
| **Retirement** | A retired signing key is still published for what it signed, for `signing.retiredKeyGraceDays` or the longest lifetime of anything it could have signed. A superseded data key opens what it sealed and seals nothing new. |
| **Destruction** | A retired signing key is dropped and its certificate is listed as `superseded`. A superseded data key is destroyed after `keys.dataKeyRetireAfterDays`, once nothing is sealed under it. Destruction cannot be undone. |
| **Compromise** | `POST /admin-api/keys/emergency` replaces every signing key at once with no grace, revokes the old certificates for `keyCompromise`, and ends every session of the realm. Revoking one live signing certificate for `keyCompromise` withdraws that key at once, refuses the tokens it signed and ends the sessions holding them. Revoked for any other reason, it stays published for at most `signing.revokedKeyGraceLimitHours`. See [PKI](pki.md). |

See [Encryption at rest](encryption-at-rest.md) for data keys and the
key-encryption key, and [PKI](pki.md) for certificates and signing generations.
To keep the key-encryption key, or a realm's classical signing keys, inside a
hardware security module, see [Keys in a hardware security
module](hsm.md).

## Who may hold a key

* **A private key belongs to one entity.** All the nodes of one deployment count
  as one entity, and share keys through the sealed store.
* **A shared secret belongs to at most two entities.** A client secret is shared
  by the client and this service. A TOTP secret is shared by the person's
  authenticator and this service. A Kerberos service key is shared by the KDC and
  the service that holds its keytab.
* **Do not copy a key to a third party.** Export exists for migration and
  recovery. Exporting a key makes you responsible for every copy.

Where the service departs from the first rule, you can see it here. Each is an
accepted condition of this policy (ASVS 5.0.0 11.1.1), kept because the key has
to be retrievable after issue:

* The realm's signing keys and the listener certificate key can be exported by a
  caller holding Admin Write, from `/admin/keys` and `/admin/pki`. Every export is
  a second holder.
* An application's RFC 7523 or RFC 7522 assertion private key is handed once
  in the issue answer and is not stored, so one holder has it
  (`keys.retainApplicationAssertionPrivateKey` is off by default). Turn that
  setting on to keep the sealed copy on the entry; the answer then does not
  repeat it, and the service and the application both hold it. This service's
  own console, portal and debugger keys are always stored. Prefer an
  application that generates its own key and registers only the public half.
  A key already stored stays until it is replaced.
* A person's assertion key pair and a TLS client certificate's key are given
  once and not kept, so they have one holder. Before 1.2.0 a person's
  generated assertion key also stayed sealed on their entry. A copy stored
  that way stays until its key pair is revoked, replaced or expires; nothing
  deletes it on upgrade. To remove one now, revoke the key pair and issue
  another (#3036).

## Approved algorithms

These are the signature algorithms this policy approves (ASVS 5.0.0 11.6.1).
In product mode the service signs and accepts only these, and
`/admin/crypto-metadata` lists which the running realm uses.

| Family | Approved | Notes |
|---|---|---|
| RSA | RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-256, SHA-384 or SHA-512 | 3072-bit keys are generated in product. In product, a new peer key is accepted from 3072 bits in JOSE, certificates, PKINIT and XML signatures. An RSA passkey and a webauthn-attestation certificate follow `webauthn.acceptRsa2048` (off in product). PKINIT does not accept 2048-bit MODP group 14. See [Peers' RSA keys](#peers-rsa-keys) |
| ECDSA | P-256, P-384 and P-521; brainpool curves of 256 bits and more for XML | secp256k1 (ES256K) only where `keys.signingAlgorithms` or `keys.acceptedSigningAlgorithms` lists it |
| EdDSA | Ed25519 and Ed448 | Off by default (`keys.eddsaSigning`) |
| Post-quantum | ML-DSA-44, -65 and -87 (FIPS 204); SLH-DSA (FIPS 205); the ML-DSA composites | |
| HMAC | HMAC-SHA-256, -384 and -512 | For `client_secret_jwt` and shared-secret JWS |
| BBS | `bbs-2023`, on BLS12-381 (W3C Data Integrity BBS Cryptosuites v1.0) | Approved for verifiable credentials only, for selective disclosure and unlinkable presentations, which no algorithm above provides. It is not a NIST algorithm. Each realm generates its own BBS key |

Algorithms outside this table are refused in product mode, or used only where a
specification requires them and the setting that allows them is named on
`/admin/mode`.

### Peers' RSA keys

In product mode on a new installation, a new RSA key that signs something
this service verifies must be at least 3072 bits. NIST SP 800-57 puts about
128 bits of security at RSA-3072 and about 112 at RSA-2048. This applies to
JOSE (every JWS, RS256 and PS256 included, and HTTP message signatures),
certificates, PKINIT client
certificates and XML signatures: SAML 2.0 and 1.1, WS-Federation, WS-Trust,
the SAML Redirect and SimpleSign bindings, a federation partner's Response
and an RFC 7522 assertion. Development mode keeps the older behaviour: JOSE
does not apply the size check, certificates stay at 2048 bits, XML has no
floor, and PKINIT still accepts group 14.

This service's own keys stay at 2048 bits in every mode: a token it signed
and reads back, a Security Event Token from its own transmitter, and a
certificate it holds. A key made by an earlier release at 2048 bits keeps
verifying until it is rotated.

An RSA passkey and a webauthn-attestation certificate follow
`webauthn.acceptRsa2048`. It is off in product, so they are held to
`keys.peerRsaMinBits` (3072). It is on in development, and turning it on in
product restores RFC 8230's 2048, which is what Windows Hello and a TPM
attestation key are. A key under 2048 bits is refused either way.

The JOSE, certificate and PKINIT floor is the per-realm setting
`keys.peerRsaMinBits` (3072 in product, 2048 in development; never below
2048). **An installation upgraded from 1.1.x keeps 2048**:
`postgres/upgrade-1.1.0.sql` and `mariadb/upgrade-1.1.0.sql` store 2048 for
the default realm, every realm's fallback, where nothing is stored. Raise it
once your partners hold 3072-bit keys. The XML floor is the per-realm
setting
`saml.xmlSignatureMinRsaBits` (3072 in product, 0 in development). A signature
made with a smaller key is refused before any cryptography, under
`STS-KEYS-0255`. The refusal is logged once per key, with the certificate's
subject and the key's digest.

PKINIT does not agree a key over an RFC 3526 group smaller than
`keys.peerRsaMinBits`, so in product with the default it refuses group 14
(2048-bit MODP). A client that offers it is answered
`KDC_ERR_DH_KEY_PARAMETERS_NOT_ACCEPTED` with the groups it may use
(`TD-DH-PARAMETERS`, RFC 4556 section 3.2.4), and MIT and Heimdal clients
retry with one of them. Groups 15 to 18 and the elliptic curves (P-256,
P-384 and P-521) stay. Group 14 is not a stored key, so nothing
grandfathered it; `keys.peerRsaMinBits` at 2048 accepts it again.

**To accept one partner that still signs XML with a smaller key**, add that
digest (the lowercase hex SHA-256 of the key's SubjectPublicKeyInfo, as the
log line prints it) to `saml.xmlSignatureRsaExemptKeys`. Prefer that to
lowering `saml.xmlSignatureMinRsaBits`, which lowers the floor for every XML
partner of the realm and does not change JOSE, certificates or PKINIT. You
can compute the digest yourself:

```bash
openssl x509 -in partner.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

**A key already registered is grandfathered.** The job
`saml.xml-rsa-grandfather` records two passes, only where minted state
persists (product on a database store). The first, from 1.2.0, records RSA
keys under 2048 bits. The second records keys under 3072 bits: the same
certificates, plus the `jwks` and `assertion_jwks` an application stores. A
`jwks_uri` is not stored and is not recorded. A realm created on this release
is recorded empty.

Each pass reads applications' signing certificates, federation
`fedSigningCertificate`, SAML metadata trust anchors and people's stored
certificates. A truststore certificate is not in that snapshot. An unrecorded
2048-bit trust anchor fails in product; list its digest in
`saml.xmlSignatureRsaExemptKeys` to keep an XML signature it makes.

Those keys keep verifying XML signatures while
`saml.xmlSignatureRsaHonourGrandfathered` is on, with a warning
(`STS-SAML-0122`). It is off by default since 1.3.0 (it was on through
1.2.x). Turn it on, or add each grandfathered key's digest to
`saml.xmlSignatureRsaExemptKeys`, to keep those keys verifying. A key under
2048 bits is not waived for JOSE or for a certificate: 2048 bits stays the
minimum RFC 7518 states. A key of at least 2048 bits that the second pass
recorded keeps verifying there too, while `keys.peerRsaHonourGrandfathered`
is on. That setting follows `saml.xmlSignatureRsaHonourGrandfathered` until
you set it. **Until a realm's record is made, every key of at least 2048
bits is honoured**: the job may run some minutes after the first start, and
a registered key must not fail in that window. A new registration is never
helped by it. `/admin/saml2`, `/admin/federation` and the mode page list
each one and the value to add to `saml.xmlSignatureRsaExemptKeys` to keep
it. A key registered after the job ran is refused (`STS-KEYS-0256` for an
XML signing certificate), and so is a grandfathered key registered on
another partner. A metadata trust anchor under the floor that is not
grandfathered is not used, and the log says so once (`STS-SAML-0124`).

### Kerberos keys derived from a password

A person's Kerberos keys for the RFC 8009 enctypes
(aes128-cts-hmac-sha256-128 and aes256-cts-hmac-sha384-192) are derived with
PBKDF2 at `krb5.s2kIterations` iterations: 600,000 in product (OWASP's figure
for PBKDF2-HMAC-SHA256, which aes128-cts-hmac-sha256-128 uses; the SHA-384
enctype uses the same count), and RFC 8009's 32,768 in development. The derivation runs on
libuv's thread pool, never on the event loop.

The KDC sends a count other than the default in PA-ETYPE-INFO2's `s2kparams`
(RFC 8009 section 4), whatever `krb5.s2kparams` says, so MIT Kerberos and
Heimdal clients derive the same key. Each stored key keeps the count it was
made with. A key made before the count changed is derived again, at the next
key version, the next time the person's password is set or verified here (a
sign-in that carries the password: the sign-in screen, an LDAP bind, SCIM,
WS-Trust).

Two consequences of the new key version:

* **A person keytab exported before then stops working.** The previous
  version is kept only to open tickets already issued with it, so `kinit -k`
  with a keytab at the old version is refused. The person is warned first:
  `/portal/kerberos` and their console page say that their exported keytab
  will stop working after their next sign-in with their password, and once
  it has, that it is out of date (kvno N, current M). Export a new one from
  `/portal/kerberos` and the warning clears. The re-derivation writes an
  audit row, `krb5.keytab.superseded` (`STS-KRB-0265`). A keytab exported
  before 1.2.0 is found in the audit log by the job
  `krb5.keytab-export-backfill`. Where the audit log no longer reaches back
  to a person's key derivation, the warning says their keytab *may* stop
  working, since whether they exported one cannot be known.
* **A person who signs in only with Kerberos is moved by a refusal.** An AS
  exchange does not carry the password, so nothing derives the key again
  until the password is set or verified elsewhere. In product, once
  `krb5.s2kIterationsGraceDays` (90 by default) have passed since the realm
  first started 1.2.0, the KDC refuses an AS-REQ that would use such a key
  (one of the RFC 8009 enctypes below `krb5.s2kIterations`) with
  `KDC_ERR_KEY_EXPIRED` (`STS-KRB-0268`); `kinit` prints the e-text, which
  tells the person to sign in once on the web with their password. That
  sign-in derives the key again and the next `kinit` works. PKINIT is not
  refused (its reply key is not the password's). Development never refuses.

#### The grace period

The instant a realm's grace began is recorded once, by the scheduler job
`krb5.s2k-grace`, within minutes of the realm's first start on 1.2.0; the
first node to record it wins and it is never rewritten. It is kept only where
minted state persists (product on a database store): with a store that does
not persist it, nothing is recorded and nothing is refused. The job counts,
once a day, the people whose keys are still below the count and logs one
summary line, and its last run on the scheduler page says how many; on
**Protocols → Kerberos → Principals** each such person's *Current* column
reads *no*, with the reason. Inside the grace a person who signs in with such
a key is logged at most once a day. To refuse sooner, lower
`krb5.s2kIterationsGraceDays`; `0` refuses from the start.

The keys this does not touch: the AES-SHA1 enctypes (17, 18), which keep
their 4,096 under `krb5.allowSha1Enctypes` because the clients they are kept
for apply RFC 3962's default whatever `s2kparams` says; and service, acceptor
and krbtgt keys, which are random and derived from no password.

#### Inter-realm trust keys

A Kerberos trust's key is generated by default in product. A key from a
shared trust password is made at the enctype's default count (32,768 for the
AES-SHA2 enctypes), because that is what the partner KDC derives too, so it
cannot be raised; it needs `krb5.allowPasswordTrustKeys` on in product. See
[Kerberos trusts](kerberos.md#kerberos-trusts).

**In a cluster, keys move only once every live node runs 1.2.0 or later.**
An older KDC node would advertise the default count for a moved key, and its
clients would be refused. Until every member reports at least 1.2.0, keys are
derived at the default count. Upgrade every node, and do not add an older
node to an upgraded cluster: one that joins after keys have moved cannot be
held back.

The RFC 3962 enctypes (AES with HMAC-SHA1-96, product only with
`krb5.allowSha1Enctypes`) keep RFC 3962's 4,096. The clients they are kept
for, Windows among them, apply that default and do not read `s2kparams`.

## Inventory of keys

| Key | Use | Must not be used for | May protect |
|---|---|---|---|
| **Key-encryption key** (`keys.kek*`) | Wrapping data keys | Anything else. Never a value, a token or a password | Data keys only |
| **Cell key-encryption key** (`keys.cellKek*`) | Wrapping the data keys of one cell's resident data | Other cells' data | That cell's data keys |
| **Data encryption keys** | Sealing stored values, one per realm per kind of data | Another realm, another kind of data, or anything off the store | Restricted, Bearer, Sensitive personal and Personal data at rest |
| **Stored digest key** | Keyed digests for lookups and cell locators | Encryption or signing | Lookup values, as digests only |
| **Realm `jose` signing keys** (RS256, curves, post-quantum) | Signing access tokens, refresh tokens, ID Tokens, signed UserInfo and other JWTs of the realm | Signing outside this realm. Not for DPoP where the algorithm has no thumbprint | Integrity of Bearer and Personal data |
| **Realm `xml` signing key** | Signing SAML, WS-Federation and WS-Trust documents and XML metadata | Non-XML signatures | Integrity of Bearer and Personal data |
| **Request object encryption keys** (`use: enc` at `/oauth2/jwks`) | Decrypting request objects sent to this realm | Signing | Confidentiality of request parameters |
| **KEM decryption keys** (`keys.encryptionKemAlgs`) | Decrypting data encrypted to the realm with those algorithms | Signing | Confidentiality of what is encrypted to the realm |
| **OpenID4VCI request encryption key** | Decrypting credential requests | Signing | Confidentiality of the request |
| **Refresh token encryption keys** | Encrypting refresh tokens | Anything else | Bearer data |
| **Credential signing key** (`oid4vci.credentialSigningAlgorithm`) | Signing verifiable credentials | Other tokens, when an algorithm of its own is chosen | Integrity of credentials |
| **Root CA key** | Signing Intermediate certificates | Leaf certificates or data | Certificate chains |
| **Intermediate and Issuing CA keys** | Signing certificates and CRLs for their use case | Data, or another use case's certificates | Certificate chains |
| **Listener certificate keys** | The TLS handshake on the main port, LDAPS and custom listeners | Application-level signing | Data in transit |
| **SPIFFE authority keys** | Issuing X509-SVIDs and JWT-SVIDs for the trust domain | Anything outside that trust domain | Workload identities |
| **Kerberos `krbtgt` key** (`krb5.krbtgtRotationIntervalDays`) | Encrypting ticket-granting tickets | Any other purpose | Kerberos tickets |
| **Kerberos service and person keys** | Service tickets, and pre-authentication | Anything outside Kerberos | Kerberos exchanges |
| **Client secrets, and federation client secrets** | Authenticating one client to one server, and `client_secret_jwt` HMAC | Another client or server | Client authentication only |
| **TOTP secrets** | Computing one person's one-time codes | Anything else | One authentication factor |
| **GNAP shared keys and macaroon root keys** | Signing GNAP requests, and verifying macaroons for one resource server | Another client or resource server | GNAP requests and tokens |
| **Application and person assertion key pairs** | Signing RFC 7523 or RFC 7522 assertions | Any other signature | Assertion integrity |
| **Service credentials**: database password, secret store client certificate, mail transport secrets, audit export tokens, secret-destination credentials | Authenticating this service to that one system | Any other system | The connection to that system |

> **Note.** The RSA keys of the `jose:RS256` and `xml:RS256` units also open JWEs
> and XML encryption sent to this realm with RSA key transport, as well as
> signing. Prefer the dedicated request object and KEM keys for encryption, and
> plan for these two keys being used for both purposes.

**Where the CA keys are held.** When a hardware security module is configured
(`keys.signingKeyToken`), new Root, Intermediate and Issuing CA keys are made
in it by default (`pki.caKeysInHsm`, `auto`): non-extractable and sign only.
These keys also sign the CRLs and OCSP answers. A CA key made earlier in
software stays there until an administrator re-keys it into the HSM. The
realm's token-signing keys, the listener keys, the Kerberos keys, HMAC keys
and data keys are not moved by this setting. See
[The CA keys in a hardware security module](pki.md#the-ca-keys-in-a-hardware-security-module).

Algorithms and their permitted uses are in `/admin/crypto-metadata`. Certificates
are in `/admin/pki`, and every certificate this service issues carries the key
usages of its use case. See [PKI use cases](pki-use-cases.md).

## Rotation schedule

This section covers the rotation of every key and secret listed above (ASVS
5.0.0 13.1.4). For each one it gives the schedule, what a rotation does to
anything the old key already signed, sealed or authenticated, and the settings.
An automatic rotation is a scheduler job, and **Monitoring → Scheduler**
(`/admin/scheduler`) shows each job's last and next run. Signing keys,
OpenID Federation keys, the `krbtgt` key, this service's own Kerberos
acceptor key, the credential signers and the request decryption keys rotate
on a schedule in product mode only. In development mode those keys are made
anew at every start. The CA certificates and the listener certificate are
renewed in both modes.

A rotation of a realm's signing keys, refresh-token keys, credential signers
or request decryption keys is all or nothing. Every new key is made first,
and the realm's key set is replaced once, on every node. A rotation that is
refused at any step leaves the keys as they were, and the next run tries
again. An emergency rotation still ends every session of the realm when its
new keys are refused, and its revoked certificates stay revoked.

**Signing and encryption keys of a realm**

| Key | Schedule | What happens to what was already issued | Settings |
|---|---|---|---|
| **Realm signing keys** (every `jose` unit, `xml:RS256`, the post-quantum units, signer groups) | **Automatic:** the hourly `signing.rotate` job publishes a next key. It promotes that key once the current key is `signing.rotationIntervalDays` old (90; 0 turns the schedule off). **Manual:** Rotate on `/admin/keys`, or `POST /admin-api/keys/rotate` (the `signing.rotate-now` job) | The retired key stays published and still verifies until a grace period ends. The grace period is the longer of `signing.retiredKeyGraceDays` and the longest lifetime of anything the key could have signed, plus clock skew. The hourly `signing.retire` job then drops the key, and its certificate is listed as `superseded`. A Shared Signals `signing-key-rotated` event is sent | `signing.rotationIntervalDays`, `signing.retiredKeyGraceDays` |
| **Credential and BBS units** (`bbs:BBS`, credential-only units) | As for realm signing keys, every `signing.credentialRotationIntervalDays` (365) | The retired key verifies for the longest credential lifetime plus one hour | `signing.credentialRotationIntervalDays` |
| **Dedicated OpenID4VCI credential signer** (`keys.credentialSigner` `dedicated`) | **Automatic:** the hourly `keys.credential-signer-rotate` job makes the next key of each key family once the current key is `keys.credentialSignerRotationIntervalDays` (365) old, counted from when the job first saw it, so an upgrade rotates nothing at once. A new key is also made when its certificate is revoked for a reason that distrusts the key, or is put on hold. Its certificate is renewed over the same key when less than a third of its validity is left. With `realm-key`, the realm signing key's schedule applies | The key it replaces signs nothing more and **stays published** in the credential issuer's JWKS and DID document, with its certificate, so every credential it signed keeps verifying | `keys.credentialSigner`, `keys.credentialSignerRotationIntervalDays` |
| **Refresh-token encryption keys** | Rotated with every `signing.rotate` | The retired set still opens refresh tokens for the longest refresh-token lifetime | As for realm signing keys |
| **Request object encryption keys, KEM decryption keys, the OpenID4VCI request encryption key** | **Automatic:** the hourly `keys.encryption-key-rotate` job replaces them once they are `keys.encryptionKeyRotationIntervalDays` (180) old, counted from when the job first saw them. A rotation of the signing keys still carries them over unchanged | The new key is published (`/oauth2/jwks`, the credential issuer metadata) at once. The key it replaces is published nowhere but still decrypts what a client encrypted to it for `keys.encryptionKeyOverlapDays` (30). The `signing.retire` job then drops it | `keys.encryptionKeyRotationIntervalDays`, `keys.encryptionKeyOverlapDays` |
| **Every signing key at once, on compromise** | **Manual:** `POST /admin-api/keys/emergency` with `{"confirm":"compromised"}` | There is no grace period. The old certificates are revoked for `keyCompromise`, the refresh-token keys are replaced, and every session of the realm ends. **Run now** of `signing.rotate-now` asks for the same `confirm` | — |
| **OpenID Federation entity keys** | **Automatic:** the hourly `oidfed.key-rotate` job, once the current key is `oidfed.keyRotationDays` old (180). **Manual:** `/admin/oidfed` or `POST /admin-api/oidfed/rotate-key`. An emergency rotation revokes the current and next keys | The old private key is dropped at once. Its public key stays published for `oidfed.keyOverlapDays` (14) and is listed in the historical keys | `oidfed.keyRotationDays`, `oidfed.keyOverlapDays` |
| **Shared Signals transmitter** | SETs are signed with the realm signing keys and rotate with them | As for realm signing keys | `ssf.signingAlgorithm` |
| **SPIFFE authorities** | **Automatic, in both modes:** the hourly `spiffe.authority-rotation` job. The X.509 authority is replaced once it is past half its lifetime, and the JWT authority once it is past half of `spiffe.caTtl` (86400 s) | `spiffe.retainedAuthorities` (4) old authorities stay in the trust bundle | `spiffe.caTtl`, `spiffe.retainedAuthorities` |

**Certificates and the CA hierarchy**

| Key | Schedule | What happens to what was already issued | Settings |
|---|---|---|---|
| **SPIFFE listener certificates** | **Automatic, in both modes:** every five minutes the `spiffe.listener-certificate` job looks at the certificate each realm's SPIRE Server API and Broker API listener presents, and replaces it once it is past half its life, without closing the listener | — | `spiffe.caTtl` |
| **Root CA** | **Automatic renewal:** the daily `pki.ca-renew` job renews the Root's certificate over the **same key and subject** `pki.rootRenewalLeadDays` (1095) before it expires. **Manual re-key:** Replace the Root on `/admin/pki`, which needs a second administrator when `admin.dualControl` is on. Its lifetime is `pki.rootLifetimeYears` (0 means the profile's 20 years) | A renewal is published, never swapped in silently: the renewed Root is at `/pki/ca/service/root.cer`, and the one it replaced stays at `/pki/ca/service/root-previous.cer` until it expires. Every chain validates against either, so give relying parties the renewed one before the old one expires. A **re-key** is a new trust anchor: everything that trusts the old Root must be given the new one | `pki.caRenewal`, `pki.rootRenewalLeadDays`, `pki.rootLifetimeYears` |
| **Intermediate and Issuing CAs** | **Automatic renewal:** the daily `pki.ca-renew` job renews each one over the same key and subject `pki.caRenewalLeadDays` (365) before it expires, after the Root and top down. A CA whose parent expires first waits for the parent's renewal. An imported CA is not renewed. **Manual:** Renew certificates, Reissue this CA, or Rebuild this branch on `/admin/pki`. Lifetimes are `pki.intermediateLifetimeYears` (0 means 10 years) and `pki.issuingLifetimeYears` (0 means 5 years) | A scheduled renewal keeps the key and the name, so everything the CA signed keeps verifying, a pin on its key holds, and the serial it replaced stays known to its parent's OCSP responder until it expires. **Renew certificates** keeps the keys and issues new leaf certificates. **Reissue** lists the old CA as `superseded` on its parent's CRL and re-certifies its leaves. **Rebuild** puts the old Intermediate on the Root's CRL. A revoked or expired leaf is never re-certified. See [PKI](pki.md) | `pki.caRenewal`, `pki.caRenewalLeadDays`, `pki.intermediateLifetimeYears`, `pki.issuingLifetimeYears`, `pki.leafLifetimeDays` |
| **Listener certificate** (main port, LDAPS, the debugger) | **Automatic:** the hourly `tls.server-certificate-renew` job, in every node's front process, re-issues the certificate over the same key once less than a third of its validity is left, or inside `tls.serverCertificateRenewLeadDays`, and puts it on every socket **without a restart**. It is also re-issued at start, and on the console's Renew, when the chain has changed, it was revoked, or `tls.hostnames` or `tls.ips` has changed. You renew a certificate you supply in `tls.certificateFile` yourself | The key does not change. Each node renews its own and hands it to its request workers | `tls.serverCertificateRenewal`, `tls.serverCertificateRenewLeadDays`, `tls.hostnames`, `tls.ips`, `tls.certificateFile` |
| **Custom listener certificates** | **Automatic:** once two thirds of a certificate's life has passed, the hourly `tls.listener-renew` job re-issues it without closing the listener. This applies only to certificates the service issued | — | See [Listeners](listeners.md) |
| **LDAPS session-ticket key** (active-active clusters) | **Automatic:** the `tls.ticket-key-rotate` job, every `tls.sessionTicketRotationS` (3600) | The old key is deleted | `tls.sessionTicketRotationS` |
| **Federation relationship encryption keys** | **Manual:** the console, or `POST /admin-api/federation/rotate-key` | The old key decrypts for `federation.encryptionKeyGraceS` (86400 s). The `federation.encryption-key-retire` job then removes it | `federation.encryptionKeyGraceS` |
| **FAPI client certificates** (this service as a FAPI 1.0 Advanced client) | **Automatic:** the hourly `federation.client-certificate-renew` job renews each certificate `federation.clientCertificateRenewDays` (30) before it expires | — | `federation.clientCertificateRenewDays` |

**Keys that protect stored data**

| Key | Schedule | What happens to what was already issued | Settings |
|---|---|---|---|
| **Key-encryption key** | **Automatic for a key in a key management service:** the daily `keys.kek-age` job rotates it once it is `keys.kekMaxAgeDays` (365) old. Any rotation restarts that clock, whoever made it (another node or cell, the key service's schedule, an operator): the job asks the key service when the current material was made before it rotates. A key read into the process, or a PKCS#11 key, is logged (`STS-KEYS-0219`) and left for you. **Manual as well:** For a key read into the process, supply the new key, point `keys.previousKek*` at the old one and restart. For a key in a key management service, use **Rotate the key-encryption key** on `/admin/encryption`, `POST /admin-api/encryption/rotate-kek` (the `keys.kek-rotate-now` job), or the key service's own schedule. When `keys.kekMaxAgeDays` is above 0, the daily `keys.kek-age` job rotates a key management key that exposes rotate once the current key has been seen that long. A key read into the process, or a PKCS#11 key, is not rotated; the job logs `STS-KEYS-0219` and leaves the key. A PKCS#11 key has no versions: make a new key and move to it as you would for a key read into the process. See [Rotating the key-encryption key](encryption-at-rest.md#rotating-the-key-encryption-key) | The data keys are re-wrapped under the new key. Nothing stored is re-encrypted | `keys.kekProvider`, `keys.previousKekProvider`, `keys.kekMaxAgeDays` |
| **Cell key-encryption key** | **Manual**, as for a key read into the process: supply the new key in `keys.cellKek*`, point `keys.previousCellKek*` at the old one and restart every node of the cell. See [Rotating a cell's key-encryption key](encryption-at-rest.md#rotating-a-cells-key-encryption-key) | The cell's data keys are re-wrapped under the new key. Nothing stored is re-encrypted | `keys.cellKek*`, `keys.previousCellKek*` |
| **Data encryption keys** | **Automatic:** the daily `keys.data-key-rotate` job, every `keys.dataKeyRotationDays` (365; 0 turns it off), and `keys.data-key-usage-rotate` once an AES-GCM key has three quarters of `keys.dataKeyMaxEncryptions` (2^31) reserved. **Manual:** `/admin/encryption`, or `POST /admin-api/encryption/rotate-data-keys` | The new key is used `keys.dataKeyActivationLeadSeconds` (300) after it is published, and the old one still opens what it sealed. The hourly `keys.data-key-reencrypt` job re-seals those values. The old key is destroyed once nothing is sealed under it and `keys.dataKeyRetireAfterDays` (7) have passed. See [Rotating the data encryption keys](encryption-at-rest.md#rotating-the-data-encryption-keys) and [Encryptions per data key](encryption-at-rest.md#encryptions-per-data-key) | `keys.dataKeyRotationDays`, `keys.dataKeyActivationLeadSeconds`, `keys.dataKeyRetireAfterDays`, `keys.dataKeyMaxEncryptions`, `keys.dataKeyEncryptionBlock` |
| **Stored digest key** | **Not rotated, by design.** It is a blind-index key: every digest it makes is stored and later looked up by computing it again (the cell routing index, the lookup columns of sealed directory values, the session index, minted row keys, shared claims). A new key would orphan every stored digest, and a lookup cannot be "verified with an overlap". A rotation of the key-encryption key re-wraps it without changing it (`common/keystore.js`) | Nothing changes | — |
| **Shared cluster secrets that are keys**: the CSRF key, the ACME nonce key, the Shared Signals receiver secret, the OpenID Federation page key, the sign-out result key and the DBSC key (`cluster/cluster_secrets.ts`) | **Automatic, on a store shared through the database:** the `cluster.secret-rotate` job, every `cluster.secretRotationDays` (90; 0 turns it off). A new value is published first and made current ten minutes later, once every process has read it (`cluster.secret-refresh`, every 15 seconds in each process). A value stored by an earlier release is dated at the job's first run and first rotated that many days later. A value set by an environment variable (`STS_CSRF_SECRET` and the others) is not rotated: it is yours | The old value is still accepted for `cluster.secretOverlapS` (one day), so a form, nonce, page pointer or bound cookie made before the rotation still works | `cluster.secretRotationDays`, `cluster.secretOverlapS` |
| **Shared cluster secrets that are identifiers**: the pairwise-subject secret and the bootstrap name secret | **Never rotated, by design.** The pairwise secret derives every pairwise `sub` (OIDC Core section 8.1), the device identifiers and GNAP's opaque subject identifiers, so a new value would make every person a stranger to every pairwise client. The bootstrap name secret derives the generated bootstrap administrator's name; it starts as the CSRF key's value, so the name does not change now that the CSRF key rotates | Nothing changes | `STS_OIDC_PAIRWISE_SECRET`, `STS_BOOTSTRAP_NAME_SECRET` |

**Kerberos keys**

| Key | Schedule | What happens to what was already issued | Settings |
|---|---|---|---|
| **`krbtgt`** | **Automatic:** the hourly `krb5.krbtgt-rotate` job, once the key is `krb5.krbtgtRotationIntervalDays` old (180; 0 turns it off). It does not rotate while the previous version is still kept, or when `krb5.retainedKeyVersions` is 0. **Manual:** `/admin/kerberos/principals`, or `POST /admin-api/kerberos/principals/rotate-krbtgt` | The previous key version is kept for `krb5.retainedKeyTtlS`, so tickets already issued keep working. Its default of 0 means the longest ticket or renewal lifetime plus clock skew. `rotate-krbtgt-invalidate` keeps nothing, and every ticket-granting ticket is refused. See [Kerberos](kerberos.md) | `krb5.krbtgtRotationIntervalDays`, `krb5.retainedKeyVersions`, `krb5.retainedKeyTtlS` |
| **Service principal keys** | **Automatic for this service's own acceptor key:** the hourly `krb5.service-key-rotate` job replaces it at the next kvno once it is `krb5.serviceKeyRotationIntervalDays` (180) old, and never while the version the last rotation kept is still in its window. **A key whose keytab was handed to another service is reported as due** on `/admin/scheduler` and not rotated, because that service needs the new keytab. Rotate it on `/admin/kerberos/principals`, or `POST /admin-api/kerberos/principals/rotate-service`. The new keytab is given out once | Previous key versions are kept as for `krbtgt`, so tickets already issued keep working, and the new keytab carries them | `krb5.serviceKeyRotationIntervalDays`, `krb5.retainedKeyVersions`, `krb5.retainedKeyTtlS` |
| **A person's Kerberos keys** | Change with the person's password | — | — |

**Credentials that authenticate a party**

| Secret | Schedule | What happens to what was already issued | Settings |
|---|---|---|---|
| **OAuth client secrets** | Each new secret expires `oauth2.clientSecretLifetimeDays` (365; 0 means never) after it is made, and `client_secret_expires_at` gives the date. The daily `oauth2.client-secret-expiry` job warns `oauth2.clientSecretExpiryWarningDays` (14) ahead, and removes expired secrets when the application holds an unexpired one. **Automatic, opt-in per client:** an application listed in `oauth2.clientSecretAutoRotate` is rotated by that job `oauth2.clientSecretAutoRotateDays` (30) before its secret expires, and the new secret is pushed to its secret destination first, or read by the client from its RFC 7592 configuration. See [Automatic rotation](applications.md#automatic-rotation). **Manual:** Rotate secret on `/admin/applications`, the `rotate-secret` action of `/admin-api`, or RFC 7592 | A secret that was rotated out still authenticates for `oauth2.clientSecretOverlapS` (7 days). In product mode the token endpoint refuses an expired secret. See [Applications](applications.md#the-client-secret) | `oauth2.clientSecretLifetimeDays`, `oauth2.clientSecretOverlapS`, `oauth2.clientSecretExpiryWarningDays`, `oauth2.clientSecretsMax`, `oauth2.clientSecretAutoRotate`, `oauth2.clientSecretAutoRotateDays` |
| **Management API secret** (`adminApi.clientSecret`) | **Manual, with an overlap.** A newly seeded secret expires after `oauth2.clientSecretLifetimeDays` and is warned about like any other; an entry seeded by an earlier release keeps the expiry it has. Rotate secret on the console, or `rotate-secret`, adds a new secret while the setting pins the old one; then set the setting to it and restart. Or change the setting and restart: a value the entry does not hold is adopted as a new secret at start. **Regenerate** is still refused while the setting pins it (`STS-REG-0061`). See [The management API client's secret](applications.md#the-management-api-clients-secret) | The old secret still authenticates for `oauth2.clientSecretOverlapS` | `adminApi.clientSecret` (`ADMIN_API_CLIENT_SECRET`), `oauth2.clientSecretOverlapS` |
| **Service account passwords** | **Automatic for an account that names a push destination**: the hourly `service-accounts.rotate` job, every `rotationIntervalDays` of that account's profile (30). The profile's `rotationEnabled` stays off by default and does not stop an account that names a destination. **Manual:** Rotate now, or `POST /admin-api/users/rotate-password`. The new password is pushed to the secret destination before it is committed | The previous password still works for `rotationOverlapMinutes` (60). The `service-accounts.previous-cleanup` job then removes it. See [Service accounts](service-accounts.md#rotation) | The service-account policy |
| **Database password** | **This service rotates it itself where it can write it back (ASVS 5.0.0 13.3.4)**: the login is a [service account](service-accounts.md), `sts-database-login` in the default realm, whose rotation target is the database. Every 30 days by default (its service-account profile `database-login`), it pushes a new password to the location it reads it from first, then changes the database role's own password (PostgreSQL gets a SCRAM-SHA-256 verifier and MariaDB a `mysql_native_password` hash, both computed here, so the password is in no statement). It is on in the compose stack, and wherever `persistence.databasePasswordWriteCredential` is set and the password comes from `vault`, `aws`, `gcp` or `azure`; elsewhere it is off and **Monitoring → Secret store** says why, and rotating it is the secret store's or your job (see [Persistence](persistence.md#rotating-the-database-password)). **Either way this service picks it up without a restart:** each process reads it again every `persistence.databasePasswordRefreshS` (3600; the `persistence.database-password-refresh` job), and at once when the database refuses a login, retrying that connection once with the new password | Open connections keep working, and a new connection on a node that has not read it yet is refused once, reads it and connects. If the database does not take the new password, the old one is pushed back (`STS-SVCACCT-0073`); if that fails too, it is an alarm (`STS-SVCACCT-0074`), and every process goes on with the previous password stored beside the new one until the next run repairs the store | `persistence.databasePasswordWriteCredential`, `persistence.databasePasswordProvider`, `persistence.databasePasswordRefreshS`, the `database-login` service-account profile |
| **TOTP secrets** | **Not this service's to rotate.** A TOTP secret is shared with the person's authenticator app, so a new one means the person enrolling again (removing the authenticator on the portal and adding it back). This service cannot change it alone without locking the person out | — | — |
| **GNAP macaroon root keys and `jwt-encrypted` key** | Derived from the realm's refresh-token secret, which changes with every `signing.rotate`; new tokens use the current secret (#2212) | Tokens issued before a rotation still verify under each replaced secret the rotation keeps, which is kept for at least the longest GNAP access-token lifetime (an emergency rotation keeps none). A resource server's stored `gnapMacaroonKey` is rewritten at the first macaroon minted for it after a rotation | `signing.retiredKeyGraceDays`, `gnap.accessTokenLifetimeS` |
| **Application and person assertion key pairs** | **Manual:** replace the key pair. See [PKI](pki.md#replacing-a-key-pair) | — | — |
| **DPoP and DBSC keys** | Held by the client or the browser, not by this service. The DPoP nonce is a stored list of issued nonces, not a key. The DBSC server secret is a shared cluster secret (see above) | — | — |
| **OpenPGP and S/MIME keys** | This service holds none of its own. It encrypts to each person's registered key or certificate. When a person keeps a classical OpenPGP key beside a post-quantum one, the hourly `post-login.mail-classical-retire` job removes the classical key once its keep period ends | — | — |
| **DKIM signing key** | **Manual, with a selector overlap:** put the new key in the DKIM key's secret under `mail.dkimNextKeyField`, set `mail.dkimNextSelector`, publish the record the log gives you, and set `mail.dkimSwitchAt`. Signing moves to the new selector at that time, and only once DNS publishes its key. See [Rotating the DKIM key](mail.md#rotating-the-dkim-key). **The DNS records are yours** to publish and withdraw | Keep the old selector's record for at least a week after the switch, so mail already sent still verifies | `mail.dkimNextSelector`, `mail.dkimNextKeyField`, `mail.dkimSwitchAt` |
| Mail transport secrets, audit export tokens, secret-destination credentials, the secret store's client certificate | Read from your secret store. **Rotating them is your job**, in the store and at the system they open. This service reads them again: the mail transport's secrets at least once an hour, and the others each time they are used | Keep the old credential valid at the other system until the new one has been read | Each feature's own settings |

**The deployments in this repository let the service rotate its
key-encryption key**, so the `keys.kek-age` job and **Rotate the
key-encryption key** are not refused there. The AWS, GCP and Azure Terraform
grants the rotation on the one key and nothing wider (`kek_rotation_grant`,
on by default), and the Docker Compose stack's OpenBao policy grants `update`
on `transit/keys/sts-kek/rotate` and never the key's configuration. On AWS
the grant is on the multi-region key's primary, and a node in a replica's
region rotates through it. The job does not rotate a key the key service
is already rotating, or one it rotates on its own schedule no less often
than `keys.kekMaxAgeDays`. Those schedules are yearly on AWS, GCP and Azure
here, so by default the job leaves those keys to them. On AWS, apply the
foundation and then each environment, or the job logs `STS-KEYS-0221` and
`STS-KEYS-0219` every day. What each
key service needs is in
[Encryption at rest](encryption-at-rest.md#the-key-encryption-key-in-a-key-management-service).
Turning the grant off leaves the key to the key service's own schedule; set
`keys.kekMaxAgeDays` to 0 with it, or the job logs `STS-KEYS-0219` every day
once the key is due.

### Known gaps

None. Every key and secret above has a rotation: a scheduler job, a re-read
from your secret store, or a step that is yours and is described in its row.
Two are never rotated by design, and their rows say why: the stored digest key
and the shared cluster secrets that are identifiers.

## Keys in memory

What this service does so that a copy of its memory holds as little key
material as it can (ASVS 5.0.0 11.7.2):

| Measure | What it does | Setting |
|---|---|---|
| **OpenSSL's secure heap** | The service starts node with `--secure-heap`. OpenSSL keeps the private half of every RSA, EC and EdDSA key it parses in that arena: guard pages either side, left out of a core dump, zeroed when freed, and locked in memory where `RLIMIT_MEMLOCK` is at least its size. One arena covers the request worker threads too. A full arena does not fall back to the ordinary heap: a key that does not fit does not parse, so the service warns at 80 % (`STS-KEYS-0250`). See [The secure heap's state](#the-secure-heaps-state). | `keys.secureHeapBytes` (64 MiB; 0 turns it off; restart to apply) |
| **No core dumps** | The service sets `RLIMIT_CORE` to 0 for its own process, by restarting itself through `/bin/sh -c 'ulimit -c 0 && exec …'` before it loads anything. The compose files and the GCP and Azure deployments also start the container with a core limit of 0; on AWS Fargate the task sets no core limit (Fargate documents none but `nofile`), and the service's own restart is what turns dumps off — lowering a limit needs no privilege. If neither took effect the start says so (`STS-KEYS-0251`). | — |
| **Keys held as KeyObjects** | The key-encryption key, every data encryption key, and the private keys of a realm's signing key set while they are decrypted for use (the main signing key, the curve keys, the XML key, the encryption keys) are held as node `KeyObject`s: native memory, out of the JavaScript heap and so out of a heap snapshot. A key set read back from the store or adopted from another process, and a key set generated in memory in development mode. None of these is kept as text: a PEM is made from the KeyObject only when a library that takes nothing else asks for it, and given to that call alone. A CA key in an HSM stays there; the process holds only its reference. A copy of a key set one process sends another carries PEM text, for as long as that one message takes. | — |
| **CA, SSH CA, pinned and Workbench keys sealed between uses** | The certificate authority's private keys (the Root, each Intermediate and Issuing CA, and their post-quantum alternative keys) are held **sealed**: encrypted with AES-256-GCM under a key each process makes at random for itself and holds as a `KeyObject`, never written or sent. A key is unsealed for the certificate, CRL or OCSP answer that needs it: into a `KeyObject` for an RSA, EC or EdDSA key, into raw bytes for an ML-DSA or composite key, which are zeroed once the signature is made (a copy the post-quantum code makes for that signature is released with it). Writing the hierarchy to the store does not count as a use. An unsealed key is kept for `keys.caKeyIdleS` after its last use, so an OCSP responder answering many requests unseals once, then sealed again (bytes zeroed, a `KeyObject` released) by the per-process `keys.memory-residency` job or at its next use. **No PEM text of a CA key is made to issue a certificate or sign a CRL or OCSP answer**; the hierarchy's row is written to the store from bytes into a buffer that is zeroed once sealed, and a copy sent to another thread of the process carries the keys as bytes that both ends zero. **The other private keys kept with the hierarchy are held the same way**, under the same window: the realm's SSH user certificate authorities (the ML-DSA one's seed included), the imported private key of a [pinned signer](pki.md), and the key pairs the Certificate Workbench keeps. Each is unsealed for the SSH certificate, the token or assertion, or the certificate it signs. What is written to the store is unchanged by any of this. A key's text is made only when something asks for it: **Use key** and an export in the Certificate Workbench, which exist to give a key to the administrator who asked, a pinned XML key used by a library that takes only a PEM, a row merged with another node's copy, and a hierarchy read from the store at start. A key as an administrator enters it, and a new Workbench key pair in the form that shows it, are text for that one request. A key whose stored text its bytes would not give back exactly (this service writes none) stays text. A CA key in an HSM stays there; the process holds only its reference. | `keys.caKeyIdleS` (60 s; 0 unseals for every signature) |
| **Idle keys dropped** | A decrypted signing key is dropped after `keys.plaintextTtlS` unused (`keys.plaintextRetention`). A data key is dropped after `keys.dataKeyIdleS` unused and unwrapped again at its next use; a key in steady use stays. Raw key bytes a library needs (post-quantum, BBS, refresh-token secrets) are zeroed when their record is dropped. | `keys.dataKeyIdleS` (300 s; 0 keeps them), `keys.plaintextRetention`, `keys.plaintextTtlS` |

**The private keys are held in the request-handling processes**, the front
process and the request workers, unless an HSM holds them. That is ASVS
5.0.0 13.3.3's known gap, and the decision and the design recorded for
closing it are on [What is not built yet](spec-compliance-roadmap.md#asvs).

### The secure heap's state

The start log, Monitoring → Encryption and `GET /admin-api/encryption`
(`memory.secureHeap.state`) report one of three states, read from the kernel
(`VmLck` in `/proc/self/status`) rather than from the limit:

| State | Meaning |
|---|---|
| `locked` | The arena exists and is locked in memory (`mlock`): its pages are never swapped. |
| `unlocked` | The arena exists but `mlock` was refused, because `RLIMIT_MEMLOCK` is below `keys.secureHeapBytes`. Keys are still kept apart in it, behind guard pages, left out of a core dump and zeroed when freed, but its pages may be swapped. Node prints `Unable to memory map openssl secure heap.` at start, and the service logs `STS-KEYS-0252`. |
| `off` | There is no arena: `keys.secureHeapBytes` is 0, or the process was not started with it (`STS-KEYS-0249`). |

**To have it locked, the process's locked-memory limit must be at least
`keys.secureHeapBytes`** (64 MiB by default). Docker's default is 8 MiB. The
compose files set `ulimits: memlock: 134217728` (128 MiB), and the GCP and
Azure node units set the same. **On AWS Fargate the arena runs `unlocked`**:
the ECS documentation names no way to raise `memlock` there (Fargate keeps
the operating system's defaults for every limit but `nofile`), so the task
definition does not try; the arena still keeps keys apart, guard-paged, out
of a core dump and zeroed on free. With `docker run`, pass `--ulimit memlock=134217728:134217728`. A
larger arena needs a larger limit. A locked arena is resident memory the
whole time (64 MiB per process by default), which the container's memory
limit must allow for.

Monitoring → Encryption (`GET /admin-api/encryption`, `memory`) shows the
secure heap, the core limit, the data keys in memory and dropped, and where the
key-encryption key is, for the process that answered. Unsealing a CA key costs
tens of microseconds (an AES-GCM open and a key parse; an RSA-2048 key is the
slowest), against the signature it is unsealed for.

What this does **not** do, and what you can do about each:

* **The key-encryption key stays in the process for its whole life**, unless it
  is in a key management service or an HSM (`keys.kekProvider`; see [Keys in a
  hardware security module](hsm.md)). That is opt-in. Without it, ASVS 11.7.2
  is partly met for the key-encryption key.
* **A key that is dropped is released, not wiped.** The bytes inside a
  KeyObject, and any text a key was read from, are freed to the runtime, which
  does not overwrite them. What is narrowed is the window in which a copy of
  memory holds a key, not whether a process with access to memory at the right
  moment can read one.
* **A data key wrapped by a key management service or an HSM is not dropped.**
  Unwrapping it again is a network call, and sealing and opening are
  synchronous.
* **A secret KeyObject (an AES or HMAC key) is not in the secure heap**: node
  allocates it itself.
* **The process stays readable by its own user and by root** through
  `/proc/<pid>/mem` and a debugger: node cannot call `prctl(PR_SET_DUMPABLE)`.
  Run the container as a non-root user with no `SYS_PTRACE`.
* **A host whose `core_pattern` pipes to a handler** (systemd-coredump, apport)
  may still be handed a dump, whatever the process's core limit. Configure the
  host not to keep dumps of this container.
* **An `unlocked` arena may be swapped.** Raise the container's memlock
  limit (above), or run with encrypted swap or none.

## Your own responsibilities

* Generate the key-encryption key and keep it out of the database. Rotate it
  yourself when it is read into the process or held in an HSM, or when you set
  `keys.kekMaxAgeDays` to 0. For a key in a key management service, grant this
  service the right to rotate it and to read when it was last rotated, or the
  daily job logs `STS-KEYS-0219` once the key passes its age. The deployments
  in this repository grant both. See
  [Rotating the key-encryption key](encryption-at-rest.md#rotating-the-key-encryption-key).
* Restrict who can read the store your key is in, and who holds Admin Write.
* Review the live inventory on the schedule your policy requires.

## Related

* [Encryption at rest](encryption-at-rest.md)
* [PKI](pki.md)
* [Data classification](data-classification.md)
* [Dependencies, limits and timeouts](dependencies.md)
