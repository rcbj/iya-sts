---
title: Post-quantum key establishment
---

# Post-quantum key establishment

iya-sts can encrypt a JWE with **ML-KEM**, and with **HPKE over ML-KEM or a
PQ/T hybrid** such as X-Wing (ML-KEM-768 + X25519). A PQ/T hybrid is secure as
long as either half is. These algorithms matter for anything encrypted today:
ciphertext captured now can be stored and opened once a quantum computer
exists, while a signature only has to hold when it is checked.

> **Every algorithm on this page comes from an Internet-Draft, not an RFC.**
> The algorithm names, the key format, and the key derivation can still
> change. Use them to test post-quantum clients and wallets. Do not assume
> another implementation reads them the same way until the drafts are
> published.

## The algorithms

| `alg` | Construction | Specification |
|---|---|---|
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | ML-KEM direct key agreement: the KEM's shared secret, through KMAC256, is the content key | draft-ietf-jose-pqc-kem-05 |
| `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` | The same, with the derived key wrapping the content key (AES Key Wrap) | draft-ietf-jose-pqc-kem-05 |
| `HPKE-0` … `HPKE-7`, and `HPKE-0-KE` … `HPKE-7-KE` (except `-4-KE` and `-6-KE`) | HPKE over the classical DHKEMs (P-256, P-384, P-521, X25519, X448) | draft-ietf-jose-hpke-encrypt-22 |
| `HPKE-8`, `HPKE-9` (+ `-KE`) | HPKE, ML-KEM-768 + P-256 hybrid, SHAKE256 | draft-reddy-cose-jose-pqc-hybrid-hpke-11 |
| **`HPKE-10`, `HPKE-11` (+ `-KE`)** | **HPKE, X-Wing (ML-KEM-768 + X25519)**, SHAKE256 | draft-reddy-cose-jose-pqc-hybrid-hpke-11 |
| `HPKE-12`, `HPKE-13` (+ `-KE`) | HPKE, ML-KEM-1024 + P-384 hybrid, SHAKE256 | draft-reddy-cose-jose-pqc-hybrid-hpke-11 |
| `HPKE-14`, `HPKE-15`, `HPKE-16` (+ `-KE`) | HPKE, pure ML-KEM-512 / 768 / 1024, SHAKE256 | draft-reddy-cose-jose-pqc-hybrid-hpke-11 |

Each HPKE suite comes in two forms:

* **`HPKE-n` (Integrated Encryption)** encrypts the payload with HPKE itself.
  The JWE has **no `enc`** header, and the IV and tag segments are empty.
* **`HPKE-n-KE` (Key Encryption)** uses HPKE to encrypt an ordinary content
  key. The `enc` header works as it does for any other algorithm.

**Every HPKE key derivation runs on OpenSSL.** The suites above use
HKDF-SHA256, HKDF-SHA512 or SHAKE256. draft-ietf-hpke-pq also defines
TurboSHAKE128 and TurboSHAKE256 (KDF ids `0x0012` and `0x0013`), which
OpenSSL 3.5 does not provide. No `alg` on this page uses them, and in product
mode iya-sts refuses them before any secret reaches them (`STS-KEYS-0281`).
Development mode keeps them so that the draft's test vectors can be checked.

Which draft revisions were implemented, and why:

* **draft-ietf-jose-pqc-kem**: revision **-06** (July 2026) removed every JOSE
  section and now covers COSE only. **-05** is the last revision that defines
  the JWE algorithms, so that is what is implemented. One exception: -05
  describes an AKP `priv` as a 32-byte seed, which cannot produce an ML-KEM
  key. iya-sts uses the 64-octet `d || z` seed that -06 corrected it to.
* **draft-reddy-cose-jose-pqc-hybrid-hpke-11** is an *individual* draft that
  expired in August 2026. It is still the only document that names a hybrid
  JWE algorithm.

## Keys

A post-quantum key is a JWK of type **`AKP`**, and it names exactly one
algorithm:

```json
{ "kty": "AKP", "alg": "HPKE-10-KE", "use": "enc", "kid": "…",
  "pub": "<base64url encapsulation key>" }
```

The private half adds `priv`: a 64-octet seed for an ML-KEM key, or a
32-octet seed for a hybrid. A key for `ML-KEM-768` does not work for
`ML-KEM-768+A192KW` or `HPKE-15`. That strictness is deliberate. The classical
HPKE suites use ordinary `EC` or `OKP` keys on the curve the suite names.

## Encrypting to a client

A client opts in by registering one of these algorithms and publishing a
matching key in its `jwks` or `jwks_uri`. This applies to:

* `id_token_encrypted_response_alg` (the ID Token and the Logout Token)
* `userinfo_encrypted_response_alg`
* `authorization_encrypted_response_alg` (JARM)
* `introspection_encrypted_response_alg`
* an OID4VCI `credential_response_encryption.jwk` whose `alg` names a Key
  Encryption form

**Off by default.** A realm offers these algorithms only when
`keys.offerKemEncryption` is on (Key material, per realm). It lists them in
the matching `*_encryption_alg_values_supported` lists and accepts them at
registration. It is off because the OpenID conformance suite, and some client
libraries other than the [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms),
reject a discovery list naming algorithms they do not know. The OpenID
Connect libraries among them decrypt the ML-KEM algorithms and the HPKE
suites this realm offers, with the exceptions on that page. If a client
registered one while the setting was on, it keeps the registration.
With the setting off, its next encrypted response is refused rather than sent
in the clear. If the client registered an `enc` next to an Integrated `HPKE-n`
algorithm, that `enc` is ignored, because the JWE has none.

If a client registers an algorithm and has no key of the right type, it is
told so at registration or when a token would be encrypted. The token is
**never** sent in the clear instead.

## Encrypting to a realm (off by default)

**Warning: a realm publishes no post-quantum decryption key until an
administrator enables it.** The [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms)
accept an AKP key. A JOSE library outside that set may not parse one, and
some of them reject the entire JWKS. Enable this only when every client
that reads the realm's JWKS is known to handle AKP keys.

The setting is `keys.encryptionKemAlgs` (Key material, per realm): a list of
the ML-KEM or HPKE algorithms the realm should hold a key for. For each one
listed, the realm:

* publishes a key in `/oauth2/jwks` with `use: enc` and that `alg`;
* advertises the algorithm in `request_object_encryption_alg_values_supported`
  and `assertion_encryption_alg_values_supported`, and in OID4VCI's
  `credential_request_encryption.jwks`;
* decrypts request objects, RFC 7523 and 7522 assertions, and OID4VCI
  Credential Requests encrypted to that key.

The keys are persisted and sealed, and shared with every node like the realm's
other keys. Removing an algorithm from the list stops the realm publishing and
accepting it. Adding the algorithm back restores the same key.

## Federation relationships

An OpenID Connect federation relationship in which this service is the
service provider can hold a post-quantum key, so a partner can encrypt its ID
Tokens with one. Set `fedEncryptionKeyType` to one of:

* **`x-wing`**: HPKE-10-KE, the ML-KEM-768 + X25519 hybrid;
* **`ml-kem-768`**: ML-KEM-768.

The key is published in the relationship's JWKS. It has **no certificate**,
because no X.509 profile exists for an X-Wing key. Rotation and the grace
period work exactly as they do for an RSA or EC key.

SAML 2.0 and WS-Federation relationships cannot use these key types: they
are JOSE keys with no certificate. XML Encryption's ML-KEM is below.

## OpenID4VP wallet responses

A `direct_post.jwt` or `dc_api.jwt` request offers one ephemeral key per
algorithm in `oid4vp.responseEncryptionKeyAlgs`. The default is
**`HPKE-12-KE,ECDH-ES`**:

* HPKE-12-KE (ML-KEM-1024 + P-384) comes first, so a wallet that supports
  it protects the response against a future quantum adversary;
* the P-256 ECDH-ES key that OpenID4VC HAIP requires comes second, so every
  HAIP wallet still works;
* X-Wing (HPKE-10-KE, ML-KEM-768 + X25519) stays selectable.

## Refresh tokens

`oauth2.refreshTokenEncryptionAlg` can be any of these algorithms. A realm
seals refresh tokens only to itself, so the key pair is derived from the
realm's own refresh-token secret and never published. Nothing a client sees
changes.

## TLS and XML Encryption

* **TLS**: `tls.groups` puts SecP384r1MLKEM1024 first. X25519MLKEM768 and
  SecP256r1MLKEM768 stay selectable. The OpenSSL 3.5 in the service
  image negotiates them with any client that offers one. See [TLS](tls.md).
* **XML Encryption** (SAML, WS-Trust) encapsulates to **ML-KEM** when the
  recipient's certificate holds an ML-KEM key (#2601), and is RSA-OAEP or
  ECDH-ES otherwise, exactly as before. XML Encryption 1.1 defines no KEM; the
  methods are those of draft-eastlake-rfc9231bis-xmlsec-uris, an individual
  Internet-Draft, and the content key is derived with HKDF. See
  [XML Encryption with ML-KEM](#xml-encryption-with-ml-kem) below, and
  [WS-Trust, post-quantum on every leg, in one
  video](ws-trust-post-quantum-video.md) for an exchange encrypted to ML-KEM
  both ways.

## XML Encryption with ML-KEM

A recipient opts in by holding an ML-KEM certificate (RFC 9935, keyUsage
`keyEncipherment`). Nothing is configured: this service encapsulates to an
ML-KEM certificate and wraps to RSA or agrees with EC as it always has.

| Who holds the ML-KEM certificate | Where it comes from |
|---|---|
| An application's WS-Trust decryption key (requests sent to it) | `api applications/issue-wstrust-decryption-key '{"application":"esb1","keyAlg":"ml-kem-768"}'`, or an uploaded pair ([Configure WS-Trust](configure-ws-trust.md#an-applications-own-decryption-key-pair)) |
| A WS-Trust response recipient | the application's `wstrustEncryptionCertificate` |
| A SAML 2.0 service provider | its metadata's `use="encryption"` KeyDescriptor, or `samlEncryptionCertificate` |

The wire form is the debugger's, byte for byte:

```xml
<xenc:EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element">
  <xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
  <ds:KeyInfo>
    <xenc:EncryptedKey>
      <xenc:EncryptionMethod Algorithm="http://www.w3.org/2026/08/xmldsig-more#ml-kem-768">
        <xenc11:KeyDerivationMethod Algorithm="http://www.w3.org/2021/04/xmldsig-more#hkdf">
          <dsig-more:HKDFParams>
            <dsig-more:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>
            <dsig-more:Info>base64("<kem uri>|<cipher uri>")</dsig-more:Info>
            <dsig-more:KeyLength>32</dsig-more:KeyLength>
          </dsig-more:HKDFParams>
        </xenc11:KeyDerivationMethod>
      </xenc:EncryptionMethod>
      <ds:KeyInfo>the recipient's certificate, or a dsig11:DEREncodedKeyValue</ds:KeyInfo>
      <xenc:CipherData><xenc:CipherValue>the ML-KEM ciphertext</xenc:CipherValue></xenc:CipherData>
    </xenc:EncryptedKey>
  </ds:KeyInfo>
  <xenc:CipherData><xenc:CipherValue>IV, ciphertext, tag</xenc:CipherValue></xenc:CipherData>
</xenc:EncryptedData>
```

| Method | URI |
|---|---|
| ML-KEM-512, -768, -1024 | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` |
| HKDF | `http://www.w3.org/2021/04/xmldsig-more#hkdf` |
| PRF (written) | `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256`; `hmac-sha384` and `hmac-sha512` are read too |

KeyLength is in octets and must be the content cipher's key. A recipient of
an ML-KEM key is named by its certificate, by a WS-Security reference to it,
or by a `dsig11:DEREncodedKeyValue` holding its key (raw or a
SubjectPublicKeyInfo).

| Refused | Code |
|---|---|
| A ciphertext of the wrong length for its parameter set | `STS-KEYS-0277` |
| No HKDF KeyDerivationMethod, an unknown PRF, or a KeyLength that is not the cipher's | `STS-KEYS-0278` |
| A private key of another type than the parameter set the document names | `STS-KEYS-0279` |
| HMAC-SHA-1 as the PRF while `crypto.allowLegacyHashes` is off | `STS-KEYS-0280` |
| The wrong key of the right type (ML-KEM rejects implicitly; the AES-GCM tag refuses) | `STS-KEYS-0022` |

A federation relationship's XML encryption key is still RSA or EC.

### Composite ML-KEM (provisional identifiers)

Since #2696, XML Encryption can also encapsulate to a **composite ML-KEM**
key, which combines ML-KEM with a classical key agreement. The three
composites are those of draft-ietf-lamps-pq-composite-kem-24:

| Key type (`keyAlg`) | Composite | URI (**provisional**) |
|---|---|---|
| `ml-kem-768-x25519` | MLKEM768-X25519 | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-768-x25519` |
| `ml-kem-768-p256` | MLKEM768-ECDH-P256 | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-768-p256` |
| `ml-kem-1024-p384` | MLKEM1024-ECDH-P384 | `http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024-p384` |

They are used where ML-KEM is used: as the EncryptedKey's EncryptionMethod,
with the same HKDF KeyDerivationMethod and AES-256-GCM. The CipherValue holds
the composite ciphertext, which is the ML-KEM ciphertext followed by the
classical one.

The recipient is identified the same way as for ML-KEM: by its certificate,
by a WS-Security reference to that certificate, or by a
`dsig11:DEREncodedKeyValue` holding the raw composite public key. An
application's WS-Trust decryption key and a SAML service provider's
encryption certificate may each hold a composite key. Such a key is issued
with `keyAlg` `ml-kem-768-x25519`, `ml-kem-768-p256` or `ml-kem-1024-p384`,
and its keyUsage is `keyEncipherment`.

**Off by default, and enabled per XML surface.** Each surface lists the
composites it uses in its own setting: `wstrust.xmlComposites`,
`saml2.xmlComposites`, `saml11.xmlComposites` or `wsfed.xmlComposites`. A
surface that does not list a composite neither encrypts to it nor decrypts
with it, and reports `STS-KEYS-0296`.

**The identifiers are provisional, and will change.** No standard yet names
an XML identifier for a composite KEM. These URIs belong to this service and
the debugger, and they will change when a standard publishes identifiers. A
pure ML-KEM recipient, an RSA recipient and an EC recipient are unaffected.

## What the service reports about itself

* `/admin/crypto-metadata` → *Key establishment, surface by surface* shows each
  surface's state (JWE out, JWE in, federation, OID4VP, refresh tokens, TLS,
  XML Encryption), read from the settings in force in the realm.
* `/admin/keys` lists the realm's post-quantum decryption keys with the
  **PQC KEM** badge.
* `GET /admin-api/crypto` returns the same information as JSON.
