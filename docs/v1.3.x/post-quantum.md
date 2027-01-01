---
title: Post-quantum cryptography support
nav_order: 6
---

# Post-quantum cryptography support

**iya-sts supports post-quantum cryptography.** It signs and verifies with:

* **ML-DSA** (FIPS 204) at all three parameter sets, ML-DSA-44, ML-DSA-65
  and ML-DSA-87. In JOSE and COSE these use the identifiers of RFC 9964
  (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; COSE -48, -49, -50) and its `AKP`
  key type.
* **SLH-DSA** (FIPS 205).
* **Composite ML-DSA**, an ML-DSA key and a classical ECDSA, EdDSA or RSA key
  that sign together, under RFC 10073 (X.509), RFC 10082 (CMS) and
  draft-ietf-jose-pq-composite-sigs (JOSE and COSE).

It establishes keys with **ML-KEM** (FIPS 203): on every TLS listener, in
JWE, XML Encryption, S/MIME, OpenPGP and Kerberos PKINIT.

This page lists every place the service uses public-key cryptography and
says, for each, which post-quantum algorithms it supports and what happens
with no configuration. Every algorithm, with its name on each surface, is on
[Supported algorithms](supported-algorithms.md). A running realm publishes
what it actually does at `GET /crypto/metadata` and on the console's
**Cryptography** page (`/admin/crypto-metadata`, **Algorithms, by
surface**). A [narrated overview](pqc-hybrid-overview-video.md) walks
through the settings, the metadata and the client libraries in six
minutes.

## At a glance

**Post-quantum with no configuration:**

* **TLS key exchange** on every listener, LDAPS included:
  `SecP384r1MLKEM1024` is offered first. `X25519MLKEM768` and
  `SecP256r1MLKEM768` stay selectable.
* **Passkeys:** registration requests ML-DSA-87, ML-DSA-65 and ML-DSA-44
  before any classical algorithm, so an authenticator that can make an
  ML-DSA passkey makes one.
* **JOSE:** every realm publishes ML-DSA, SLH-DSA and composite keys in its
  JWKS (`kty: AKP`), lists them in discovery, and verifies them wherever a
  client may sign (client assertions, request objects, DPoP proofs, and
  more). A federation partner's OpenID Connect tokens are the exception:
  classical only, for now ([Federation](federation.md#post-quantum-support)).
* **Encryption to a recipient that holds an ML-KEM key:** XML Encryption and
  S/MIME use ML-KEM whenever the recipient's certificate carries one.
* **The SSH user certificate authority** signs with ML-DSA-65 first.

**Available, and chosen per realm, client or relationship:**

* signing ID Tokens, access tokens and every other JWT with ML-DSA, SLH-DSA
  or a composite;
* SAML and WS-* signatures with ML-DSA or SLH-DSA;
* a certificate authority, or a dual-signature hybrid one, with ML-DSA or
  SLH-DSA keys;
* verifiable credentials signed with ML-DSA, SLH-DSA or a composite;
* post-quantum-only operation (`keys.pqcOnly`, `tls.pqcOnly`).

**The classical defaults are kept on purpose.** Every
[Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms)
verifies ML-DSA, SLH-DSA and the composite algorithms this service
publishes for its protocol. A new realm still signs access tokens and ID
Tokens ES384 (`oauth2.idTokenSigningAlg` puts ID Tokens back on RS256,
which OpenID Connect Discovery requires to be offered), and a relying
party outside that set may not verify ML-DSA yet.
[Post-quantum migration plan](post-quantum-migration.md) moves a realm one
reversible step at a time.

## Every use case

**Bold** in the *Default* column marks a use case that is post-quantum with
no configuration. *Hybrid* means a composite algorithm, or a classical and a
post-quantum signature side by side.

### Transport

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| TLS key exchange (every listener, LDAPS included) | ML-KEM groups | `SecP384r1MLKEM1024` (default); `X25519MLKEM768` and `SecP256r1MLKEM768` stay selectable | **On, P-384 hybrid first** | RFC 10024; OpenSSL 3.5 | `tls.groups`, `tls.pqcOnly` | [TLS](tls.md) |
| TLS certificates | ML-DSA-44/65/87 | RSA and ML-DSA certificates side by side | RSA | FIPS 204, RFC 9881 | `tls.certificateAlgorithms`, `tls.signatureAlgorithms` | [TLS](tls.md) |

### Tokens and protocol messages

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| OAuth 2.0 and OpenID Connect: ID Tokens, access tokens, UserInfo, introspection, JARM and logout tokens | ML-DSA-44/65/87, SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s | the seven JOSE composites | **Published and verified**; signs ES384 unless chosen | RFC 9964; draft-ietf-jose-pq-composite-sigs | `keys.postQuantumSigning`, `keys.signingAlgorithms`, `keys.pqcOnly`, `oauth2.accessTokenSigningAlg` (or a named authorization server's `access_token_signing_alg`), `oauth2.idTokenSigningAlg`, a client's `*_signed_response_alg` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| Client authentication, request objects, RFC 7523 grants | the same, verified | the same | **Accepted** | RFC 9964 | `keys.acceptedSigningAlgorithms` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| DPoP proofs, and Key Binding's bound ID Tokens | every post-quantum JWS algorithm | the seven JOSE composites | **Accepted** | RFC 9449, RFC 9964 | `keys.postQuantumSigning` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| Refresh tokens: the signed JWT inside the JWE | ML-DSA-44/65/87, SLH-DSA | the seven JOSE composites | The access token's algorithm | RFC 9964 | `oauth2.refreshTokenSigningAlg` (or a named authorization server's `refresh_token_signing_alg`); the JWE is the next row | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| Refresh tokens: the JWE around it (always encrypted, to the realm's own unpublished keys) | ML-KEM-512/768/1024 and their key-wrap forms, HPKE | X-Wing (`HPKE-10-KE`) and the other hybrid HPKE suites | **Classical, CNSA 1.0**: A256KW / A256GCM, and RSA 3072 and P-384 keys for RSA-OAEP and ECDH-ES (#2712) | draft-ietf-jose-pqc-kem, draft-ietf-jose-hpke-encrypt | `oauth2.refreshTokenEncryptionAlg`, `oauth2.refreshTokenEncryptionEnc` (or a named authorization server's `refresh_token_encryption_alg` and `refresh_token_encryption_enc`), `oauth2.refreshTokenEncryptionKeyBits`, `oauth2.refreshTokenEncryptionCurve` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| The access-token status list (JWT and CWT) | ML-DSA-44/65/87 | the five COSE composites (the two -03 composites have no CWT identifier) | RS256 | RFC 9964; draft-ietf-oauth-status-list | `oauth2.accessTokenStatusListSigningAlg` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| RFC 8414 `signed_metadata` | ML-DSA-44/65/87 | the seven JOSE composites | ES384 | RFC 8414, RFC 9964 | `oauth2.signedMetadataAlgorithm` | [OAuth and OpenID Connect](oauth-oidc.md#post-quantum-support) |
| Software statements this realm issues | ML-DSA-44/65/87, SLH-DSA | the seven JOSE composites | RS256 | RFC 7591, RFC 9964 | `oauth2.softwareStatementSigningAlg` | [JWT assertions](jwt-assertions.md#post-quantum-support) |
| This service as a FAPI client: `private_key_jwt`, request objects, DPoP proofs; DPoP to a Bluesky server | ML-DSA-44/65/87 | the seven JOSE composites | PS256; DPoP ES256 | FAPI 1.0 Advanced, FAPI 2.0, RFC 9449 | a relationship's `fedFapiSigningAlg`, `fedDpopAlg` | [Federation](federation.md#post-quantum-support) |
| JWE key establishment | ML-KEM-512/768/1024, HPKE | X-Wing, ML-KEM-768 + P-256, ML-KEM-1024 + P-384 | Off | draft-ietf-jose-pqc-kem, draft-ietf-jose-hpke-encrypt | `keys.offerKemEncryption`, `keys.encryptionKemAlgs` | [Post-quantum key establishment](post-quantum-encryption.md) |
| HTTP Message Signatures (RFC 9421) | every post-quantum JWS algorithm verified; responses ML-DSA-44/65/87 | the seven JOSE composites, verified and as a response choice | Accepted while post-quantum signing is on; responses ES256 | RFC 9421 section 3.3.7 | `oauth2.httpSignatureResponseAlg` | [OAuth security](oauth-security.md) |
| SAML 2.0, SAML 1.1, WS-Trust, WS-Federation signatures | ML-DSA-44/65/87, SLH-DSA | ML-DSA-65-ES384, ML-DSA-87-ES384 (RFC 10073), off by default, enabled per surface, under **provisional** identifiers (#2696) | Verified; signs RSA-SHA256 | draft-eastlake-rfc9231bis-xmlsec-uris | `saml.signatureAlgorithms`, `keys.signerModel` | [SAML 2.0](saml2-sso.md#post-quantum-support), [WS-Trust](ws-trust.md#post-quantum-support) |
| SAML and WS-* encryption | ML-KEM-512/768/1024 | MLKEM768-X25519, MLKEM768-ECDH-P256, MLKEM1024-ECDH-P384 (draft-ietf-lamps-pq-composite-kem-24), off by default, enabled per surface, under **provisional** identifiers (#2696) | **ML-KEM whenever the recipient's certificate holds one** | draft-eastlake-rfc9231bis-xmlsec-uris, RFC 9935 | the recipient's certificate | [Post-quantum key establishment](post-quantum-encryption.md) |
| GNAP | ML-DSA, SLH-DSA; post-quantum zcap suites | composite JWS | JWT access tokens the realm's default algorithm; zcap EdDSA | As JOSE; W3C Quantum-Resistant Cryptosuites | `gnap.accessTokenSigningAlg`, `keys.*`, `gnap.zcapCryptosuite` | [GNAP](gnap.md#post-quantum-support) |
| Shared Signals (SSF, CAEP, RISC) | ML-DSA, SLH-DSA | the seven JOSE composites | RS256 (the CAEP interoperability profile) | As JOSE | `ssf.signingAlgorithm` | [Shared Signals](shared-signals.md#post-quantum-support) |
| OpenID Federation | ML-DSA-44/65/87 | the seven JOSE composites | ES384 | RFC 9964, draft-ietf-jose-pq-composite-sigs | `oidfed.signingAlg` | [OpenID Federation](oidfed.md#post-quantum-support) |

### PKI

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| X.509 certificate authority | ML-DSA, SLH-DSA | dual signature (X.509 clause 9.8); composite leaves (RFC 10073) | EC P-384 (the TLS and SCEP authorities RSA-3072) | FIPS 204/205, RFC 9881, RFC 9909, RFC 10073 | `pki.keyAlgorithm`, `pki.alternativeKeyAlgorithm` | [PKI](pki.md#post-quantum-support) |
| CRLs and OCSP | ML-DSA, SLH-DSA (a post-quantum authority) | a hybrid authority signs them classically only | the authority's classical key | no hybrid profile exists yet | `pki.keyAlgorithm` | [PKI](pki.md#post-quantum-support) |
| CMS SignedData | ML-DSA | ML-DSA-87-ES384, ML-DSA-65-ES384, ML-DSA-65-ES256 | Off unless chosen | RFC 9882, RFC 10082 | `krb5.pkinitKdcKeyAlgorithm` | [Kerberos](kerberos.md#post-quantum-support) |
| EST | ML-DSA requests; ML-KEM server-generated keys | ML-DSA-87-ES384, ML-DSA-65-ES384 (csrattrs) | Offered | RFC 9881, RFC 9935, RFC 10073 | `est.*` | [EST](est.md#post-quantum-support) |
| ACME, SCEP | ACME: certificates for post-quantum keys, and ML-DSA and SLH-DSA account keys; SCEP: none | ACME: all seven JOSE composites as account keys | ACME account keys accepted while post-quantum signing is on; SCEP RSA | RFC 8555, RFC 9964, RFC 8894 | `acme.*`, `keys.postQuantumSigning` | [ACME](acme.md#post-quantum-support), [SCEP](scep.md#post-quantum-support) |
| SSH user certificate authority | ML-DSA-65 | a classical authority beside it | **ML-DSA-65 first** | this service's own wire name, `ssh-mldsa-65` | `pki.sshUserCaAlgorithms` | [PKI](pki.md#post-quantum-support) |
| A person's own RFC 7523 and RFC 7522 key pairs (`/portal/signing-key`) | ML-DSA-44/65/87, SLH-DSA, each shown by name and kind in the portal's language | every composite ML-DSA key (RFC 10073), named with its ECDSA, EdDSA or RSA half | the certificate authority's key algorithm, named on the first choice | FIPS 204/205, RFC 10073 | `pki.personSelfService`, the realm's RSA floors | [JWT assertions](jwt-assertions.md#post-quantum-support) |
| Policy exports | ML-DSA-44/65/87 | the seven JOSE composites | ES384 | RFC 9964, RFC 10073 | `pki.policyExportAlgorithm` | [Policies](policies.md) |
| Hardware security modules (PKCS#11) | ML-DSA, SLH-DSA in the module | ML-DSA-87-ES384, ML-DSA-65-ES384 as two token keys; others in software | software until the module supports it | PKCS#11 3.2 | `keys.pkcs11CompositeKeys` | [HSM](hsm.md) |

### Authentication

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| Passkeys (WebAuthn) | ML-DSA-44/65/87 | the five COSE composites: ML-DSA-87-ES384, ML-DSA-65-ES384, ML-DSA-65-ES256, ML-DSA-44-ES256, ML-DSA-44-Ed25519 (provisional COSE -57 to -54 and -58), offered unticked | **ML-DSA requested first** | RFC 9964; draft-ietf-jose-pq-composite-sigs | `webauthn.algorithms`, `webauthn.pqcOnly`, `postQuantumRequired` | [Passkeys](passkeys.md#post-quantum-support) |
| Kerberos PKINIT | ML-KEM-512/768/1024; ML-DSA replies | composite CMS | DH/ECDH; the KDC key EC P-384 | draft-ietf-kitten-pkinit-pqc, RFC 9882, RFC 10082 | `krb5.pkinitKdcKeyAlgorithm` | [Kerberos](kerberos.md#post-quantum-support) |
| Kerberos tickets | symmetric (AES-256) | — | **AES-256** | Grover: about 128-bit | `krb5.enctypes` | [Kerberos](kerberos.md) |
| PIV smart cards | ML-DSA, SLH-DSA rekey in the signature slots | — | Off (a post-login activity) | FIPS 204/205 | `pivTarget` | [PIV smart cards](smart-cards-piv.md) |
| Device-bound sessions (DBSC) | none | — | ES256 / RS256 | DBSC fixes its list | — | [Sessions](sessions.md) |
| SPIFFE node attestation | ML-DSA, SLH-DSA agent keys | composite | Accepted | FIPS 204/205 | `spiffe.x509pop*` | [SPIFFE](spiffe.md#post-quantum-support) |

### Credentials and identity

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| OpenID4VCI: `dc+sd-jwt` and `jwt_vc_json` | every asymmetric JWS algorithm: ML-DSA, SLH-DSA | the seven JOSE composites | ES384 | RFC 9964 | `oid4vci.credentialSigningAlgorithm` | [OpenID4VCI](oid4vci.md#post-quantum-support) |
| VC API `vc+jwt` and `vc+sd-jwt` | ML-DSA-44/65/87 issuers; ML-DSA and SLH-DSA verified | an issuer for each of the seven JOSE composites | ECDSA; a post-quantum issuer is named by the caller | RFC 9964, draft-ietf-jose-pq-composite-sigs | `keys.postQuantumSigning` | [VC API](vc-api.md#post-quantum-support) |
| Federation partners' ID Tokens and this service's federation keys | ML-DSA, SLH-DSA (AKP partner keys) | the seven JOSE composites | Accepted while post-quantum signing is on | RFC 9964 | `federation.jwtAlgorithms`, `keys.postQuantumSigning` | [Federation](federation.md#post-quantum-support) |
| Data Integrity credentials (VC API, status lists, zcap) | `mldsa44-jcs-2024`, `slhdsa128-jcs-2024` | — (no hybrid cryptosuite exists) | ECDSA; a zcap is `mldsa44-jcs-2024`; `bbs-2023` only when named | W3C Quantum-Resistant Cryptosuites (draft) | `vc.cryptosuites` | [Verifiable credentials](verifiable-credentials.md) |
| `vc+cose` credentials | ML-DSA-44/65/87: verified while post-quantum signing is on; the VC API issues only where `cose.algorithms` names one | the five COSE composites, the same way | classical | RFC 9964; draft-ietf-jose-pq-composite-sigs-07 | `cose.algorithms`, `keys.postQuantumSigning` | [Verifiable credentials](verifiable-credentials.md) |
| OpenID4VP verifier | the twelve post-quantum and composite JWS algorithms, on credentials, status lists, Key Binding JWTs, VP JWTs and the Request Object | the seven JOSE composites | Accepted (except in wallet compatibility mode) | RFC 9964 | `oid4vp.requestObjectSigningAlgorithm`, `oid4vp.x509SigningAlgorithm` | [OpenID4VP](oid4vp.md#post-quantum-algorithms) |
| OpenID4VP responses | ML-KEM via HPKE | ML-KEM-1024 + P-384 (HPKE-12-KE); X-Wing stays selectable | **On, HPKE-12-KE then ECDH-ES** | HPKE drafts; HAIP | `oid4vp.responseEncryptionKeyAlgs` | [OpenID4VP](oid4vp.md) |
| Status lists in CWT form | ML-DSA-44/65/87 | the five COSE composites, signed when the credentials are; SLH-DSA and the two -03 composites have no COSE number, so the list is JWT only there | as the credentials' algorithm | RFC 9964; draft-ietf-jose-pq-composite-sigs-07 | `oid4vci.credentialSigningAlgorithm`, `cose.algorithms` | [Verifiable credentials](verifiable-credentials.md) |
| DID documents | application keys ML-DSA-44/65/87, pasted or generated (#2714), signing the Domain Linkage Credential; person keys ML-DSA-44/65/87 when chosen | the seven JOSE composites (pasted, generated for an application, or chosen for person keys) | person keys ES384; generated application keys ES256 | RFC 9964, draft-ietf-jose-pq-composite-sigs | `did.personKeyAlgorithm`, the `algorithm` of `generate-did-key`, `keys.postQuantumSigning` | [Applications](applications.md#a-did-describing-an-application), [Person DIDs](person-dids.md) |
| mdoc (ISO/IEC 18013-5) | ML-DSA-44/65/87: verified on `issuerAuth` and `DeviceAuth` while post-quantum signing is on | the five COSE composites, the same way | **ML-DSA-87** (set ES256 for a stock ISO wallet) | RFC 9964; draft-ietf-jose-pq-composite-sigs-07. ISO/IEC 18013-5 lists neither, so a stock wallet will not verify such an mdoc | `oid4vci.mdocSigningAlgorithm`, `keys.postQuantumSigning` | [OpenID4VCI](oid4vci.md#post-quantum-support) |

### Mail

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| S/MIME | ML-KEM recipients and issuance | — | **ML-KEM when the certificate holds it** | RFC 9935, RFC 9629, RFC 9810 | `mail.smimeContentEncryption` | [Mail](mail.md) |
| OpenPGP (read, verify, encrypt to) | SLH-DSA | ML-DSA-87 + Ed448 and ML-KEM-1024 + X448 by default; ML-DSA-65 + Ed25519 and ML-KEM-768 + X25519 stay selectable | **On for the Ed448 and X448 hybrids** | RFC 9980 | `openpgp.algorithms`, `openpgp.pqcOnly` | [OpenPGP](openpgp.md) |
| DKIM | none | — | RSA (Ed25519 available) | no post-quantum algorithm is registered | `mail.dkimAlgorithm` | [Mail](mail.md) |

### At rest

| Use case | Post-quantum | Hybrid | Default | Standards | Settings | More |
|---|---|---|---|---|---|---|
| Directory and refresh-token encryption | symmetric (AES-256); ML-KEM/HPKE optional for refresh tokens | — | **AES-256-GCM** (refresh tokens A256KW / A256GCM, CNSA 1.0) | Grover: about 128-bit | `keys.directoryCipher`, `oauth2.refreshTokenEncryptionAlg` | [Encryption at rest](encryption-at-rest.md) |

## What is not post-quantum yet

Each gap closes when a named standard, or a library that implements it,
arrives. [Post-quantum migration plan](post-quantum-migration.md) names the
trigger for each.

* **mdoc in a stock wallet**: this service issues and verifies a
  post-quantum mdoc, but ISO/IEC 18013-5 lists no ML-DSA or composite
  algorithm, so a wallet or reader built to it will not verify one. ES256
  stays the default.
* **DKIM**: no post-quantum algorithm is registered.
* **SSH**: there is no IETF ML-DSA certificate format; `ssh-mldsa-65` is
  this service's own name.
* **Composite certificate authorities and TLS certificates**: OpenSSL cannot
  yet use a composite key on a TLS chain.
* **XML Signature composites** and **hybrid Data Integrity cryptosuites**:
  no identifier exists.
* **Drafts that may still change**: the JOSE KEM, HPKE, composite JOSE and
  COSE, and PKINIT drafts. When final identifiers are published they are
  added beside the draft ones, which stay accepted.

## Token size, and what carries the token

A post-quantum signature is much larger than a classical one, and a token
goes through things that are not the identity provider: proxies, load
balancers, web servers, cookies and logs. When one of them has a limit on
header size, the request fails there, usually with a `400` or a `431`, and
nothing appears in this service's logs.

### How much larger

One access token, with the same claims (a 571-character payload) and `x5u` in
its header, as this service issues it. The last column is the token and a
[DPoP](oauth-security.md) proof signed in the same algorithm, both of
which travel in the headers of every request:

| Signed with | Signature | Access token | Token and DPoP proof |
|---|---|---|---|
| ES256 | 64 bytes | 894 characters | 1,496 |
| **ES384** (the default) | 96 bytes | 936 | |
| RS256 | 256 bytes | 1,147 | |
| ML-DSA-44 | 2,420 bytes | 4,046 | 10,013 |
| ML-DSA-65 | 3,309 bytes | 5,231 | 13,521 |
| ML-DSA-65-ES384 (hybrid) | 3,412 bytes | 5,385 | |
| ML-DSA-87 | 4,627 bytes | 6,989 | 18,174 |
| SLH-DSA-SHA2-128s | 7,856 bytes | 11,315 | 22,406 |
| An opaque access token | none | 43 | |

* **Base64url adds a third**, so ML-DSA-65's 3,309 bytes are 4,412
  characters.
* **A hybrid costs little more than ML-DSA alone**: the classical half is
  about 100 bytes.
* **DPoP more than doubles it.** The proof carries its own public key as well
  as a signature, and is made for every request.
* **Your tokens are larger than these** by whatever claims you add.
* **The refresh token grows too** (7,159 characters under ML-DSA-65), but it
  travels in the body of a request to the token endpoint, where these limits
  do not apply.

### The limits it meets

The defaults, from each product's own documentation in December, 2026:

| Product | Default limit on request headers |
|---|---|
| [nginx](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) | 8 KB for one header (`large_client_header_buffers 4 8k`) |
| [Apache HTTP Server](https://httpd.apache.org/docs/2.4/mod/core.html#limitrequestfieldsize) | 8,190 bytes for one header (`LimitRequestFieldSize`) |
| [Apache Tomcat](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html) | 8 KB for all of them (`maxHttpRequestHeaderSize`) |
| [HAProxy](https://docs.haproxy.org/3.0/configuration.html) | 16 KB buffer (`tune.bufsize`) |
| [Node.js](https://nodejs.org/docs/latest-v24.x/api/cli.html) | 16 KB for all of them over HTTP/1.1 (`--max-http-header-size`) |
| [AWS Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html) | 16 KB for one header, 64 KB for all; not adjustable |
| [ASP.NET Core Kestrel](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.server.kestrel.core.kestrelserverlimits.maxrequestheaderstotalsize) | 32 KB for all of them (`MaxRequestHeadersTotalSize`) |
| [Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto) | 60 KB for all of them (`max_request_headers_kb`) |
| [Go `net/http`](https://pkg.go.dev/net/http#DefaultMaxHeaderBytes) | 1 MB for all of them (`MaxHeaderBytes`) |

A limit on **all** headers counts cookies too, and the smallest limit on the
path is the one that decides.

**This service's own limit is 64 KB for all request headers together.** Past
it an HTTP/1.1 request is answered `431`, logged as `STS-HTTP-0026`, and an
HTTP/2 request has its stream refused with no status. Every row of the table
above fits. Lower it with [`http.maxHeaderBytes`](configuration.md), for every
listener or for one of them. HTTP/2 counts 32 more bytes for each header, and a
client's first request may be sent before it has been told the limit. Over
HTTP/1.1 the limit was 16 KB before this setting existed, and refused a DPoP
request signed with ML-DSA-87.

A cookie is held to about 4 KB by browsers, which no ML-DSA-65 token fits. An
application should keep tokens on its server and give the browser a session
cookie.

### What this service does about it

* **Classical by default.** Access tokens are signed ES384 until somebody
  chooses otherwise, and one named authorization server can move before the
  rest of its realm (`access_token_signing_alg`).
* **`x5u`, not `x5c`.** A token names its certificate chain by address, about a
  hundred bytes, instead of carrying it
  ([PKI](pki.md#a-signed-token-names-its-certificate-chain)).
* **A cap on the `groups` claim.** Past `groups.claimMaxBytes` (4,096 bytes)
  the token carries a reference to the list and not the list.
* **Reference tokens.** `oauth2.accessTokenFormat` set to `opaque` makes every
  new access token of the realm a 43-character handle, and
  `oauthAccessTokenFormat` does it for one application. The resource server
  asks for its claims at `/oauth2/introspect`, and can have the answer signed
  in a post-quantum algorithm
  ([RFC 9701](token-samples.md#introspection-response-as-a-jwt-rfc-9701)),
  in a response body, where size does no harm.

### What to do in front of your own services

**Treat reference tokens as an interim step, or as the destination.** They
let a realm retire classical signatures on access tokens without any proxy
noticing, at the price of a call per token, which the resource server can
cache for a short time. In this order:

1. **Measure.** Send a request with an 8 KB, then a 16 KB `Authorization`
   header along the real path, through every proxy, and see what answers. Do
   it before changing an algorithm.
2. **Raise the limits you own**, on every hop, to at least 32 KB for all
   headers.
3. **Where you do not own a hop**, or it cannot be raised, use opaque access
   tokens, or have a gateway at the edge introspect the opaque token and
   pass the claims on inside your own network.
4. **Send less.** Release only the claims a resource server reads, ask for one
   audience per token, and keep tokens out of cookies and URLs.
5. **Choose the parameter set for the lifetime.** An access token lives for
   minutes, and its signature only has to hold that long. ML-DSA-44 saves
   about 1,200 characters against ML-DSA-65, and nearly 3,000 against
   ML-DSA-87. A policy such as CNSA 2.0 may still require ML-DSA-87.
6. **Watch for `400` and `431` at the proxies**, not only here, as each client
   moves.

**An opaque token does not shrink a DPoP proof.** The proof still carries its
own key and signature: about 8.3 KB alone in ML-DSA-65, and 11.2 KB in
ML-DSA-87. With DPoP, raise the limits, or sign the proof in a classical
algorithm for the time being.

**The format can be chosen for one application.** Set `oauthAccessTokenFormat`
to `opaque` on the resource server whose path cannot carry a large token, or on
one client, and the rest of the realm keeps its JWTs
([how the format is decided](oauth-oidc.md#opaque-access-tokens-for-one-application)).
ID Tokens are
always JWTs; they are read from a response body, so their size matters only
where an application puts one in a header, a cookie or a URL.

### The Iya authentication libraries

Every [Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms)
verifies the post-quantum signatures this service makes for its protocol, and
their test suites cover them, so no change is needed in the library when a
realm moves. `iya-pep` is not one of these libraries. The limit on header size belongs to the web
server or framework the library runs in (Tomcat, Kestrel, Node.js and so on),
and to what is in front of it. Set it there.

## Checking a running realm

* `GET /crypto/metadata` (no sign-in), also as `.json`, `.xml`, `.jwt` and a
  signed `.xml`: what each surface signs with and accepts, and why an
  algorithm is not in use.
* `/admin/crypto-metadata`, **Algorithms, by surface**: the same in the
  console. Keys and certificates carry PQC, PQC+ (composite), PQC KEM and
  PQC alt badges.
* `/.well-known/openid-configuration` and `/oauth2/jwks`: every
  `*_alg_values_supported` list, and the realm's `AKP` keys.

## Related

* [Video: post-quantum and hybrid cryptography, an overview](pqc-hybrid-overview-video.md)
* [Supported algorithms](supported-algorithms.md): every algorithm, every
  surface
* [Signature algorithms](crypto.md): the settings
* [Post-quantum migration plan](post-quantum-migration.md)
* [Post-quantum key establishment](post-quantum-encryption.md)
* [Post-quantum JWT signatures, with a video](post-quantum-jwt-signatures.md)
* [Cryptographic inventory](crypto-inventory.md)
* [Authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms):
  every Iya authentication library verifies these algorithms
