---
title: Post-quantum migration plan
---

# Post-quantum migration plan

This page is for an operator planning how a deployment moves to post-quantum
cryptography, and for an assessor checking that a plan exists. It answers
four questions for each place iya-sts uses public-key cryptography: what it
does by default, what post-quantum options exist today and which setting
turns each on, what the wider ecosystem still prevents, and what comes next.
It is the migration plan ASVS 5.0.0 requirement 11.1.4 asks for.

The algorithms themselves are described elsewhere:
[Signature algorithms](crypto.md) for the per-realm signature policy,
[Post-quantum key establishment](post-quantum-encryption.md) for ML-KEM and
HPKE, [Key management](key-management.md) for the key inventory, and
[PKI](pki.md) for certificates. This page links to them rather than repeating
them.

## The rules the plan follows

* **No supported algorithm is ever removed.** That holds for classical
  algorithms and, above all, for post-quantum ones. A setting may stop a
  realm *using* an algorithm; the code that signs, verifies, encrypts or
  decrypts with it stays. A token, certificate, credential or message made
  before a change can still be checked after it.
* **Classical algorithms stay available** for every relying party, client,
  wallet and authenticator that cannot yet handle a post-quantum one.
* **Migration is by policy, per realm and per surface.** One realm can sign
  post-quantum only while another, serving older clients, signs RS256. Within
  a realm, JOSE, COSE, XML, Data Integrity, X.509 and TLS each have their own
  lists ([Signature algorithms](crypto.md#the-settings)).
* **Both are published during a move.** A new post-quantum key is published
  beside the classical one, so a relying party can fetch it before it is
  needed. A realm narrows to post-quantum only when its relying parties can
  verify it.
* **A combination the libraries cannot handle is refused, or falls back.**
  Where a client library or the TLS stack cannot read a construction, the
  service refuses the setting with an error code, or uses the classical
  default and logs that it did. It never sends something the other side
  cannot read. The composite certificate authority below is the main case.
* **Key establishment before signatures.** Data encrypted today can be
  recorded and decrypted once a quantum computer exists ("harvest now,
  decrypt later"). A signature only has to hold while it is checked. So TLS
  key exchange and encryption move first, and signatures follow as
  verifiers catch up.

### The hybrid and composite stance

A post-quantum algorithm is new, and a classical one is well studied. Where a
standard or draft allows it, iya-sts offers a **hybrid** that combines both,
so the result is secure while either half holds:

| Where | Hybrid offered | Default |
|---|---|---|
| TLS key exchange | SecP384r1MLKEM1024 by default; X25519MLKEM768 and SecP256r1MLKEM768 stay selectable | **On**: `SecP384r1MLKEM1024` in `tls.groups` |
| JWE key establishment | X-Wing (`HPKE-10`, ML-KEM-768 + X25519) and the other HPKE hybrids | Off (`keys.offerKemEncryption`, `keys.encryptionKemAlgs`); on for OpenID4VP responses |
| JWS signatures | Seven composite ML-DSA + ECDSA or EdDSA algorithms (draft-ietf-jose-pq-composite-sigs-07, and two from -03) | Published and accepted while `keys.postQuantumSigning` is on; no client gets one unless it asks |
| X.509 certificate authorities | A second, ML-DSA key and signature in each certificate (ITU-T X.509 clause 9.8) | Off (`pki.alternativeKeyAlgorithm` `none`) |
| A realm's signing keys | Each classical key certified together with an ML-DSA key (`keys.signerModel` `hybrid-groups`) | Off (`per-algorithm`) |
| OpenPGP | RFC 9980 composites: ML-DSA-87+Ed448 and ML-KEM-1024+X448 by default; ML-DSA-65+Ed25519 and ML-KEM-768+X25519 stay selectable | The Ed448 and X448 hybrids (`openpgp.algorithms`) |
| XML signatures and XML Encryption (WS-Trust, SAML 2.0, SAML 1.1, WS-Federation) | ML-DSA-65-ES384 and ML-DSA-87-ES384 (RFC 10073); MLKEM768-X25519, MLKEM768-ECDH-P256 and MLKEM1024-ECDH-P384 (draft-ietf-lamps-pq-composite-kem-24), under **provisional** XML identifiers (#2696) | Off, enabled per surface (`<surface>.xmlComposites`, `<surface>.signatureAlgorithm`) |

Pure post-quantum algorithms (ML-DSA, SLH-DSA, ML-KEM) are offered beside the
hybrids, not instead of them.

## How to tell where a realm stands

* **Cryptography** (`/admin/crypto-metadata`), tab **Algorithms, by surface**,
  shows for each surface what the realm signs with and accepts, and why an
  algorithm is not used. **Key establishment, surface by surface** shows the
  same for encryption. `GET /admin-api/crypto` returns it as JSON, and
  `GET /crypto/metadata` publishes it with no sign-in.
* The same page's **Post-quantum** tab has **Signatures, surface by
  surface**: whether each signature surface has a post-quantum or composite
  algorithm in force, only available, or none, read from the same policy,
  with what the realm signs with now and the settings that decide it. An
  algorithm the realm refuses or replaces is never shown as in force: an XML
  surface whose key has no certificate yet names the algorithm it signs with
  until then. Algorithms a surface only accepts count as available. It
  also counts the TLS handshakes on this
  node by the key exchange they negotiated, and how many were ML-KEM
  (`GET /admin-api/tls/key-exchange`): whether clients are ready for
  `tls.pqcOnly`.
* `/admin/keys` and `/admin/pki` mark every post-quantum key with **PQC**, a
  composite with **PQC+**, an ML-KEM key with **PQC KEM** and a classical key
  with an alternative post-quantum key with **PQC alt**
  ([Which key pairs are post-quantum](pki.md#which-key-pairs-are-post-quantum)).
* **Monitoring → Passkeys** (`/admin/passkey-report`) counts people by
  whether their passkeys are post-quantum
  ([Measuring the move](passkeys.md#measuring-the-move-to-post-quantum-passkeys)).
* **Post-login activities** report each person's progress, also as a
  [Reporting](reporting.md) source
  ([Following the migration](post-login-activities.md#following-the-migration)).

## Surface by surface

Each section gives today's default, the post-quantum options and their
settings, what the ecosystem limits, and the next steps. Settings are per
realm unless the section says otherwise. Every one is described in
[Configuration](configuration.md).

**Every *Future* step has a trigger**: the named specification reaching
RFC (or W3C Recommendation, or a published ISO amendment), or a named
library shipping the support, and what iya-sts does when it arrives. A
date cannot be given, because none of these depend on iya-sts. When a
trigger fires, the change follows the rules above: the new algorithm is
added beside the old ones, nothing is removed, and a default changes only
in a release whose notes say so.

### JOSE and JWT signing

[Post-quantum JWT signatures](post-quantum-jwt-signatures.md) shows the two
settings that sign a realm's access tokens and an application's ID tokens
with ML-DSA, in a video where both are verified on idptools.com.

**Today.** A realm holds one key per JWS algorithm (`keys.signerModel`
`per-algorithm`): an RSA key, six curve keys and twelve post-quantum keys.
The post-quantum keys are ML-DSA-44, -65 and -87 (RFC 9964 for JOSE, FIPS
204), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the seven
composites `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`,
`ML-DSA-87-ES384` and `ML-DSA-44-Ed25519` (draft-ietf-jose-pq-composite-sigs-07)
and `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` (-03, which -07 dropped)
(`common/pq_jose.js`). A composite key made since 1.2.0 writes its ECDSA half
as -07 and RFC 10073 do (`0x04 || x || y`, an ECPrivateKey, a DER signature);
one kept from before signs in -03's raw form under the key it published, and
both forms are accepted from a client. Access and refresh tokens are signed
ES384 by default (#2529; RS256 on an install upgraded from 1.1), and ID Tokens
RS256 unless a client registers another algorithm.
`keys.postQuantumSigning` is **on by default**: the post-quantum keys are in
`/oauth2/jwks`, their algorithms are in the discovery lists, a client may
register one, and the realm verifies them. Each is also certified by the
realm's JOSE signing Issuing CA.

**Post-quantum options now.**

| Setting | Default | What it does |
|---|---|---|
| `keys.postQuantumSigning` | `true` | Publish, sign with when asked, and verify the post-quantum and composite JWS algorithms |
| `keys.signingAlgorithms` | empty | The algorithms the realm signs with, in order. Its first usable algorithm becomes the default for anything that does not name one |
| `keys.acceptedSigningAlgorithms` | empty | The algorithms the realm accepts from anybody |
| `keys.pqcOnly` | `false` | Sign only with post-quantum algorithms on JOSE, COSE, XML and Data Integrity |
| `keys.signerModel` | `per-algorithm` | `hybrid-groups` gives five signer groups keys of their own, each classical key certified with an ML-DSA key |
| a client's `id_token_signed_response_alg` and the other `*_signed_response_alg` | per client | One client moves to ML-DSA while the others stay on RS256 |

**What the ecosystem limits.**

* Every [Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms)
  verifies ML-DSA, SLH-DSA and the JOSE composites, and accepts an `AKP`
  key. A client library outside that set may not, and some reject a JWK
  Set holding an `AKP` key they do not know. A realm whose clients include
  such a library can turn `keys.postQuantumSigning` off; nothing
  post-quantum is then published.
* Proxies, load balancers and web servers limit the size of request headers,
  and a DPoP-bound ML-DSA token passes 8 KB, and with ML-DSA-87 16 KB
  ([token size](post-quantum.md#token-size-and-what-carries-the-token)).
* OpenID Connect Discovery requires RS256 for ID Tokens. Even with
  `keys.pqcOnly` on, RS256 stays for a client that registered it or
  registered no algorithm.
* The composites and SLH-DSA in JOSE are Internet-Drafts and may change.
* In an HSM, the realm's published ML-DSA and SLH-DSA keys are made in the
  module when it offers PKCS#11 3.2's `CKM_ML_DSA` or `CKM_SLH_DSA`
  mechanisms, and in software when it does not. No PKCS#11 mechanism signs
  a composite, so five of the seven composites are always made in software.
  With `keys.pkcs11CompositeKeys` on, ML-DSA-87-ES384 and ML-DSA-65-ES384 are
  held as two token keys and signed half by half (#2637); that needs a
  module and a PKCS#11 binding that pass ML-DSA's context string, which the
  image's binding cannot yet, so today they too are made in software
  (`STS-KEYS-0291`)
  ([Keys in an HSM](hsm.md#a-realms-signing-keys-in-the-hsm)).

**Next steps.**

1. *Done*: post-quantum keys published and verified by default; clients can
   opt in one at a time.
2. *Done*: per-realm ordered sign and accept lists, and `keys.pqcOnly`
   (#1368).
3. *Operator's step*: move clients that can verify ML-DSA to it, through their
   registration. Waits on each client's library.
4. *Operator's step*: put an ML-DSA algorithm first in `keys.signingAlgorithms`
   for a realm whose clients all verify it, then `keys.pqcOnly`. Waits on the
   same.
5. *Future*: an RS256-free ID Token default. **Trigger**: an OpenID
   Foundation errata set or successor of OpenID Connect Discovery 1.0
   (section 3, `id_token_signing_alg_values_supported`) and Core 1.0
   (section 15.1) that no longer requires RS256. **Then** a realm with
   `keys.pqcOnly` on signs the ID Token of a client that registered no
   algorithm with the first ML-DSA algorithm in `keys.signingAlgorithms`;
   RS256 stays for a client that asks for it.
6. *Future*: the composite and SLH-DSA JWS identifiers made final.
   **Trigger**: draft-ietf-jose-pq-composite-sigs and
   draft-ietf-cose-sphincs-plus published as RFCs. **Then** the RFC's
   identifiers are added beside the draft ones, which are still accepted
   from a client that registered them, and a release note says which
   identifier a new key is published under.

### SAML and XML signatures

**Today.** XML signatures (SAML 2.0, SAML 1.1, WS-Federation, WS-Trust) use
the realm's `xml` RSA key, `rsa-sha256` by default (`saml.signatureAlgorithm`).
Incoming XML signatures in RSA, ECDSA, EdDSA, DSA, ML-DSA and SLH-DSA are
verified ([SAML 2.0](saml2-sso.md)).

**Post-quantum options now.** In a realm with `keys.signerModel`
`hybrid-groups`, `saml.signatureAlgorithm` may be `ml-dsa-44`, `ml-dsa-65`,
`ml-dsa-87` or `slh-dsa-sha2-128s`, under the identifiers of
draft-eastlake-rfc9231bis-xmlsec-uris; WS-Trust responses are signed with them
too (#2601). Each such key has a certificate of its own for KeyInfo, and SAML
metadata lists every XML signing certificate. `saml.signatureAlgorithms` and
`saml.acceptedSignatureAlgorithms` narrow what the realm signs with and
accepts. `keys.pqcOnly` also narrows XML, and needs `hybrid-groups` for a
post-quantum XML key to exist. See
[Signer groups](pki.md#signer-groups-a-key-pair-per-use-in-a-chosen-set-of-algorithms).

**Composites, per surface (#2696).** Each XML surface (WS-Trust, SAML 2.0,
SAML 1.1, WS-Federation) has its own `<surface>.signatureAlgorithm`. When it
is empty, which is the default, the surface uses `saml.signatureAlgorithm`.
A surface may also choose `ml-dsa-65-es384` or `ml-dsa-87-es384`, the RFC
10073 composites of ML-DSA and ECDSA P-384. It signs with one only when
`<surface>.xmlComposites` lists that composite too. The same list enables the
composite ML-KEMs for XML Encryption on that surface. These composites are
off by default, and are never enabled by one setting for all XML. **Their
XML identifiers are provisional and will change**, because no standard names
them yet ([WS-Trust → Composite algorithms](ws-trust.md#composite-hybrid-algorithms)).

**What the ecosystem limits.**

* The ML-DSA and SLH-DSA XML identifiers are drafts, and few service
  providers verify them. The composite identifiers are this service's own,
  and only this service and the debugger verify them.
* **Post-quantum XML Encryption rests on an individual Internet-Draft.** XML
  Encryption 1.1 defines no KEM. Since #2601 this service encapsulates to
  ML-KEM-512, -768 or -1024 whenever the recipient's certificate holds an
  ML-KEM key (a SAML service provider's encryption KeyDescriptor or
  `samlEncryptionCertificate`, a WS-Trust recipient), with the methods of
  draft-eastlake-rfc9231bis-xmlsec-uris and an HKDF-derived content key
  ([XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem)).
  Few service providers can decrypt it yet, and the realm's own encryption
  KeyDescriptor in metadata stays RSA.

**Next steps.**

1. *Done*: post-quantum XML signing in `hybrid-groups` realms, and
   verification of post-quantum XML signatures.
2. *Operator's step*: move a partner to an ML-DSA signature once it verifies
   one.
3. *Done*: ML-KEM XML Encryption to any recipient whose certificate holds
   an ML-KEM key (#2601). *Future*: the identifiers made final. **Trigger**:
   an IETF RFC succeeding RFC 9231 (*Additional XML Security Uniform
   Resource Identifiers*) that publishes the ML-KEM key transport, and an XML
   security library a service provider uses (xmlsec1, Apache Santuario) that
   implements it. **Then** the published identifiers are added beside the
   draft ones.
4. *Done, provisionally*: composite ML-DSA signatures and composite ML-KEM
   encryption on every XML surface, each enabled per surface (#2696).
   *Future*: the provisional identifiers replaced. **Trigger**: a published
   XML identifier for an RFC 10073 composite or a composite ML-KEM. **Then**
   the published identifier is used, and the provisional one is kept as a
   legacy mode.
5. *Future*: the ML-DSA and SLH-DSA XML signature identifiers made final.
   **Trigger**: a W3C or IETF document publishing the xmldsig-more
   identifiers this service uses today. **Then** the published identifiers
   are added and the draft ones stay accepted.

### X.509 and the certificate authority hierarchy

**Today.** One Root, an Intermediate per realm, and an Issuing CA per use
case ([PKI](pki.md)). New authorities are EC P-384 (`pki.keyAlgorithm`,
CNSA 1.0's classical signature; RSA before 1.2.0). The realm's post-quantum JOSE
keys are leaves of the hierarchy, each with its own certificate. Certificate
paths with ML-DSA, SLH-DSA and composite signatures are validated
(`pki.acceptedSignatureAlgorithms` narrows them).

**Post-quantum options now.**

| Setting | Default | What it does |
|---|---|---|
| `pki.keyAlgorithm` | `ec-p384` | A new authority's key: also ML-DSA or SLH-DSA |
| `pki.alternativeKeyAlgorithm` | `none` | A hybrid hierarchy: each authority holds a second, post-quantum key and signs every certificate twice (clause 9.8). ML-DSA-87 is the recommended value |
| `altKeyAlg` on `POST /admin-api/pki/build`, `build-root` and `build-scope` | | The same, per build |
| `pki.sshUserCaAlgorithms`, `pki.sshUserCaPqcOnly`, `pki.sshUserCaPqcAlongsideClassical` | `ssh-mldsa-65` first | The SSH user CA ([PKI](pki.md#the-signature-algorithms)) |

A hybrid-aware validator, this service among them, requires both signatures
on a path in its own hierarchy, so "RSA and ML-DSA" cannot be downgraded to
"RSA or ML-DSA" (`STS-PKI-0201`, `STS-PKI-0202`). A validator that does not
know the extensions sees an ordinary chain.

**What the ecosystem limits.**

* **No certificate authority may have a composite ML-DSA key.** The TLS
  library the listeners use cannot read one, and the Root, the process branch
  and each realm's Intermediate are on some listener's chain. A build that
  names a composite key is refused (`STS-PKI-0272`, `STS-PKI-0274`); where
  only `pki.keyAlgorithm` names one, the build uses the classical default and
  logs `STS-PKI-0273` or `STS-PKI-0275`. Composite keys are still issued to
  applications and people, marked *not usable by TLS clients*.
* A hybrid certificate is larger: an ML-DSA-87 alternative adds about 7 KB to
  each CA certificate and 4.6 KB to each leaf. Some products refuse it (an EST
  client that limits an enroll response to 4 KB, for example). A process
  branch whose chain would exceed a TLS client's 102400-byte certificate list
  is refused (`STS-PKI-0270`).
* **CRLs and OCSP responses carry one signature.** In a hybrid hierarchy
  (`pki.alternativeKeyAlgorithm`) they are signed with the authority's
  classical key only. ITU-T X.509 (10/2019) clause 9.8 lets the
  `altSignatureAlgorithm` and `altSignatureValue` extensions appear in a
  CRL, but RFC 5280 does not profile them, no verifier checks them, and an
  OCSP response (RFC 6960) has no place for a second signature at all. An
  authority built with an ML-DSA or SLH-DSA `pki.keyAlgorithm` signs its CRLs
  and OCSP responses with that key.
* **Stock OpenSSH cannot verify an ML-DSA certificate.** `ssh-mldsa-65` is
  this service's own wire name.

**Next steps.**

1. *Done*: pure ML-DSA and SLH-DSA authorities, hybrid hierarchies, and
   path validation of all of them.
2. *Operator's step*: rebuild a realm's branch with `altKeyAlg` once its
   relying parties accept the larger certificates. A hierarchy keeps what it
   was built with, so this is a rebuild, not a setting change.
3. *Done*: the `piv-reissue` post-login activity, which re-issues PIV
   smart-card certificates once the realm's EST Issuing CA is post-quantum
   ([The PIV re-issue](post-login-activities.md#the-piv-re-issue)).
   `pivTarget` `rekey` asks for an ML-DSA or SLH-DSA subject key in a
   signature slot (9a, 9c or 9e) and does not ask for slot 9d: a KEM
   cannot sign the certificate request (RFC 9935). A card that cannot
   make that key leaves the activity due. The rest of the smart-card
   migration is still open (#2009).
4. *Future*: composite-keyed authorities. **Trigger**:
   draft-ietf-lamps-pq-composite-sigs published as an RFC (it has been, as
   RFC 10073) **and** an OpenSSL
   release whose default provider loads a composite ML-DSA key from a
   certificate on a TLS chain (OpenSSL 3.5 and 3.6 do not), shipped in the
   node release the image uses. **Then** `STS-PKI-0272` and `STS-PKI-0274`
   no longer refuse a composite `pki.keyAlgorithm`, and `STS-PKI-0273` and
   `STS-PKI-0275` no longer fall back.
5. *Future*: a second, post-quantum signature on CRLs and OCSP responses in
   a hybrid hierarchy. **Trigger**: an IETF RFC (LAMPS) profiling X.509
   clause 9.8's alternative signature for CRLs, or defining one for RFC 6960
   OCSP responses, and a verifier (OpenSSL) that checks it. **Then** a
   hybrid authority signs its CRLs (and, if profiled, its OCSP responses)
   with both keys, and a classical verifier sees what it sees today.
6. *Future*: an SSH user CA a stock `sshd` verifies post-quantum.
   **Trigger**: an RFC from the IETF sshm working group defining ML-DSA
   public keys and signatures for SSH (RFC 4253) and its certificates, and
   an OpenSSH release implementing it (OpenSSH 10 has post-quantum key
   exchange, `mlkem768x25519-sha256`, and no post-quantum signature).
   **Then** the standard name is added beside `ssh-mldsa-65`, which stays
   accepted, and the ML-DSA authority's line is published for
   `TrustedUserCAKeys`.

### TLS listeners

These settings are process-wide, not per realm. A custom listener has its own
copies in `listeners.realm` and `listeners.applications`
([Listeners](listeners.md)).

**Today.** Key exchange is hybrid by default: `tls.groups` puts
SecP384r1MLKEM1024 first, then X448, P-384 and P-521. X25519MLKEM768,
SecP256r1MLKEM768, X25519 and P-256 stay selectable. The service image's
OpenSSL 3.5 negotiates them with any client that offers one. The server
certificate is RSA (`tls.certificateAlgorithms` `rsa`).
`tls.signatureAlgorithms` lists ML-DSA first, so a client certificate signed
with ML-DSA is accepted.

**Post-quantum options now.**

| Setting | Default | What it does |
|---|---|---|
| `tls.groups` | `SecP384r1MLKEM1024`, then X448, P-384 and P-521 | The key-exchange groups |
| `tls.pqcOnly` | `false` | TLS 1.3 only, 256-bit suites only, and ML-KEM groups only. A client offering none is refused at the handshake. Signatures are not restricted |
| `tls.certificateAlgorithms` | `rsa` | Add `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`. With `rsa,ml-dsa-65` (or `ec-p384,ml-dsa-87`) OpenSSL serves the certificate that matches what the client offered, so old and new clients share a port. ECDSA, EdDSA and fixed RSA sizes are values too; at most one RSA size and one ECDSA curve |
| `tls.signatureAlgorithms` | ML-DSA, then ECDSA, EdDSA, RSA-PSS, RSA PKCS #1 v1.5 | What the listeners sign with and accept from a client certificate |

**What the ecosystem limits.**

* An ML-DSA server certificate is refused by everything older than OpenSSL
  3.5, so RSA stays the default and comes first.
* `tls.pqcOnly` does not restrict signatures, because a recorded handshake
  cannot be forged later and few clients accept an ML-DSA certificate.
* Composite certificates cannot be loaded (above).

**How many clients come post-quantum.** Every completed handshake on the
main port, LDAPS, the debugger and the custom listeners is counted by the
key exchange group it negotiated, read from the session OpenSSL holds.
**Cryptography** (`/admin/crypto-metadata`), tab **Post-quantum**, draws
the counts per listener and group, and `GET /admin-api/tls/key-exchange`
answers them. **Monitoring → TLS connection** (`GET
/admin-api/tls-connection`) shows the group of the connection the request
came on ([TLS](tls.md#which-key-exchange-clients-negotiated)).

**Next steps.**

1. *Done*: hybrid key exchange by default, `tls.pqcOnly`, ML-DSA
   certificates served beside RSA on every listener, LDAPS included, and a
   count of the key exchanges clients negotiated.
2. *Operator's step*: turn on `tls.pqcOnly` once every client offers an
   ML-KEM group. Waits on clients; the key exchange counts show when the
   classical ones have stopped.
3. *Operator's step*: add an ML-DSA certificate with `rsa,ml-dsa-65`, and
   later put it first. Waits on clients' TLS stacks.

### Kerberos

**Today.** `krb5.enctypes` defaults to `18,17,20,19,23`. Product mode uses
19 and 20 (RFC 8009) alone unless `krb5.allowSha1Enctypes` is on, and never
23 (rc4-hmac). PKINIT replies are signed with an EC P-384 key
(`krb5.pkinitKdcKeyAlgorithm`, #2529; EC P-256 on an install upgraded from
1.1) unless that setting names an ML-DSA or composite id.

**Post-quantum options now.** Pure ML-KEM-512, ML-KEM-768 and ML-KEM-1024,
from the editor's copy of draft-ietf-kitten-pkinit-pqc. `id-pkinit-KEMKeyData`
is `{ id-pkinit 7 }` (`1.3.6.1.5.2.3.7`) and `kemInfo` is EXPLICIT `[2]`.
The reply key is HKDF-SHA-512 over `PkinitKEMSuppPubInfo`, which is not
sent. `krb5.pkinitKdcKeyAlgorithm` may be `ml-dsa-44`, `ml-dsa-65` or
`ml-dsa-87`; the reply is then signed under RFC 9882 with SHA-512. It may
also be a hybrid composite, `mldsa87-ecdsa-p384-sha512` or
`mldsa65-ecdsa-p384-sha512`, signed under RFC 10082 with SHA-512 while
`keys.postQuantumSigning` is on; an AuthPack signed with one is verified
([#2636](https://github.com/rcbj/iya-sts/issues/2636)). An ML-KEM exchange under the classical
default `ec-p384` is confidentiality only. Classical Diffie-Hellman stays,
and a client that takes the first offered group stays on ECDH P-256.
Composite KEMs are refused. The PA-PK-AS-REQ hint is not sent. Ticket
enctypes stay symmetric: Grover's algorithm leaves AES-256 at about
128-bit strength ([Kerberos](kerberos.md)).

**What the ecosystem limits.** No shipping MIT, Heimdal or Windows client
sends this, and an ML-KEM AuthPack needs TCP (RFC 5021). No post-quantum
Kerberos enctype is standardised. A client that follows the draft's
downgrade section rejects an ML-KEM exchange signed by the default EC
P-256 key. These bytes may move if the RFC does.

**Next steps.**

1. *Done*, against the editor's copy: the KDC accepts pure ML-KEM beside
   Diffie-Hellman, and signs with ML-DSA or an RFC 10082 composite when
   `krb5.pkinitKdcKeyAlgorithm` names one.
2. *When the RFC is published*: move any OID or tag that changed.
3. *When a client ships*: set `krb5.pkinitKdcKeyAlgorithm` to an ML-DSA id
   and restart, so the KDC certificate is remade. Diffie-Hellman stays for
   every other client.

### S/MIME and OpenPGP

**Today.** Mail encrypted with S/MIME is RFC 5083 AuthEnvelopedData under
AES-256-GCM (`mail.smimeContentEncryption`). A recipient certificate may be
RSA, ECDH on P-256, P-384 or P-521, or **ML-KEM** (RFC 9935), carried as a
KEMRecipientInfo (RFC 9629) (#2124). OpenPGP accepts RFC 9980's composites and
its three SLH-DSA algorithms first, and the classical algorithms after them
(`openpgp.algorithms`).
[OpenPGP](openpgp.md) has the full list.

**Post-quantum options now.**

| Setting | Default | What it does |
|---|---|---|
| `openpgp.algorithms` | every supported algorithm, post-quantum first | Which algorithms a registered key may use: RFC 9980's ML-DSA composites and SLH-DSA-SHAKE-128s, -128f and -256s (v6 keys) sign, its ML-KEM composites encrypt |
| `openpgp.pqcOnly` | `false` | A newly registered key must use a post-quantum algorithm (a composite or SLH-DSA). Keys already registered keep working |
| the portal's **An ML-KEM certificate from this service** (the OpenPGP and S/MIME tab of Tokens and keys, `/portal/tokens-and-keys#tk-openpgp`; the account API's `smime-kem-challenge` and `smime-kem-issue`) | | The realm's EST Issuing CA issues an ML-KEM S/MIME certificate on a proof of possession (below) |
| `openpgp.pqcAlongsideClassical` | `false` | A newly registered key must carry a post-quantum and a separate classical algorithm |
| the `pqc-mail-encryption` post-login activity | off | Asks people whose mail is encrypted to a classical key to register an ML-KEM OpenPGP key or upload an ML-KEM S/MIME certificate. The classical OpenPGP key is kept beside the new one for the profile's `mailKeepClassical` days (90 by default) |

**What the ecosystem limits.**

* **A KEM key cannot sign a certification request**, so an ML-KEM S/MIME
  certificate is issued on a challenge-response proof of possession
  instead (RFC 9810, CMP, section 5.2.8.3.3; `KEMKPOPChallengeResp` in
  section 5.2.8.4): the person sends their
  ML-KEM public key, the service encapsulates to it, the person recovers
  the shared secret with `openssl pkeyutl -decap` (OpenSSL 3.5) and sends
  it back, and only then does the realm's EST Issuing CA issue the
  certificate (the `email` profile, `keyEncipherment` alone as RFC 9935
  requires). A person may still upload one instead
  ([OpenPGP](openpgp.md#an-ml-kem-smime-certificate-issued-here)).
* Recording that an OpenPGP signature was made on a card has no draft, so
  a key the mail activity registers is not marked hardware-bound.
* **DKIM has no post-quantum algorithm registered** ([Mail](mail.md)).
  `mail.dkimAlgorithm` is `rsa-sha256` or `ed25519-sha256`.
* The activity is offered only where the runtime can encapsulate to ML-KEM
  (`crypto.smimeKemAvailable()`); a sign-in is never held for something that
  cannot be done.

**Next steps.**

1. *Done*: ML-KEM S/MIME recipients and RFC 9980 OpenPGP keys, SLH-DSA
   among them, and the post-login mail activity (#2009 phase 2).
2. *Done*: ML-KEM S/MIME certificates issued by the realm on a proof of
   possession (#2220).
3. *Future*: post-quantum DKIM. **Trigger**: an RFC that registers a
   post-quantum signing algorithm (ML-DSA or a composite) in the IANA
   DomainKeys Identified Mail *Key Type* registry of RFC 6376, as RFC 8463
   did for Ed25519, and a receiving mail provider that verifies it.
   **Then** `mail.dkimAlgorithm` gains the value, the DNS record to publish
   is shown beside the RSA or Ed25519 one, and a message can carry both
   signatures.

### WebAuthn and passkeys

**Today.** `webauthn.algorithms` requests, in order, `ML-DSA-87`, `ML-DSA-65`,
`ML-DSA-44` (RFC 9964), then `ES384` and `RS256`. `EdDSA` and `ES256` stay
selectable and are not requested until the list names them. The hybrid
`ML-DSA-87-ES384` and `ML-DSA-65-ES384` (#2630, provisional COSE -57 and -56
from draft-ietf-jose-pq-composite-sigs-07) are offered and never requested by
default; an administrator ticks them
([Hybrid passkeys](passkeys.md#hybrid-composite-passkeys)). An authenticator
picks the first it supports, so a device that can make an ML-DSA passkey
does, and every other device makes a classical one.

**Post-quantum options now.**

| Setting | Default | What it does |
|---|---|---|
| `webauthn.algorithms` | ML-DSA first, then classical | What a new passkey may use, in preference order |
| `webauthn.pqcAlongsideClassical` | `false` | Lets a person hold a classical and a post-quantum passkey side by side, each in its own lane |
| `webauthn.pqcOnly` | `false` | Requests ML-DSA only; a classical passkey already enrolled keeps signing in |
| the passkey policy's `postQuantumRequired` | `off` | `sign-in` refuses a classical passkey at sign-in (`STS-AUTHN-0356`); `registration-and-sign-in` refuses one at registration too (`STS-AUTHN-0355`). Selected per group or application |
| `webauthn.postQuantumAllowCredentials` | `narrow` | While post-quantum is required, which passkeys are offered |
| the `pqc-passkey-migration` post-login activity | off | Asks people with only a classical passkey to register an ML-DSA one |

**What the ecosystem limits.** Most authenticators cannot make an ML-DSA
passkey yet ([Where ML-DSA passkeys are expected to work](passkeys.md#where-ml-dsa-passkeys-are-expected-to-work)).
A save that requires post-quantum passkeys while the realm offers no ML-DSA
is refused (`STS-AUTHN-0357`).

**Next steps.**

1. *Done*: ML-DSA requested first, side-by-side lanes, the passkey report
   (#942), the migration activity (#939, #1096) and `postQuantumRequired`.
2. *Operator's step*: start `pqc-passkey-migration` for a group, follow
   *classical only* on the passkey report, then set `postQuantumRequired` for
   that group ([Before requiring post-quantum passkeys](passkeys.md#measuring-the-move-to-post-quantum-passkeys)).
   Waits on people's authenticators.

### Verifiable credentials

**Today.** `dc+sd-jwt` and `jwt_vc_json` credentials and their status lists
are signed with `oid4vci.credentialSigningAlgorithm`, `ES384` by default,
which may be any JWS algorithm including the post-quantum ones. Data Integrity
(the VC API, Bitstring status lists, zcap) has the `mldsa44-jcs-2024` and
`slhdsa128-jcs-2024` cryptosuites beside the ECDSA, EdDSA and `bbs-2023`
ones (`vc.cryptosuites`). OpenID4VP responses are encrypted to an
HPKE-12-KE key (ML-KEM-1024 + P-384) first and P-256 second
(`oid4vp.responseEncryptionKeyAlgs` `HPKE-12-KE,ECDH-ES`). X-Wing stays
selectable.

**Post-quantum options now.** `oid4vci.credentialSigningAlgorithm`,
`vc.cryptosuites`, `vc.acceptedCryptosuites`, `cose.algorithms` and
`oid4vp.responseEncryptionKeyAlgs`. A person can also choose the signing
algorithm when they make an offer on the portal.

**What the ecosystem limits.**

* No wallet accepts a post-quantum credential signature yet. With
  `oid4vc.walletCompatibility` on (off by default), every post-quantum and
  composite algorithm is left out of OpenID4VCI and OpenID4VP metadata.
* The W3C Quantum-Resistant Cryptosuites are a First Public Working Draft.
* `bbs-2023` (`ldp_vc`) is pairing-based and has no post-quantum
  replacement; it is the only algorithm that gives selective disclosure and
  unlinkable presentations.
* An ISO mdoc's Mobile Security Object is signed with a post-quantum COSE
  algorithm only where `oid4vci.mdocSigningAlgorithm` names one (ML-DSA or a
  composite, #2687): ISO/IEC 18013-5 lists none, so a stock wallet does not
  verify it ([OpenID4VCI](oid4vci.md#post-quantum-support)).

**Next steps.**

1. *Done*: post-quantum credential signing, cryptosuites and hybrid response
   encryption.
2. *Operator's step*: move `oid4vci.credentialSigningAlgorithm` to ML-DSA once
   the realm's wallets and verifiers accept it. A credential already issued
   keeps its algorithm.
3. *Done, offered off* (#2687): an mdoc's Mobile Security Object may be
   signed with ML-DSA-44/65/87 or one of the five COSE composites,
   chosen by `oid4vci.mdocSigningAlgorithm`, by a document signer of that
   key under an ML-DSA-87 IACA; ES256 stays the default and every offer may
   still choose it. The verifier accepts them, and an mdoc's CWT status list
   signed with them, while post-quantum signing is on. *Operator's step*:
   choose one once the realm's wallets verify it.
   **Trigger for the default**: an amendment or revision of ISO/IEC 18013-5
   (section 9.1.2) that lists an ML-DSA COSE algorithm, and wallets that
   verify it.
4. *Future*: the W3C quantum-resistant cryptosuites made final.
   **Trigger**: the W3C *Quantum-Resistant Cryptosuites* reaching
   Recommendation. **Then** the final cryptosuite names are added beside
   `mldsa44-jcs-2024` and `slhdsa128-jcs-2024`, which stay accepted.

### KEM and encryption at rest

**Today.** Values the service stores are sealed with AES-256-GCM (or
AES-256-SIV for directory data, `keys.directoryCipher`) under data keys
wrapped by a key-encryption key ([Encryption at rest](encryption-at-rest.md)).
These are symmetric, and a 256-bit key is the usual choice for quantum
resistance. Refresh tokens are encrypted with `A256KW`
(`oauth2.refreshTokenEncryptionAlg`).

JWE encryption to and from clients can use ML-KEM and HPKE
([Post-quantum key establishment](post-quantum-encryption.md)):

| Setting | Default | What it does |
|---|---|---|
| `keys.offerKemEncryption` | `false` | Offer ML-KEM and HPKE where the realm encrypts to a client's key (ID Token, UserInfo, JARM, introspection, OpenID4VCI responses) |
| `keys.encryptionKemAlgs` | empty | Hold and publish a decryption key per algorithm, for request objects, assertions and OpenID4VCI requests encrypted to the realm |
| `oauth2.refreshTokenEncryptionAlg` | `A256KW` | May be any of the ML-KEM and HPKE algorithms; refresh tokens are sealed to the realm itself, so no client sees the change |
| `fedEncryptionKeyType` (per federation relationship) | | `x-wing` or `ml-kem-768`, so a partner can encrypt ID Tokens to this service |

**What the ecosystem limits.**

* Every JWE ML-KEM and HPKE algorithm is from an Internet-Draft, and the
  hybrid HPKE draft has expired. That is why both settings are off by default.
* The [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms)
  accept an `AKP` key. Some other client libraries reject a JWK Set that
  holds one, so `keys.encryptionKemAlgs` is empty by default.
* A key management service that wraps data keys with RSA (Azure RSA keys) is
  not post-quantum; an AES-256 key in the KMS avoids it
  ([The key-encryption key in a KMS](encryption-at-rest.md#the-key-encryption-key-in-a-key-management-service)).
* A SAML or WS-Federation federation relationship's own encryption key is
  still RSA or EC: `fedEncryptionKeyType` offers `x-wing` and `ml-kem-768` to
  OpenID Connect relationships only. Encryption to a service provider's
  ML-KEM certificate works (#2601).

**Next steps.**

1. *Done*: ML-KEM and HPKE in JOSE, X-Wing first for OpenID4VP, symmetric
   sealing at rest.
2. *Operator's step*: turn on `keys.offerKemEncryption` and set
   `keys.encryptionKemAlgs` for a realm whose clients handle AKP keys.
   The [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms)
   already do.
3. *Future*: on by default. **Trigger**: draft-ietf-jose-pqc-kem and
   draft-ietf-jose-hpke-encrypt published as RFCs (the hybrid HPKE draft,
   draft-reddy-cose-jose-pqc-hybrid-hpke, has expired and is not a
   trigger). **Then** a release turns `keys.offerKemEncryption` on by
   default under the RFC identifiers, the draft ones still accepted, and
   `keys.encryptionKemAlgs` stays empty until every client that reads the
   realm's JWKS handles AKP keys. The Iya authentication libraries already
   do.

## Moving a realm today

A realm moves in this order. Each step is reversible, and none removes an
algorithm.

1. **Look.** Open `/admin/crypto-metadata` in the realm and read **Algorithms,
   by surface** and **Key establishment, surface by surface**.
2. **Key establishment.** Keep `tls.groups` at its default. Where the
   clients allow it, set `keys.encryptionKemAlgs` and `keys.offerKemEncryption`,
   and start the `pqc-mail-encryption` activity.
3. **Publish.** Keep `keys.postQuantumSigning` on, so the realm's ML-DSA keys
   are in `/oauth2/jwks` and its algorithms in discovery before any token is
   signed with them. A relying party that caches the JWK Set has them in time.
   Before any token grows, check the path it takes: a post-quantum access token
   is four to seven times the size of an ES384 one, and many proxies stop at
   8 KB of headers. Where a hop cannot be raised, **opaque access tokens are
   the interim step** (`oauth2.accessTokenFormat` `opaque` for the realm, or
   `oauthAccessTokenFormat` for one application); see
   [Token size, and what carries the token](post-quantum.md#token-size-and-what-carries-the-token).
4. **Move clients one at a time.** Register `id_token_signed_response_alg`
   (and the other `*_signed_response_alg` values) as an ML-DSA algorithm for
   each client whose library verifies it.
5. **Change the realm's order.** Put an ML-DSA algorithm first in
   `keys.signingAlgorithms`, and in `saml.signatureAlgorithms` and
   `vc.cryptosuites` where those surfaces are ready. Keep the classical
   algorithms in the list and in the accept lists, so a client that still
   asks for RS256 gets it.
6. **Certificates.** Rebuild the realm's branch with an alternative ML-DSA key,
   and add an ML-DSA listener certificate with `tls.certificateAlgorithms`.
7. **People.** Start `pqc-passkey-migration`, follow the passkey report, then
   set `postQuantumRequired`.
8. **Post-quantum only.** Turn on `keys.pqcOnly` and `tls.pqcOnly` only when
   the realm's relying parties all verify post-quantum signatures and offer
   ML-KEM groups. What the realm *accepts* does not change, so classical
   client assertions still verify.

Try each step in a test realm first ([Trust realms](trust-realms.md)). A write
that would lock a realm out, such as an accept list that leaves out what the
realm signs with, is refused ([Signature algorithms](crypto.md#how-a-list-behaves)).

## Known gaps

What the plan cannot do yet, and what would close each one.

| Gap | Where | What would close it |
|---|---|---|
| No composite-keyed certificate authority | `common/config.js` (`pki.keyAlgorithm`), `STS-PKI-0272`–`0275` | RFC 10073 (published), and an OpenSSL release (with the node release that links it) that loads a composite ML-DSA key from a certificate on a TLS chain; OpenSSL 3.5 and 3.6 do not |
| A hybrid hierarchy's CRLs and OCSP responses carry the classical signature only | [PKI](pki.md) | An IETF RFC profiling ITU-T X.509 (10/2019) clause 9.8's `altSignatureAlgorithm` and `altSignatureValue` for CRLs, or defining a second signature for RFC 6960 OCSP responses, and a verifier that checks it |
| PKINIT follows the editor's copy of draft-ietf-kitten-pkinit-pqc, not a published RFC, and no shipping client sends it | `common/config.js` (`krb5.pkinitKdcKeyAlgorithm`) | The published RFC, if an OID or tag moved, and a PKINIT client (MIT Kerberos, Heimdal, Windows) that sends it; then set the KDC key to an ML-DSA id |
| Post-quantum XML Encryption uses the identifiers of an individual Internet-Draft | [Post-quantum key establishment](post-quantum-encryption.md#xml-encryption-with-ml-kem) | An IETF RFC succeeding RFC 9231 that publishes draft-eastlake-rfc9231bis-xmlsec-uris's ML-KEM key transport, and xmlsec1 or Apache Santuario implementing it |
| The hybrid passkeys use provisional COSE identifiers | [Passkeys](passkeys.md#hybrid-composite-passkeys), `common/crypto_impl/algorithm_registry.js` (`PROVISIONAL_COSE`) | IANA assigning COSE identifiers to ML-DSA-87-ES384 and ML-DSA-65-ES384 from draft-ietf-jose-pq-composite-sigs, and authenticators that make them |
| No post-quantum DKIM | [Mail](mail.md), `common/config.js` (`mail.dkimAlgorithm`) | An RFC registering a post-quantum algorithm in RFC 6376's IANA DKIM Key Type registry, as RFC 8463 did for Ed25519, and receivers that verify it |
| An mdoc's Mobile Security Object is ML-DSA-87 by default (`oid4vci.mdocSigningAlgorithm`) is listed by no ISO/IEC 18013-5 table, so a stock wallet does not verify it | [OpenID4VCI](oid4vci.md#post-quantum-support) | An amendment of ISO/IEC 18013-5 listing an ML-DSA COSE algorithm (RFC 9964) for the Mobile Security Object, and wallets that verify it |
| `ssh-mldsa-65` is this service's own wire name; stock OpenSSH cannot verify it | [PKI](pki.md) | An RFC from the IETF sshm working group defining ML-DSA public keys and signatures for SSH (RFC 4253) and its certificates, and an OpenSSH release that implements it; OpenSSH 10 has post-quantum key exchange (`mlkem768x25519-sha256`), and OpenSSH 10.6 enabled a hybrid signature of its own, `ssh-mldsa44-ed25519`, which is not ML-DSA-65 and is not yet an RFC |
| A Policy Enforcement Point signs with ES256 or RS256 only: its credential, the remote PEP container and the `iya-pep` libraries take no post-quantum key, and the container verifies a nudge in a classical algorithm only | [Remote PEP](remote-pep.md) | ML-DSA and composite keys in the credential, the container and each library |
| Credential-signing keys have no scheduled rotation, so a move to a new algorithm does not retire the old key on a schedule | `docs/v1.3.x/verifiable-credentials.md:958` | A rotation job for credential-signing keys |

## Related

* [Signature algorithms](crypto.md)
* [Post-quantum key establishment](post-quantum-encryption.md)
* [Key management](key-management.md)
* [PKI](pki.md)
* [TLS](tls.md)
* [Passkeys](passkeys.md)
* [Post-login activities](post-login-activities.md)
* [OpenPGP](openpgp.md)
* [Security in product mode](product-security.md)
