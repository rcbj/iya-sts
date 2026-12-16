---
title: "Video: post-quantum and hybrid cryptography in iya-sts, an overview"
---

# Video: post-quantum and hybrid cryptography in iya-sts

A narrated overview, recorded on an iya-sts running in **product mode**. It
does not run a protocol flow. It walks through where iya-sts uses public-key
cryptography, the console setting that chooses each surface's post-quantum or
hybrid algorithm, the metadata documents that advertise those algorithms, and
what the Iya authentication libraries do with them. It ends with which
specifications are final and which are still drafts.

What the video shows:

* **The algorithms.** ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) sign, and
  ML-KEM (FIPS 203) establishes keys. The hybrids are composite ML-DSA, the
  TLS key exchange X25519MLKEM768, X-Wing in JWE, composite ML-KEM in XML, and
  a classical certificate authority that adds an alternative ML-DSA signature.
* **The settings, surface by surface**, in the admin console:
  * Cryptography → *Algorithms, by surface*
  * the realm-wide `keys.*` switches
  * OAuth 2.0 and OpenID Connect
  * the TLS groups on Listeners
  * WebAuthn
  * SAML
  * PKI
  * Verifiable Credentials
  * a list of every other surface's setting
* **The key exchange this recording itself negotiated**: TLS 1.3 with
  X25519MLKEM768, which every listener offers by default.
* **The metadata**:
  * OpenID Connect discovery, before and after `keys.offerKemEncryption` is
    turned on (ML-KEM and HPKE appear in the ID Token's encryption list)
  * the JWKS's `AKP` keys
  * the OpenID4VCI issuer metadata
  * WS-Federation's `alg:SigningMethod` list
* **The authentication libraries**: what they verify, sign and decrypt, the
  [documentation](authentication-libraries.md#signature-and-encryption-algorithms)
  and one library's own algorithms page, and where interoperability stops
  today.
* **The specifications**: the final ones and the drafts, side by side.

* TOC
{:toc}

## The video

* **Video:** [pqc-hybrid-overview.mp4](videos/pqc-hybrid-overview.mp4) (6 min 34 s)

  <video controls preload="metadata" width="100%" src="videos/pqc-hybrid-overview.mp4"></video>

## Tools used

The tools this video was made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## The setup

**Nothing is configured before the recording.** The instance is a fresh
product-mode service with its default realm. Every setting shown is at its
default, except `keys.offerKemEncryption`, which the video turns on to show
the discovery document change.

**What is post-quantum by default, and what is not.** Every listener offers
the hybrid ML-KEM TLS groups first. Passkey registration asks for ML-DSA
first. The realm publishes and accepts its post-quantum and composite keys.
What the realm SIGNS with stays classical until a setting or a client asks
otherwise: access tokens ES384, ID Tokens RS256. ML-KEM and HPKE encryption
also stay off until `keys.offerKemEncryption` is on. This is so that a relying
party that does not know ML-DSA keeps working
([Authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms)).

**Where the drafts are.** An algorithm from a draft uses that draft's
identifier. Where no identifier is assigned yet, iya-sts uses a provisional
one, kept in one place so it can follow the standard. These are the COSE
composite numbers, the composite XML URIs and `ssh-mldsa-65`
([Post-quantum cryptography support](post-quantum.md)).

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum and hybrid cryptography in iya STS | Post-quantum and hybrid cryptography in iya STS: where it is used, how it is configured, where it is advertised, the client libraries that consume it, and which specifications are final. |
| 2 | Slide | ML-DSA, SLH-DSA and ML-KEM, and their hybrids | ML-DSA and SLH-DSA sign. ML-KEM establishes keys. A hybrid pairs one with a classical algorithm, so it is no weaker than its stronger half. |
| 3 | Slide | Where iya STS uses public-key cryptography | iya STS uses them on the wire, in tokens and XML, in its certificate authority, in sign-in, credentials, and mail. |
| 4 | Administrator — iya STS admin console | Cryptography › Algorithms, by surface: what each surface signs with and accepts, and why not | Start with the console's Cryptography page, Algorithms, by surface. For every surface, each algorithm, whether this realm signs with it and accepts it, and if not, why not. ML-DSA, SLH-DSA and the seven composites sit beside the classical ones. |
| 5 | Administrator — iya STS admin console | Configuration › Settings: the realm-wide switches (keys.*) | The realm-wide switches, under Configuration, Settings. Post-quantum signing is on by default, so the keys are published and accepted. Signing algorithms orders what the realm signs with, and PQC only drops the classical ones. Offer KEM encryption, off by default, makes JWE key establishment post-quantum. |
| 6 | Administrator — iya STS admin console | OAuth 2.0 / OIDC: access-token signing, refresh-token encryption, signed metadata | Each family then has its own choices, on its own page. OAuth and OpenID Connect: access token signing, refresh token encryption, signed metadata. A client picks its own ID token algorithm. |
| 7 | Administrator — iya STS admin console | Listeners › Service-wide defaults: tls.groups puts the ML-KEM hybrids first | TLS, on Listeners. The key exchange groups put the ML-KEM hybrids first, on every listener, LDAPS included, with no configuration. ML-DSA signatures and a post-quantum only switch sit beside them. |
| 8 | Slide | This recording's own connection to the console: X25519MLKEM768 | And this recording's own connection to the console: TLS 1.3, with X25519MLKEM768. Hybrid post-quantum, by default. |
| 9 | Administrator — iya STS admin console | WebAuthn › Settings: ML-DSA requested first; the five composites offered, unticked | Passkeys. Registration asks for ML-DSA before any classical algorithm. The five composites are listed but unticked: their COSE numbers are still provisional. |
| 10 | Administrator — iya STS admin console | SAML › SAML assertions: a signature algorithm and composites per XML surface | XML. SAML 2.0, SAML 1.1, WS-Trust and WS-Federation each have their own signature algorithm, ML-DSA or SLH-DSA among them, and their own composites, off by default under provisional identifiers. XML Encryption uses ML-KEM when the recipient's certificate holds one. |
| 11 | Administrator — iya STS admin console | PKI › Settings: an ML-DSA or SLH-DSA authority, or a hybrid with an alternative ML-DSA signature | PKI. A certificate authority on ML-DSA or SLH-DSA keys, or a hybrid: classical, with an alternative ML-DSA signature on every certificate. |
| 12 | Administrator — iya STS admin console | Verifiable Credentials: credential and mdoc signing; X-Wing first for OpenID4VP responses | Verifiable credentials: SD-JWT and mdoc signing, and X-Wing first for the verifier's encrypted responses. |
| 13 | Slide | Every other surface has its own setting, on its own page | Every other surface works the same way, one setting each, on its own page. The full table is in the documentation. |
| 14 | Published metadata — no sign-in | OpenID Connect discovery: every signing list names the post-quantum and composite algorithms | Now, where it is advertised. In OpenID Connect discovery, every signing list names twelve post-quantum and composite algorithms. |
| 15 | Administrator — iya STS admin console | Configuration › Settings: keys.offerKemEncryption → true, Save Key material | The ID token's encryption list is still classical. Turn on offer KEM encryption, and save. |
| 16 | Published metadata — no sign-in | Discovery again: the ID Token's encryption list now offers ML-KEM and HPKE, X-Wing among them | Read discovery again. The ID token's encryption list now offers ML-KEM, its key-wrap forms, and the HPKE suites. HPKE-10-KE is X-Wing. |
| 17 | Published metadata — no sign-in | The JWKS: the realm's post-quantum keys, published as AKP keys (RFC 9964) | The JWKS publishes the post-quantum and composite keys as AKP keys, RFC 9964, one per algorithm. Long values are shortened on screen. |
| 18 | Published metadata — no sign-in | OpenID4VCI issuer metadata: credential and proof signing algorithms | The credential issuer's metadata lists the algorithms it signs credentials with, and the ones it accepts on a wallet's key proof. |
| 19 | Published metadata — no sign-in | WS-Federation metadata: alg:SigningMethod lists ML-DSA and SLH-DSA (SAML 2.0's metadata does the same) | WS-Federation's metadata, and SAML's, list ML-DSA and SLH-DSA signing methods. |
| 20 | Slide | The Iya authentication libraries: the relying party's side, post-quantum on receipt | On the other side of the wire are the Iya authentication libraries: the relying party's half of OpenID Connect, GNAP, SAML and WS-Federation, in seven server languages, two browser clients, Swift and Android. Every one verifies the post-quantum signatures iya STS publishes for its protocol. |
| 21 | iya STS documentation | Authentication libraries › Signature and encryption algorithms | The documentation lists it per family. JSON Web Signatures: ML-DSA, SLH-DSA and the composites, on ID tokens, Security Event Tokens, DPoP and GNAP proofs. XML signatures: ML-DSA and SLH-DSA. And decryption, with ML-KEM and HPKE. |
| 22 | oidc-caep-risc-java documentation | One library's own page: every algorithm it verifies, signs and decrypts | And each library's own page is exact. The Java OpenID Connect library verifies every post-quantum and composite algorithm on ID tokens and Security Event Tokens, and decrypts ML-KEM and HPKE. |
| 23 | Slide | Where it stops today: the defaults stay classical so every relying party works | Two things to know. The defaults stay classical, because a relying party outside this set may reject ML-DSA: a library opts in by registering an ID token algorithm and listing it. And iya STS still refuses an Ed448 DPoP proof and a post-quantum GNAP key proof; both are open issues. |
| 24 | Slide | Final standards: FIPS 203, 204, 205 and the RFCs built on them | Final: FIPS 203, 204 and 205, and the RFCs built on them, for JOSE and COSE, X.509, CMS, composite ML-DSA, the TLS hybrid key exchange, and OpenPGP. |
| 25 | Slide | Still drafts: composite JOSE/COSE, JWE KEM and HPKE, composite KEM, XML URIs, PKINIT, ML-DSA in TLS | Still drafts: composite JOSE and COSE, ML-KEM and HPKE in JWE, composite ML-KEM, the XML identifiers, PKINIT, ML-DSA in TLS, and W3C's cryptosuites. Where there is no assigned identifier yet, iya STS uses a provisional one, kept in one place. SSH, mdoc and DKIM have no standard yet. |
| 26 | Closing card | Post-quantum on every surface; hybrid by default where it is safe; the drafts called out | Every surface can go post-quantum, most of them hybrid too. TLS and passkeys are post-quantum first by default, each surface chooses what it signs with, and the Iya libraries verify all of it. The drafts are labelled as drafts. |

## Related

* [Post-quantum cryptography support](post-quantum.md): every surface, its setting and its standard
* [Supported algorithms](supported-algorithms.md)
* [Post-quantum migration plan](post-quantum-migration.md)
* [Post-quantum key establishment](post-quantum-encryption.md)
* [Authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms)
* [Video: post-quantum TLS on the HTTPS listeners](https-listeners-video.md)
* [Post-quantum JWT signatures, with a video](post-quantum-jwt-signatures.md)
* [Video: WS-Trust, post-quantum on every leg](ws-trust-post-quantum-video.md)
* [Videos: post-quantum credential issuance and presentation](verifiable-credential-pqc-videos.md)
