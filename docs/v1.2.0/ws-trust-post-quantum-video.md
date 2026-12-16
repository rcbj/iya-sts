---
title: "WS-Trust, post-quantum on every leg, with idptools.com, in one video"
---

# WS-Trust, post-quantum on every leg

A narrated video. A requestor in the browser, [idptools.com](https://idptools.com)'s WS-Trust page, asks iya-sts for a SAML 2.0 token with a WS-Trust 1.4 `Issue` request, and **every leg of the exchange is post-quantum**. iya-sts runs in **product mode**.

| Leg | Algorithm | Key |
|---|---|---|
| The request signature | ML-DSA-65 (FIPS 204) | Alice's message-signing certificate, issued by the realm |
| The request's encryption | ML-KEM-768 (FIPS 203), HKDF, AES-256-GCM | the application's decryption key |
| The response signature, and the SAML assertion's | ML-DSA-65 | the realm's XML signer |
| The response's encryption | ML-KEM-768, HKDF, AES-256-GCM | Alice's own ML-KEM certificate, the application's `wstrustEncryptionCertificate` |
| The TLS key exchange | X25519MLKEM768 (hybrid) | first in `tls.groups` |

The SOAP Body and headers are signed and encrypted in both directions, and the request is identified by Alice's signature alone: no password crosses the wire. The video also lists every other credential a WS-Trust request can carry.

* TOC
{:toc}

## The video

* **Video:** [wstrust-post-quantum.mp4](videos/wstrust-post-quantum.mp4) (12 min 47 s)

  <video controls preload="metadata" width="100%" src="videos/wstrust-post-quantum.mp4"></video>

## Tools used

The tools this video was made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The hosted [idptools.com](https://idptools.com) protocol debugger |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## The setup

**The realm signs XML with ML-DSA.** `keys.signerModel` is `hybrid-groups` and `saml.signatureAlgorithm` is `ml-dsa-65` (Settings → Global settings → *Shared profile settings*). The response and the assertion it carries are then signed with ML-DSA-65; the realm's XML signer certificate is issued by its XML Signing CA.

**The application.** `https://orders.example.com/`, declared for WS-Trust, with `https://idptools.com` in `appCorsOrigin` because the requestor calls from the browser. On its WS-Trust tab the Body and Header boxes are ticked in all four maps: sign and encrypt the request, sign and encrypt the response ([Configuring WS-Trust](configure-ws-trust.md)).

**Its decryption key.** On the application's Credentials tab, a decryption key pair with the key algorithm `ml-kem-768`; the requestor encrypts to the certificate downloaded there.

**Alice's message-signing certificate.** On her user page, a message-signing certificate with the key algorithm `ml-dsa-65`, downloaded once as a PKCS#12 and imported into the requestor. Her certificate maps to her entry in the directory, so the signature is the credential.

**The response's recipient.** An ML-DSA key can only sign, so the response needs an encryption key of Alice's own. She makes one on idptools.com's PKI page: a CA of her own (ML-DSA-65) and an ML-KEM-768 certificate with the `key-encipherment` profile. In the application's advanced view, that certificate goes in `wstrustEncryptionCertificate` (a PEM, or its base64 DER).

**The TLS key exchange.** `tls.groups` puts X25519MLKEM768 first by default. The console's Cryptography page (*Post-quantum* section) shows the groups connections actually negotiated.

**What a client must know out of band.** The WSDL does not advertise these algorithms: WS-SecurityPolicy names no post-quantum algorithm suite. The algorithm URIs, `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` and `#ml-kem-768`, come from draft-eastlake-rfc9231bis-xmlsec-uris, an individual Internet-Draft ([Post-quantum algorithms](ws-trust.md#post-quantum-algorithms)).

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | WS-Trust · post-quantum, every leg · ML-DSA and ML-KEM | This is WS-Trust, post-quantum. The security token service is iya STS, in product mode. The requestor is idptools dot com, a debugger that runs entirely in the browser. The request and the response are both signed and encrypted, and the request is identified by Alice's signature alone. Every signature is ML-DSA, every encryption is ML-KEM, and the TLS key exchange is hybrid ML-KEM. There are two places: the iya STS admin console, where an administrator sets things up, and idptools dot com, where Alice works in her own browser. |
| 2 | Slide | Four certificates, and where each is made | This video makes four certificates, in two places. In the iya STS admin console, the administrator makes two. Alice's message-signing certificate, ML-DSA-65: it is her credential, so it comes from the realm that has to recognise her by it. And a decryption key pair for the application, ML-KEM-768: iya STS keeps its private key, to decrypt the request, and idptools dot com only gets its certificate. On idptools dot com, the debugger, in Alice's own browser, she makes the other two. An ML-KEM-768 certificate, for iya STS to encrypt the response to. Its private key is what decrypts that response, so it is made in her browser and stays there. Every certificate is signed by a certificate authority, so the first of the two is a small one of Alice's own, whose only job is to sign it. The user portal is not used in this video. |
| 3 | iya STS admin console — the administrator | Applications → New application: WS-Trust | We start in the iya STS admin console, as the administrator: a new application. Its identifier is the address the requestor will ask a token for, orders dot example dot com. Tick WS-Trust. |
| 4 | iya STS admin console — the administrator | The CORS origin: idptools.com calls from the browser | Still in the admin console: idptools dot com sends the request from Alice's browser, so its origin is allowed to call. |
| 5 | iya STS admin console — the administrator | The application, created | Create the application. Its protection is set on its own page. |
| 6 | iya STS admin console — the administrator | The realm signs XML with ML-DSA-65 | Still in the admin console, iya STS's own signing first. The realm's signer model is hybrid groups, which gives the XML signer group a post-quantum ML-DSA key, and its XML signature algorithm is ML-DSA-65, FIPS 204. That is iya STS's own certificate: it signs the WS-Trust response and the SAML token. |
| 7 | iya STS admin console — the administrator | WS-Trust tab: Body and Header ticked in all four maps | Still in the admin console, on the application's WS-Trust tab: the message protection table. Each row is a map of what gets protected: the request's encryption, the response's encryption, and the signatures on each. Tick Body and Header in all four, and each switch turns on with it: the SOAP Body and the SOAP headers are signed and encrypted, in both directions. |
| 8 | idptools.com debugger — Alice, in her own browser | idptools.com's PKI page: Alice's own CA, ML-DSA-65 | Now over to idptools dot com, the debugger, in Alice's browser, on its PKI page. Here Alice makes the certificate iya STS will encrypt the response to. She makes it herself, here, because its private key is what decrypts the response, and it should never leave her browser. A certificate has to be signed by a certificate authority, so first a certificate authority of her own: the Root CA profile, pure post-quantum, an ML-DSA-65 key, named Alice demo CA. Generate it. |
| 9 | idptools.com debugger — Alice, in her own browser | Keys & Certificates: Alice's root CA, just created | Still on idptools dot com: here is what that made, in the page's Keys and Certificates list. Alice demo CA, a self-signed root certificate with an ML-DSA-65 key, and its private key, kept in this browser. It has one job in this video: to sign the next certificate. Next, back in the form above: Alice's ML-KEM-768 encryption certificate, issued by this root. |
| 10 | idptools.com debugger — Alice, in her own browser | Alice's ML-KEM-768 certificate, Key Encipherment, signed by her CA | Now that certificate: the Key Encipherment profile, an ML-KEM-768 key, and Alice demo CA as its issuer, which signs it with ML-DSA-65. Its private key stays in this browser, to decrypt iya STS's response. Only the certificate goes to iya STS. |
| 11 | iya STS admin console — the administrator | Advanced view: the response is encrypted to Alice's ML-KEM certificate | Back in the iya STS admin console. Alice's signing key is ML-DSA, and an ML-DSA key can only sign, so the response cannot be encrypted to it. Instead, the administrator gives the application Alice's ML-KEM certificate, the one just made on idptools dot com: in the advanced view, paste it as the encryption certificate, in base64 DER. Then save. |
| 12 | iya STS admin console — the administrator | Credentials: a decryption key pair for the application, ML-KEM-768 | Still in the admin console, the other direction. The request is encrypted to the application, so the application needs an ML-KEM key pair of its own. This one is made here, because iya STS is the one that decrypts the request, and its private key stays in iya STS. On the Credentials tab: ML-KEM-768, FIPS 203, certified by this realm's certificate authority. The request is encrypted to its certificate: an ML-KEM key encapsulation, HKDF, and AES-256-GCM. |
| 13 | iya STS admin console — the administrator | Download the encryption certificate (PEM) | Its certificate is public. Download it: on idptools dot com, Alice encrypts the request to it. |
| 14 | iya STS admin console — the administrator | Alice: a message-signing certificate, ML-DSA-65, as a PKCS#12 | Still in the admin console: Alice's message-signing certificate. This one is made here, not on idptools dot com, because it is her credential: iya STS identifies her by it, so it comes from this realm's message-signing certificate authority. On her Credentials, under Key pairs: an ML-DSA-65 key. Its subject alternative name names her, and that is what maps a signature made with its key to Alice. |
| 15 | iya STS admin console — the administrator | The private key, once: Alice's .p12 | The private key is shown once and not kept. Download it as a password-protected PKCS twelve file, for Alice to sign with on idptools dot com. |
| 16 | idptools.com debugger — Alice, in her own browser | WS-Trust 1.4: the STS URL, Issue, a SAML 2.0 token for the application | Back on idptools dot com, the debugger, in Alice's browser: the WS-Trust page. The service's address, WS-Trust 1.4, an Issue request, a SAML 2.0 token, and applies to: the application just set up in the admin console. |
| 17 | idptools.com debugger — Alice, in her own browser | Credential: None. The signature is what identifies Alice | No user name and no password: the credential is None. The request is identified by Alice's signature instead: her certificate maps to her entry in the directory. |
| 18 | Slide | Every way a WS-Trust request can authenticate to iya-sts | A signature with a certificate is one of the ways a WS-Trust request can authenticate to iya STS. The certificate can map to a person, as Alice's does, to a service account, or to an application. The request can also be signed with a Kerberos token's session key. It can carry a UsernameToken: a person's or a service account's password, an app password scoped to WS-Trust for a person who holds a second factor, or an application's identifier with one of its client secrets. It can carry a SAML 2.0 or SAML 1.1 assertion this realm issued, or a JWT this realm signed, such as an OAuth access token, or a token an earlier WS-Trust call returned. It can carry a Kerberos AP-REQ, with a service ticket for this service's own principal. Or it can rely on the TLS client certificate on the connection, mapped the same way. In product mode a request with no credential at all is refused. |
| 19 | idptools.com debugger — Alice, in her own browser | Sign the request with ML-DSA-65: Alice's PKCS#12, imported in the browser | Sign the request, with the message-signing certificate the admin console issued to Alice. Her PKCS twelve file is read in the browser, never uploaded: its key fills Private Key, and its certificate goes into the signature. The signature is ML-DSA-65, and covers the WS-Addressing headers as well as the Body. |
| 20 | idptools.com debugger — Alice, in her own browser | Encrypt the request to the application's certificate | Encrypt the request to the application's ML-KEM certificate, the one downloaded from the admin console: the Body, and the WS-Addressing headers too. idptools dot com sees an ML-KEM key and encapsulates to it. Only iya STS holds the private key that opens it. |
| 21 | idptools.com debugger — Alice, in her own browser | What the response must be: Body and headers signed and encrypted | The response maps work the other way: they say what idptools dot com expects of the answer, and it checks. Expect the response signed and encrypted: the Body and the headers, both ways, as the admin console was set. And expect it encrypted to Alice's own ML-KEM certificate from the PKI page, not to her signing certificate. |
| 22 | idptools.com debugger — Alice, in her own browser | The request: Body and headers encrypted; Body, headers and Timestamp signed | The generated request. The Body is encrypted, and each WS-Addressing header is an encrypted header. The security header carries Alice's certificate and her ML-DSA-65 signature over the Body, the headers and the timestamp. |
| 23 | idptools.com debugger — Alice, in her own browser | Send Request: iya-sts answers with an encrypted, signed RSTR | Send it. iya STS decrypts the request, checks Alice's signature, maps her certificate to Alice, and answers. The response, Body and headers, is encrypted too, to Alice's ML-KEM certificate. |
| 24 | idptools.com debugger — Alice, in her own browser | Decrypt with Alice's ML-KEM private key: the decrypted response | Decrypt it with Alice's ML-KEM private key, the one made beside her ML-KEM certificate on the PKI page, which never left this browser. The decrypted response appears, with the issued token inside. |
| 25 | idptools.com debugger — Alice, in her own browser | Verify Message Signature, and the protection checks | The response is signed too: iya STS's signature over its Body, its headers and its timestamp, made before it was encrypted. Trust the certificate the response carries, and verify. It is valid. The signer's certificate opens in a dialog over the page: its fields, and its PEM. It is iya STS's own XML signing certificate, from the start of the video: its key is ML-DSA-65, and the realm's XML Signing CA certified it with ECDSA P-384. And the protection checks: every expression of the two response maps is satisfied, signed and encrypted as expected. |
| 26 | idptools.com debugger — Alice, in her own browser | The token: a SAML 2.0 assertion about Alice | The token itself: a SAML 2.0 assertion, issued by iya STS, whose subject is Alice, for the orders application. |
| 27 | idptools.com debugger — Alice, in her own browser | Validate Signature: the assertion's own signature is valid | And the assertion's own signature, a different one from the message's, validates too. |
| 28 | iya STS admin console — the administrator | And the TLS key exchange: X25519MLKEM768 | Back in the iya STS admin console, one leg is left: the connections themselves. Every listener here offers the hybrid ML-KEM groups first, and the browser chose X25519 ML-KEM 768. The crypto report's post-quantum tab counts every handshake by the group it negotiated: these were post-quantum. |
| 29 | Slide | Every leg post-quantum | Every leg of that exchange was post-quantum. Alice signed the request with ML-DSA-65. It was encrypted to the application's ML-KEM-768 key. iya STS signed the response and the SAML token with ML-DSA-65, and encrypted the response to Alice's ML-KEM-768 key. And the TLS connections under all of it agreed their keys with X25519 ML-KEM 768. Beyond WS-Trust, the same algorithms are available across iya STS: ML-DSA and composite signatures on JWTs, ID tokens and access tokens; JWE encryption with ML-KEM, and HPKE with X-Wing; ML-DSA passkeys; post-quantum and composite certificates from its own certificate authority; and ML-DSA signatures on SAML assertions and metadata. Each one is off until a key or a setting asks for it. |
| 30 | Closing card | WS-Trust, post-quantum both ways | Eight ticks in the admin console put the SOAP Body and headers under a signature and encryption in both directions. Two certificates from the admin console: Alice's ML-DSA signing certificate, her credential, and the application's ML-KEM decryption key. One from Alice's own browser on idptools dot com: her ML-KEM certificate, to receive the response. Her signature is her credential: no password crosses the wire. |

## Related

* [WS-Trust](ws-trust.md), and its [Post-quantum algorithms](ws-trust.md#post-quantum-algorithms)
* [Configuring WS-Trust](configure-ws-trust.md)
* [Post-quantum encryption](post-quantum-encryption.md), and [XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem)
* [Post-quantum migration](post-quantum-migration.md)
* [The WS-Trust workflow](debugger/wstrust/) in the protocol debugger
