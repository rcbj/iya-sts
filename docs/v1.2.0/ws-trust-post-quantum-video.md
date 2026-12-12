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

* **Video:** [wstrust-post-quantum.mp4](videos/wstrust-post-quantum.mp4) (9 min 37 s)

  <video controls preload="metadata" width="100%" src="videos/wstrust-post-quantum.mp4"></video>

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
| 1 | Title card | WS-Trust · post-quantum, every leg · ML-DSA and ML-KEM | This is WS-Trust, post-quantum. The security token service is iya STS, in product mode. The requestor is idptools dot com, a debugger that runs entirely in the browser. The request and the response are both signed and encrypted, and the request is identified by Alice's signature alone. Every signature is ML-DSA, every encryption is ML-KEM, and the TLS key exchange is hybrid ML-KEM. |
| 2 | Administrator — admin console | Applications → New application: WS-Trust | In the admin console, a new application. Its identifier is the address the requestor will ask a token for, orders dot example dot com. Tick WS-Trust. |
| 3 | Administrator — admin console | The CORS origin: idptools.com calls from the browser | idptools dot com sends the request from the browser, so its origin is allowed to call. |
| 4 | Administrator — admin console | The application, created | Create the application. Its protection is set on its own page. |
| 5 | Administrator — admin console | The realm signs XML with ML-DSA-65 | First, the realm's own signatures. Its signer model is hybrid groups, which gives the XML signer group a post-quantum ML-DSA key, and its XML signature algorithm is ML-DSA-65, FIPS 204. That signs the WS-Trust response and the SAML token. |
| 6 | Administrator — admin console | WS-Trust tab: Body and Header ticked in all four maps | On the application's WS-Trust tab, the message protection table. Each row is a map of what gets protected: the request's encryption, the response's encryption, and the signatures on each. Tick Body and Header in all four, and each switch turns on with it: the SOAP Body and the SOAP headers are signed and encrypted, in both directions. |
| 7 | idptools.com — the WS-Trust requestor | idptools.com's PKI page: Alice's own CA, ML-DSA-65 | The response needs one more key: an ML-KEM key of Alice's own, to encrypt it to. idptools dot com's PKI page makes one, in the browser. An ML-KEM key cannot sign, so it needs an issuer: first a small root CA of Alice's own, pure post-quantum, on an ML-DSA-65 key. |
| 8 | idptools.com — the WS-Trust requestor | Alice's ML-KEM-768 certificate, Key Encipherment, signed by her CA | Then the key itself: the Key Encipherment profile, an ML-KEM-768 key, issued by that root with ML-DSA-65. The private key and the certificate never leave this page except where Alice puts them. |
| 9 | Administrator — admin console | Advanced view: the response is encrypted to Alice's ML-KEM certificate | Alice's signing key is ML-DSA, and an ML-DSA key can only sign. So the response gets a recipient of its own: in the advanced view, paste Alice's ML-KEM certificate, the one just made on idptools dot com, as the encryption certificate, in base64 DER. Then save. |
| 10 | Administrator — admin console | Credentials: a decryption key pair for the application, ML-KEM-768 | On the Credentials tab, the application gets a key pair of its own for WS-Trust decryption: ML-KEM-768, FIPS 203, certified by this realm's certificate authority. A request for this application is encrypted to its certificate: an ML-KEM key encapsulation, HKDF, and AES-256-GCM. |
| 11 | Administrator — admin console | Download the encryption certificate (PEM) | Its certificate is public. Download it: idptools dot com encrypts the request to it. |
| 12 | Administrator — admin console | Alice: a message-signing certificate, ML-DSA-65, as a PKCS#12 | Now Alice. On her Credentials, under Key pairs, the realm issues her a message-signing certificate, on an ML-DSA-65 key. Its subject alternative name names her, and that is what maps a signature made with its key to Alice. |
| 13 | Administrator — admin console | The private key, once: Alice's .p12 | The private key is shown once and is not kept. Download it, as a password-protected PKCS twelve file. |
| 14 | idptools.com — the WS-Trust requestor | WS-Trust 1.4: the STS URL, Issue, a SAML 2.0 token for the application | idptools dot com, the WS-Trust page. The service's address, WS-Trust 1.4, an Issue request, a SAML 2.0 token, and applies to: the application just set up. |
| 15 | idptools.com — the WS-Trust requestor | Credential: None. The signature is what identifies Alice | No user name and no password: the credential is None. The request is identified by Alice's signature instead: her certificate maps to her entry in the directory. |
| 16 | Slide | Every way a WS-Trust request can authenticate to iya-sts | A signature with a certificate is one of the ways a WS-Trust request can authenticate to iya STS. The certificate can map to a person, as Alice's does, to a service account, or to an application. The request can also be signed with a Kerberos token's session key. It can carry a UsernameToken: a person's or a service account's password, an app password scoped to WS-Trust for a person who holds a second factor, or an application's identifier with one of its client secrets. It can carry a SAML 2.0 or SAML 1.1 assertion this realm issued, or a JWT this realm signed, such as an OAuth access token, or a token an earlier WS-Trust call returned. It can carry a Kerberos AP-REQ, with a service ticket for this service's own principal. Or it can rely on the TLS client certificate on the connection, mapped the same way. In product mode a request with no credential at all is refused. |
| 17 | idptools.com — the WS-Trust requestor | Sign the request with ML-DSA-65: Alice's PKCS#12, imported in the browser | Sign the request. Alice's PKCS twelve file is read in the browser, never uploaded: its key fills Private Key, and its certificate goes into the signature. The signature is ML-DSA-65, and covers the WS-Addressing headers as well as the Body. |
| 18 | idptools.com — the WS-Trust requestor | Encrypt the request to the application's certificate | Encrypt the request, to the ML-KEM certificate just downloaded from the console: the Body, and the WS-Addressing headers too. idptools dot com sees an ML-KEM key and encapsulates to it. |
| 19 | idptools.com — the WS-Trust requestor | What the response must be: Body and headers signed and encrypted | The response maps work the other way: they say what idptools dot com expects of the answer, and it checks. Expect the response signed and encrypted: the Body and the headers, both ways, as the console was set. And expect it encrypted to Alice's ML-KEM certificate, not to her signing certificate. |
| 20 | idptools.com — the WS-Trust requestor | The request: Body and headers encrypted; Body, headers and Timestamp signed | The generated request. The Body is encrypted, and each WS-Addressing header is an encrypted header. The security header carries Alice's certificate and her ML-DSA-65 signature over the Body, the headers and the timestamp. |
| 21 | idptools.com — the WS-Trust requestor | Send Request: iya-sts answers with an encrypted, signed RSTR | Send it. iya STS decrypts the request, checks Alice's signature, maps her certificate to Alice, and answers. The response, Body and headers, is encrypted too, to Alice's ML-KEM certificate. |
| 22 | idptools.com — the WS-Trust requestor | Decrypt with Alice's ML-KEM private key: the decrypted response | Decrypt it with Alice's ML-KEM private key, the one made beside her ML-KEM certificate on the PKI page. The decrypted response appears, with the issued token inside. |
| 23 | idptools.com — the WS-Trust requestor | Verify Message Signature, and the protection checks | The response is signed too: iya STS's signature over its Body, its headers and its timestamp, made before it was encrypted. Trust the certificate the response carries, and verify. It is valid. The signer's certificate opens in a dialog over the page: its fields, and its PEM. Its key is ML-DSA-65; the realm's XML Signing CA certified it with ECDSA P-384. And the protection checks: every expression of the two response maps is satisfied, signed and encrypted as expected. |
| 24 | idptools.com — the WS-Trust requestor | The token: a SAML 2.0 assertion about Alice | The token itself: a SAML 2.0 assertion, issued by iya STS, whose subject is Alice, for the orders application. |
| 25 | idptools.com — the WS-Trust requestor | Validate Signature: the assertion's own signature is valid | And the assertion's own signature, a different one from the message's, validates too. |
| 26 | Administrator — admin console | And the TLS key exchange: X25519MLKEM768 | One leg is left: the connections themselves. Every listener here offers the hybrid ML-KEM groups first, and the browser chose X25519 ML-KEM 768. The crypto report's post-quantum tab counts every handshake by the group it negotiated: these were post-quantum. |
| 27 | Slide | Every leg post-quantum | Every leg of that exchange was post-quantum. Alice signed the request with ML-DSA-65. It was encrypted to the application's ML-KEM-768 key. iya STS signed the response and the SAML token with ML-DSA-65, and encrypted the response to Alice's ML-KEM-768 key. And the TLS connections under all of it agreed their keys with X25519 ML-KEM 768. Beyond WS-Trust, the same algorithms are available across iya STS: ML-DSA and composite signatures on JWTs, ID tokens and access tokens; JWE encryption with ML-KEM, and HPKE with X-Wing; ML-DSA passkeys; post-quantum and composite certificates from its own certificate authority; and ML-DSA signatures on SAML assertions and metadata. Each one is off until a key or a setting asks for it. |
| 28 | Closing card | WS-Trust, post-quantum both ways | Eight ticks put the SOAP Body and headers under a signature and encryption in both directions. An ML-KEM decryption key for the application, an ML-DSA certificate for Alice, and her own ML-KEM certificate as the response's recipient are all the rest. Her signature is her credential: no password crosses the wire. |

## Related

* [WS-Trust](ws-trust.md), and its [Post-quantum algorithms](ws-trust.md#post-quantum-algorithms)
* [Configuring WS-Trust](configure-ws-trust.md)
* [Post-quantum encryption](post-quantum-encryption.md), and [XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem)
* [Post-quantum migration](post-quantum-migration.md)
* [The WS-Trust workflow](debugger/wstrust/) in the protocol debugger
