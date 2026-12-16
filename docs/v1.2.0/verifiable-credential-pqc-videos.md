---
title: "Post-quantum verifiable credentials with idptools.com: issuance and presentation, in two videos"
---

# Post-quantum verifiable credentials: issuance and presentation

The [two verifiable credential videos](verifiable-credential-videos.md) again, with **post-quantum algorithms at every phase**. iya-sts **issues** a credential over OpenID4VCI to [idptools.com](https://idptools.com), a debugger that runs entirely in the browser and plays the wallet, then the wallet **presents** it back to iya-sts's verifier over OpenID4VP, under SIOPv2, and once more after the credential is suspended. Every signature is ML-DSA-65 (FIPS 204), every encryption is ML-KEM-768 (FIPS 203) or X-Wing, and the browser reaches iya-sts over TLS with only the hybrid post-quantum key exchange. iya-sts runs in product mode; the configuration is five realm settings and one application, all made on camera.

* TOC
{:toc}

## What is post-quantum, phase by phase

| Phase | Algorithm | Set by |
|---|---|---|
| TLS to iya-sts | X25519MLKEM768 key exchange only | `tls.pqcOnly` |
| `signed_metadata` of the credential issuer and authorization server metadata | ML-DSA-65 | `oauth2.signedMetadataAlgorithm` |
| The issuer's DID document and DID Configuration | ML-DSA-65 | `keys.signingAlgorithms`, `keys.pqcOnly` |
| ID Token | ML-DSA-65 | the application's `oauthIdTokenSignedResponseAlg` |
| Access token, refresh | ML-DSA-65 | `keys.signingAlgorithms` |
| DPoP proofs | ML-DSA-65 | the wallet's DPoP key |
| Holder key proofs (`jwt` proof type), Key Binding JWT, self-issued ID Token | ML-DSA-65 | the wallet's holder key |
| Credential request, encrypted to the issuer | ML-KEM-768 | `keys.encryptionKemAlgs`, `keys.offerKemEncryption` |
| Credential response, encrypted to the wallet | X-Wing (HPKE) | the wallet's response key |
| The credential (SD-JWT VC) and its status list | ML-DSA-65 | `oid4vci.credentialSigningAlgorithm` |
| The verifier's request object, and the certificate an x509 request is signed under | ML-DSA-65 | `oid4vp.requestObjectSigningAlgorithm`, `oid4vp.x509SigningAlgorithm` |
| The presentation, encrypted to the verifier (`direct_post.jwt`) | X-Wing | the verifier's offer, X-Wing first |

## The realm settings

All five are on the console, in the order the first video sets them; the last is TLS, because a client without a post-quantum key exchange cannot connect once it is on.

| Console page | Setting | Value |
|---|---|---|
| Configuration → Settings → Key material | `keys.signingAlgorithms` | ML-DSA-65 first, then RS256, chosen and ordered in the picker |
| | `keys.encryptionKemAlgs` | X-Wing (`HPKE-10-KE`), then `ML-KEM-768` |
| | `keys.offerKemEncryption` | on |
| Configuration → Settings → Signing algorithms | `keys.pqcOnly` | on |
| OAuth 2.0 / OIDC → Global settings | `oauth2.signedMetadataAlgorithm` | ML-DSA-65 |
| Verifiable Credentials → OpenID4VCI | `oid4vci.credentialSigningAlgorithm` | ML-DSA-65 |
| Verifiable Credentials → OpenID4VP | `oid4vp.requestObjectSigningAlgorithm`, `oid4vp.x509SigningAlgorithm` | ML-DSA-65 |
| Listeners → Service-wide defaults | `tls.pqcOnly` | on |

The same, except TLS, through the management API:

```bash
curl -s -X POST "$STS/admin-api/config/set-many" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "keys.signingAlgorithms": "ML-DSA-65,RS256",
    "keys.encryptionKemAlgs": "HPKE-10-KE,ML-KEM-768",
    "keys.offerKemEncryption": "true",
    "keys.pqcOnly": "true",
    "oauth2.signedMetadataAlgorithm": "ML-DSA-65",
    "oid4vci.credentialSigningAlgorithm": "ML-DSA-65",
    "oid4vp.requestObjectSigningAlgorithm": "ML-DSA-65",
    "oid4vp.x509SigningAlgorithm": "ML-DSA-65"}'
```

The application is the one in the [classical videos](verifiable-credential-videos.md#the-one-application), plus **ID Token signed with ML-DSA-65** in its advanced view.

## Tools used

The tools these videos were made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The hosted [idptools.com](https://idptools.com) protocol debugger |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor | `oathtool`, for the authenticator app's codes |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## 1. Issuance over OpenID4VCI

* **Video:** [vc-pqc-issuance-openid4vci.mp4](videos/vc-pqc-issuance-openid4vci.mp4) (9 min 23 s)

  <video controls preload="metadata" width="100%" src="videos/vc-pqc-issuance-openid4vci.mp4"></video>

* **The use case** is OpenID4VCI 1.0 Appendix H.6, wallet-initiated, through every optional step the wallet supports: both metadata signatures validated, the issuer's `did:web` and its linkage, `authorization_details`, DPoP, a batch of two proofs with a nonce, an encrypted request and response, notification, *Verify Issuer Key*, and a refreshed credential on a new holder key.
* **Before issuance starts**, the wallet's step 2 chooses ML-DSA-65 for its DPoP key and its holder key, ML-KEM-768 for the request and X-Wing for the response.

## 2. Presentation over OpenID4VP

* **Video:** [vc-pqc-presentation-openid4vp.mp4](videos/vc-pqc-presentation-openid4vp.mp4) (4 min 16 s)

  <video controls preload="metadata" width="100%" src="videos/vc-pqc-presentation-openid4vp.mp4"></video>

* **The verifier** is iya-sts's own, started from the console's *Verifier request* page, by reference and with response mode `direct_post.jwt`.
* **The wallet checks the request's signature** against the verifier's published keys: it is given the realm's JWKS URL, `/oauth2/jwks`, and the request's ML-DSA-65 signature is *VALID*. Without a JWKS URL the wallet says the signature was not checked, rather than that it was.
* **Three rounds**: OpenID4VP 1.0, accepted; SIOPv2 (`vp_token id_token`), with a self-issued ID Token signed by the ML-DSA-65 holder key, accepted; and, after **Suspend** in the console, the same presentation refused on the credential's status list.

## How they were made

Recorded against iya-sts 1.2.0 in product mode on one fresh container, the way the [classical videos](verifiable-credential-videos.md#how-they-were-made) were; the tools are listed under [Tools used](#tools-used). Making them found and fixed, in iya-sts: `signed_metadata` stayed RS256 under `keys.pqcOnly` and offered no post-quantum algorithm; JWT linkage ignored `noTimestamp` for ML-DSA and EdDSA; and the console's algorithm pickers could not save a section with two pickers, nor an empty list a setting allows. In idptools.com: DPoP, holder keys and request and response encryption gained the post-quantum algorithms, and the presentation banner no longer says a request's signature was checked when no key was available to check it.

## Narration: issuance

31 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum verifiable credentials · Issuance over OpenID4VCI | This is verifiable credential issuance over OpenID4VCI again, but post-quantum at every phase: every signature ML-DSA, every encryption ML-KEM or X-Wing, and TLS with an ML-KEM key exchange. The issuer is iya STS, in product mode. The wallet is idptools dot com, a debugger that runs entirely in the browser. |
| 2 | Administrator — admin console | Configuration → Settings: sign with ML-DSA-65; ML-KEM and X-Wing decryption keys; post-quantum only | First, the realm, which starts at its defaults. On the Configuration page, under Settings, the Key material section. The signing algorithms are chosen, not typed: tick the ones the realm signs with, and number them in order of preference. ML-DSA-65, the post-quantum signature of FIPS 204, is ticked and numbered first, so it is the realm's default; RS256 stays ticked, second, because OpenID Connect Discovery requires it. Everything else is unticked. The key encapsulation algorithms are chosen the same way: X-Wing and ML-KEM-768, two post-quantum decryption keys the realm holds and offers, so a wallet can encrypt to it. Then, under Signing algorithms, sign post-quantum only: from now on the realm refuses to sign anything classical, except an ID token for a client that asks for RS256. |
| 3 | Administrator — admin console | OAuth 2.0 / OIDC → Global settings: signed_metadata with ML-DSA-65 | On the OAuth 2.0 page, the signed metadata algorithm: the issuer's and the authorization server's metadata are signed with ML-DSA-65 too. |
| 4 | Administrator — admin console | Verifiable Credentials: credentials, status lists and request objects signed with ML-DSA-65 | On the Verifiable Credentials page, the OpenID4VCI tab: credentials, their status lists and the DID configuration are signed with ML-DSA-65. And on the OpenID4VP tab, the verifier's request objects as well. |
| 5 | Administrator — admin console | Listeners → Service-wide defaults: TLS post-quantum safe only | Last, the transport. On the Listeners page, post-quantum safe only: every TLS listener now accepts only TLS 1.3 with an ML-KEM key exchange, such as the hybrid X25519 ML-KEM 768 that this browser offers. A connection recorded today cannot be decrypted later by a quantum computer. |
| 6 | Administrator — admin console | Applications → New application: OAuth 2.0, OpenID Connect and Verifiable Credentials | In the admin console of iya STS, a new application for the wallet. Its identifier, idptools wallet, becomes the client ID. Tick OAuth 2.0, OpenID Connect, and Verifiable Credentials. The last one is what lets this client ask the credential issuer for a credential. |
| 7 | Administrator — admin console | Redirect URI, CORS origin, and the scopes openid and identity_credential. No secret: a public client | The redirect URI is idptools dot com slash callback. The CORS origin is idptools dot com, because the wallet runs in the browser and calls iya STS from there. The allowed scopes are openid, and identity credential, the scope of the credential on offer. There is no secret: a wallet in a browser cannot keep one, so it is a public client, and PKCE protects its code. |
| 8 | Administrator — admin console | Grant types: authorization code and refresh token. Response type: code | The grant types are authorization code, and refresh token, which step four uses to refresh the credential. The response type is code. Nothing else is configured in the simple view. |
| 9 | Administrator — admin console | Advanced view: the ID Token signed with ML-DSA-65 | In the advanced view, one more choice: the wallet's ID token is signed with ML-DSA-65 too. RS256 stays available for clients that ask for it, but this one does not. |
| 10 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry. |
| 11 | Alice — idptools.com, the wallet | VC Issuance, step 0: H.6, start from the wallet | Now Alice's browser, on idptools dot com, which plays the wallet. Step zero chooses how issuance starts. OpenID for Verifiable Credential Issuance lists several use cases. This video takes H 6, where the wallet starts: it reads the issuer's metadata, Alice picks a credential, and the wallet asks for it with the authorization code flow. |
| 12 | Alice — idptools.com, the wallet | Credential issuer metadata: Retrieve, then Validate Signature: valid | Step one discovers the issuer. The wallet retrieves the credential issuer metadata of iya STS, from its well-known address. The metadata is also published signed, and the Validate Signature button checks that signature against the issuer's key set. It is valid. |
| 13 | Alice — idptools.com, the wallet | Authorization server metadata: Retrieve, then Validate Signature: valid | The same for the authorization server that the issuer names, which here is iya STS itself. Retrieve, and validate its signed metadata. It is valid as well. |
| 14 | Alice — idptools.com, the wallet | The issuer's DID, did:web: Resolve, then Verify Linkage | The issuer also has a decentralized identifier, a did web that names its host. The wallet resolves the DID document, and verifies that the DID and the issuer's web origin are linked. |
| 15 | Alice — idptools.com, the wallet | DID Configuration: Retrieve, then Verify Linkage | The other direction is the DID configuration, a well-known document on the issuer's origin that names the DID, in a credential signed by it. The wallet retrieves it, and verifies the linkage. |
| 16 | Alice — idptools.com, the wallet | The client: idptools-wallet, its redirect URI, scope openid | Next, the client. The client ID is the application just created, idptools wallet, with its redirect URI, and the openid scope. |
| 17 | Alice — idptools.com, the wallet | Credential: IdentityCredentialDid, two claims chosen, requested with authorization_details | Which credential: the identity credential issued under the DID. Alice asks for only two of its claims, her given name and family name, and the wallet requests them with authorization details, the rich authorization request, rather than a bare scope. Save keeps the configuration while the wallet moves between steps. |
| 18 | Alice — idptools.com, the wallet | Step 2, before issuance starts: DPoP with an ML-DSA-65 key; the holder key ML-DSA-65 | Two choices are made before issuance starts, on step two. DPoP: the access token is bound to a key the wallet holds, and every call carries a proof signed with it. Here that key is ML-DSA-65, and the DPoP thumbprint is the one RFC 9964 defines for it. And the holder key, the key the credential will be bound to, is ML-DSA-65 as well. Then the wallet returns to step one. |
| 19 | Alice — idptools.com, the wallet | Start Issuance: to iya-sts's authorization endpoint, with PKCE and authorization_details | Start Issuance sends Alice's browser to the authorization endpoint of iya STS, with a PKCE challenge, and the authorization details naming the credential and its two claims. |
| 20 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 21 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password, here from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 22 | Alice — iya-sts sign-in | Consent for the wallet | Alice is asked whether this wallet may have access. She allows it. |
| 23 | Alice — idptools.com, the wallet | Step 2: the code exchanged for a DPoP-bound access token | Back on step two, the wallet has exchanged the code for tokens, sending the PKCE verifier and a DPoP proof. The access token's type is DPoP, and it is bound to the wallet's key. |
| 24 | Alice — idptools.com, the wallet | Credential Request: two ML-DSA-65 proofs; the request encrypted with ML-KEM-768, the response with X-Wing | Now the credential request. Two proofs of possession, each signed with an ML-DSA-65 holder key, so the issuer returns a batch of two credentials. The request is encrypted to the issuer's ML-KEM-768 key, and the response is asked for encrypted to a key the wallet makes, X-Wing, which is HPKE-10-KE. Approve and Request Credential sends it. |
| 25 | Alice — idptools.com, the wallet | Step 3: the SD-JWT VC, its disclosures and the claims it carries | Step three is the credential: an SD-JWT VC, the issuer-signed JWT, signed with ML-DSA-65, followed by its disclosures. Each disclosure reveals one claim. Only the two Alice asked for were issued: her given name and her family name. |
| 26 | Alice — idptools.com, the wallet | Verify Again: the issuer's signature and the disclosures check out | Verify Again checks it once more in the browser: the issuer's ML-DSA-65 signature against its published key, and each disclosure against the digest the signed part carries. |
| 27 | Alice — idptools.com, the wallet | Notification: credential_accepted, sent with DPoP; the issuer answers 204 | Then the wallet tells the issuer it accepted the credential, at the notification endpoint. The access token goes with its DPoP proof, as every protected call does. The issuer answers 204, no content. |
| 28 | Alice — idptools.com, the wallet | Step 1 again: Verify Issuer Key: the credential's signing key is in the DID document | Back on step one, the DID document is resolved again, and the Verify Issuer Key button checks that the key which signed this credential is one the issuer's DID document lists. |
| 29 | Alice — idptools.com, the wallet | Step 4: the refresh token, exchanged for a new DPoP-bound access token | Step four refreshes. First the access token: the refresh token goes to the token endpoint, with a DPoP proof, and a new access token comes back, bound to the same key. |
| 30 | Alice — idptools.com, the wallet | A refreshed credential, with a new key; what changed; Replace | Then the credential endpoint again, this time with a new holder key. The wallet compares the refreshed credential with the one it holds, shows what changed, and Replace makes the new one the credential it holds. |
| 31 | Closing card | Five realm settings make every phase post-quantum | Five realm settings made every phase post-quantum: ML-DSA-65 first among the signing algorithms, and post-quantum only; ML-KEM and X-Wing decryption keys, offered; signed metadata, credentials and request objects with ML-DSA-65; and TLS post-quantum safe only. The wallet chose ML-DSA for its DPoP and holder keys, and ML-KEM and X-Wing to encrypt. The next video presents this credential back to iya STS. |

## Narration: presentation

18 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum verifiable credentials · Presentation over OpenID4VP | This is the post-quantum credential from the last video, presented back to iya STS over OpenID4VP, still post-quantum at every phase: the request object, the key binding JWT and the SIOP ID token are signed with ML-DSA-65, and the answer is encrypted with X-Wing. iya STS is the verifier, started from its admin console, and idptools dot com is the wallet, on another device. It ends with the issuer suspending the credential. |
| 2 | Administrator — admin console | Verifier request → Start a verification: by reference, direct_post.jwt; a QR code and its URI | The verifier is iya STS too. In the admin console, on the Verifiable Credentials page, the Verifier request tab starts a verification. The request goes by reference, as a signed request object the wallet fetches, and the answer is to come back encrypted, with the response mode direct post dot j w t. Start, and the console shows the request as a QR code, for a wallet on another device, and as the URI the QR code holds. Copy puts the URI on the clipboard. |
| 3 | Alice — idptools.com, the wallet | Presentation step 1: the verifier's JWKS URL set; the request URI pasted; its ML-DSA-65 signature checked: valid | Alice's wallet, the debugger again. A verifier publishes no discovery document, so the wallet is told where the verifier's keys are: its J W K S URL. Then it takes the request across devices. The URI is pasted where a phone would scan the QR code. The wallet fetches the request object, and checks its ML-DSA-65 signature against the verifier's published keys. It is valid, and it asks for two claims. |
| 4 | Alice — idptools.com, the wallet | Step 2: only the requested claims disclosed, a Key Binding JWT, the answer encrypted to the verifier | Step two chooses what to disclose: only what was asked for. The wallet adds a key binding JWT, signed with the credential's ML-DSA-65 holder key, over this request's nonce and the verifier's identity. The answer is encrypted to the X-Wing key the verifier published in its request. Present sends it. |
| 5 | Alice — idptools.com, the wallet | Step 3: every check on the answer passes; the verifier answers 200 | Step three shows what the wallet sent, and the verifier's reply: HTTP 200, accepted. |
| 6 | Administrator — admin console | Open verifications: accepted, with the two claims | In the console, under Open verifications, the outcome is accepted, with the two claims Alice disclosed. |
| 7 | Administrator — admin console | A second verification: response type vp_token id_token, for SIOPv2 | A second verification asks for more: the response type vp token id token, which is Self-Issued OpenID Provider version 2. The wallet must also sign an ID Token of its own. |
| 8 | Alice — idptools.com, the wallet | The wallet answers under SIOPv2; the request is read and its signature checked | The wallet switches to SIOP version 2, and reads the new request. Its signature is valid. |
| 9 | Alice — idptools.com, the wallet | A self-issued ID Token, signed by the credential's holder key, beside the presentation | Beside the presentation, the wallet signs a self-issued ID token. Its issuer is its subject, and it is signed, with ML-DSA-65, by the key the credential is bound to, so the verifier learns the same holder made both. |
| 10 | Alice — idptools.com, the wallet | The verifier accepts the ID Token and the presentation | The verifier checks the ID token and the presentation together, and accepts them. |
| 11 | Administrator — admin console | Open verifications: the SIOPv2 round, accepted | The console shows the second verification accepted as well. |
| 12 | Administrator — admin console | Monitoring → Verifiable Credentials → Credentials: Suspend the credential Alice holds | Now the issuer changes its mind. On the Monitoring page for verifiable credentials, the credentials tab lists what this realm issued, newest first. Suspend the credential Alice holds. Its entry in the status list changes, and the status list is published again. |
| 13 | Administrator — admin console | A third verification, after the suspension | Then a third verification, like the first. |
| 14 | Alice — idptools.com, the wallet | The wallet reads the third request | The wallet reads the request, as before. |
| 15 | Alice — idptools.com, the wallet | The same credential presented again | And presents the same credential, which it still holds. |
| 16 | Alice — idptools.com, the wallet | The verifier refuses: the credential's status is SUSPENDED | This time the verifier refuses it. It read the credential's status list, and the credential is suspended. |
| 17 | Administrator — admin console | Open verifications: refused, on the credential's status | The console records the verification as refused, and says why: the credential status check failed. |
| 18 | Closing card | A verification is started in the console; the wallet's answer is checked down to the credential's status | A verification is started from the console, by reference and with an encrypted answer, and handed to a wallet as a QR code. iya STS checks the presentation, the key binding, a SIOP ID token when asked for one, and the credential's status, so a suspended credential is refused. |

## Related

* [Verifiable credentials with idptools.com](verifiable-credential-videos.md): the same two videos with classical algorithms
* [Post-quantum JWT signatures (ML-DSA), with a video](post-quantum-jwt-signatures.md)
* [Post-quantum migration plan](post-quantum-migration.md)
* [Configuring OpenID4VCI](configure-oid4vci.md) and [Configuring OpenID4VP and wallet sign-in](configure-oid4vp.md)
