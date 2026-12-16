---
title: "Verifiable credentials with idptools.com: issuance and presentation, in two videos"
---

# Verifiable credentials with idptools.com: issuance and presentation

Two narrated videos. In the first, iya-sts **issues** a verifiable credential over OpenID4VCI to [idptools.com](https://idptools.com), a debugger that runs entirely in the browser and plays the wallet, using every optional step the debugger supports. In the second, the wallet **presents** that credential back to iya-sts, as the verifier, over OpenID4VP, and the credential is then suspended and refused. iya-sts runs in product mode with its defaults; the only configuration is one application, made on camera.

* TOC
{:toc}

## The one application

The issuer, the authorization server and the verifier are all iya-sts, with their defaults. The wallet needs one application:

| Field | Value | Why |
|---|---|---|
| Identifier | `idptools-wallet` | the wallet's `client_id` |
| Protocols | OAuth 2.0, OpenID Connect, **Verifiable Credentials** | the last is one console checkbox declaring both `oid4vci` (the wallet may ask the issuer for a credential) and `oid4vp` |
| `oauthRedirectUri` | `https://idptools.com/callback` | where the authorization code comes back |
| `appCorsOrigin` | `https://idptools.com` | the wallet calls iya-sts from the browser: metadata, token, credential, nonce, notification and the Verifier's response endpoint |
| `oauthAllowedScope` | `openid`, `identity_credential` | product mode issues only declared scopes |
| `oauthGrantType` | `authorization_code`, `refresh_token` | the refresh token is what step 4 refreshes the credential with |
| `oauthResponseType` | `code` | |
| secret | none | a wallet in a browser cannot keep one: a public client, protected by PKCE |

The same application through the management API:

```bash
curl -s -X POST "$STS/admin-api/applications/create" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "identifier": "idptools-wallet", "name": "idptools.com, a wallet",
    "protocols": ["oauth2", "oidc", "oid4vci", "oid4vp"],
    "fields": {
      "oauthRedirectUri": ["https://idptools.com/callback"],
      "appCorsOrigin": ["https://idptools.com"],
      "oauthAllowedScope": ["openid", "identity_credential"],
      "oauthGrantType": ["authorization_code", "refresh_token"],
      "oauthResponseType": ["code"]
    }}'
```

[Configuring OpenID4VCI](configure-oid4vci.md) and [Configuring OpenID4VP](configure-oid4vp.md) cover every setting the videos leave at its default.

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

* **Video:** [vc-issuance-openid4vci.mp4](videos/vc-issuance-openid4vci.mp4) (6 min 44 s)

  <video controls preload="metadata" width="100%" src="videos/vc-issuance-openid4vci.mp4"></video>

* **The use case** is OpenID4VCI 1.0 Appendix H.6, wallet-initiated: the wallet reads the issuer's metadata, Alice picks a credential, and the wallet asks for it with the authorization code flow and PKCE. It is the one path that reaches every option the debugger has.
* **What the wallet does, in order:**

| Step | What | Specification |
|---|---|---|
| 1 | Credential issuer metadata: Retrieve, then **Validate Signature** of its `signed_metadata` | OpenID4VCI 1.0 section 12.2 |
| 1 | Authorization server metadata: Retrieve, then **Validate Signature** | RFC 8414 section 2.1 |
| 1 | The issuer's `did:web`: Resolve, then **Verify Linkage** | DID Core, did:web |
| 1 | DID Configuration: Retrieve, then **Verify Linkage** | DIF Well-Known DID Configuration |
| 1 | `IdentityCredentialDid`, two of its claims, requested with **`authorization_details`** | RFC 9396; OpenID4VCI 1.0 section 5.1.1 |
| 2 | **DPoP** on, with a new key pair, before issuance starts; the access token comes back DPoP-bound | RFC 9449 |
| 2 | A **batch of two** proofs, with a **nonce** from the nonce endpoint; the request **encrypted** to the issuer and the response encrypted to the wallet | OpenID4VCI 1.0 sections 8, 7, 10 |
| 3 | **Verify Again**: the issuer's signature and each disclosure | SD-JWT VC |
| 3 | **Notification** `credential_accepted`, sent with DPoP; the issuer answers 204 | OpenID4VCI 1.0 section 11 |
| 1 | **Verify Issuer Key**: the credential's signing key is in the issuer's DID document | DID Core |
| 4 | **Refresh** the access token, then a **refreshed credential** on a new holder key, compared and kept with **Replace** | OpenID4VCI 1.0 section 13.5 |

## 2. Presentation over OpenID4VP

* **Video:** [vc-presentation-openid4vp.mp4](videos/vc-presentation-openid4vp.mp4) (3 min 47 s)

  <video controls preload="metadata" width="100%" src="videos/vc-presentation-openid4vp.mp4"></video>

* **The verifier** is iya-sts's own, started from the console: Protocols → Verifiable Credentials → **Verifier request** → *Start a verification*. Request **by reference** and response mode **`direct_post.jwt`** are per-start choices on that form, not realm settings. The console then shows the request as a **QR code** for a wallet on another device, the `openid4vp://` URI with a **Copy** button, and a link for a wallet on the same device.
* **Three rounds:**
  1. **OpenID4VP 1.0.** The wallet fetches the signed request and checks its signature, discloses only the two requested claims with a Key Binding JWT, and encrypts the answer to the verifier. The console shows *accepted*.
  2. **SIOPv2**, response type `vp_token id_token`. The wallet also signs a self-issued ID Token with the credential's holder key. *Accepted*.
  3. **After a suspension.** Monitoring → Verifiable Credentials → Credentials → **Suspend** on the credential Alice holds, then the same presentation again: the verifier reads the credential's status list and *refuses* it.
* The same start through the management API:

```bash
curl -s -X POST "$STS/admin-api/verifications/start" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"format": "dc+sd-jwt", "by": "reference", "response_mode": "direct_post.jwt"}'
# → state, requestUri (openid4vp://… for the QR code), walletUrl
curl -s "$STS/admin-api/verifications?state=<state>" -H "Authorization: Bearer $TOKEN"
```

## How they were made

Both were recorded against iya-sts 1.2.0 in product mode on one fresh container, so the second video presents the credential the first issued, the way the [OpenID Connect and SAML videos](oidc-saml-flow-demos.md) were; the tools are listed under [Tools used](#tools-used). Three things were fixed on the way: idptools.com's notification now carries a DPoP-bound token as DPoP, its metadata check accepts an mdoc's numeric COSE algorithm identifiers, and the console's *Start a verification* gained its QR code and Copy button.

## Narration: issuance

26 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Verifiable credentials · Issuance over OpenID4VCI | This is verifiable credential issuance, over OpenID4VCI. The issuer is iya STS, in product mode, with its defaults. The wallet is idptools dot com, a debugger that runs entirely in the browser, and this video uses every optional step it supports. |
| 2 | Administrator — admin console | Applications → New application: OAuth 2.0, OpenID Connect and Verifiable Credentials | In the admin console of iya STS, a new application for the wallet. Its identifier, idptools wallet, becomes the client ID. Tick OAuth 2.0, OpenID Connect, and Verifiable Credentials. The last one is what lets this client ask the credential issuer for a credential. |
| 3 | Administrator — admin console | Redirect URI, CORS origin, and the scopes openid and identity_credential. No secret: a public client | The redirect URI is idptools dot com slash callback. The CORS origin is idptools dot com, because the wallet runs in the browser and calls iya STS from there. The allowed scopes are openid, and identity credential, the scope of the credential on offer. There is no secret: a wallet in a browser cannot keep one, so it is a public client, and PKCE protects its code. |
| 4 | Administrator — admin console | Grant types: authorization code and refresh token. Response type: code | The grant types are authorization code, and refresh token, which step four uses to refresh the credential. The response type is code. Nothing else is configured. The realm's credential issuer and its settings are left at their defaults. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry. |
| 6 | Alice — idptools.com, the wallet | VC Issuance, step 0: H.6, start from the wallet | Now Alice's browser, on idptools dot com, which plays the wallet. Step zero chooses how issuance starts. OpenID for Verifiable Credential Issuance lists several use cases. This video takes H 6, where the wallet starts: it reads the issuer's metadata, Alice picks a credential, and the wallet asks for it with the authorization code flow. |
| 7 | Alice — idptools.com, the wallet | Credential issuer metadata: Retrieve, then Validate Signature: valid | Step one discovers the issuer. The wallet retrieves the credential issuer metadata of iya STS, from its well-known address. The metadata is also published signed, and the Validate Signature button checks that signature against the issuer's key set. It is valid. |
| 8 | Alice — idptools.com, the wallet | Authorization server metadata: Retrieve, then Validate Signature: valid | The same for the authorization server that the issuer names, which here is iya STS itself. Retrieve, and validate its signed metadata. It is valid as well. |
| 9 | Alice — idptools.com, the wallet | The issuer's DID, did:web: Resolve, then Verify Linkage | The issuer also has a decentralized identifier, a did web that names its host. The wallet resolves the DID document, and verifies that the DID and the issuer's web origin are linked. |
| 10 | Alice — idptools.com, the wallet | DID Configuration: Retrieve, then Verify Linkage | The other direction is the DID configuration, a well-known document on the issuer's origin that names the DID, in a credential signed by it. The wallet retrieves it, and verifies the linkage. |
| 11 | Alice — idptools.com, the wallet | The client: idptools-wallet, its redirect URI, scope openid | Next, the client. The client ID is the application just created, idptools wallet, with its redirect URI, and the openid scope. |
| 12 | Alice — idptools.com, the wallet | Credential: IdentityCredentialDid, two claims chosen, requested with authorization_details | Which credential: the identity credential issued under the DID. Alice asks for only two of its claims, her given name and family name, and the wallet requests them with authorization details, the rich authorization request, rather than a bare scope. Save keeps the configuration while the wallet moves between steps. |
| 13 | Alice — idptools.com, the wallet | Step 2's DPoP: on, with a new key pair, before issuance starts | One choice is made before issuance starts, on step two: DPoP. With it on, the access token is bound to a key the wallet holds, and every call that uses it carries a proof signed with that key. A new key pair is made, and the wallet returns to step one. |
| 14 | Alice — idptools.com, the wallet | Start Issuance: to iya-sts's authorization endpoint, with PKCE and authorization_details | Start Issuance sends Alice's browser to the authorization endpoint of iya STS, with a PKCE challenge, and the authorization details naming the credential and its two claims. |
| 15 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 16 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password, here from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 17 | Alice — iya-sts sign-in | Consent for the wallet | Alice is asked whether this wallet may have access. She allows it. |
| 18 | Alice — idptools.com, the wallet | Step 2: the code exchanged for a DPoP-bound access token | Back on step two, the wallet has exchanged the code for tokens, sending the PKCE verifier and a DPoP proof. The access token's type is DPoP, and it is bound to the wallet's key. |
| 19 | Alice — idptools.com, the wallet | Credential Request: a batch of two proofs, encrypted request and response | Now the credential request. Two proofs of possession, so the issuer returns a batch of two credentials, each bound to its own key. The request is encrypted to the issuer, and the response is asked for encrypted to the wallet. The proofs carry a nonce from the issuer's nonce endpoint. Approve and Request Credential sends it. |
| 20 | Alice — idptools.com, the wallet | Step 3: the SD-JWT VC, its disclosures and the claims it carries | Step three is the credential: an SD-JWT VC, the issuer-signed JWT followed by its disclosures. Each disclosure reveals one claim. Only the two Alice asked for were issued: her given name and her family name. |
| 21 | Alice — idptools.com, the wallet | Verify Again: the issuer's signature and the disclosures check out | Verify Again checks it once more in the browser: the issuer's signature against its published key, and each disclosure against the digest the signed part carries. |
| 22 | Alice — idptools.com, the wallet | Notification: credential_accepted, sent with DPoP; the issuer answers 204 | Then the wallet tells the issuer it accepted the credential, at the notification endpoint. The access token goes with its DPoP proof, as every protected call does. The issuer answers 204, no content. |
| 23 | Alice — idptools.com, the wallet | Step 1 again: Verify Issuer Key: the credential's signing key is in the DID document | Back on step one, the DID document is resolved again, and the Verify Issuer Key button checks that the key which signed this credential is one the issuer's DID document lists. |
| 24 | Alice — idptools.com, the wallet | Step 4: the refresh token, exchanged for a new DPoP-bound access token | Step four refreshes. First the access token: the refresh token goes to the token endpoint, with a DPoP proof, and a new access token comes back, bound to the same key. |
| 25 | Alice — idptools.com, the wallet | A refreshed credential, with a new key; what changed; Replace | Then the credential endpoint again, this time with a new holder key. The wallet compares the refreshed credential with the one it holds, shows what changed, and Replace makes the new one the credential it holds. |
| 26 | Closing card | One application for the wallet; the issuer's defaults do the rest | To issue to a wallet, iya STS needs one application: OAuth 2.0, OpenID Connect and Verifiable Credentials, a redirect URI, a CORS origin for a browser wallet, and the credential's scope. Signed metadata, the DID and its linkage, DPoP, batches, encryption, notification and refresh all work with the issuer's defaults. The next video presents this credential back to iya STS. |

## Narration: presentation

18 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Verifiable credentials · Presentation over OpenID4VP | This is the credential from the last video, presented back to iya STS over OpenID4VP. iya STS is the verifier, started from its admin console, and idptools dot com is the wallet, on another device. It ends with the issuer suspending the credential. |
| 2 | Administrator — admin console | Verifier request → Start a verification: by reference, direct_post.jwt; a QR code and its URI | The verifier is iya STS too. In the admin console, on the Verifiable Credentials page, the Verifier request tab starts a verification. The request goes by reference, as a signed request object the wallet fetches, and the answer is to come back encrypted, with the response mode direct post dot j w t. Start, and the console shows the request as a QR code, for a wallet on another device, and as the URI the QR code holds. Copy puts the URI on the clipboard. |
| 3 | Alice — idptools.com, the wallet | Presentation step 1: the request URI pasted; the signed request fetched and checked: valid | Alice's wallet, the debugger again, takes the request across devices. The URI is pasted where a phone would scan the QR code. The wallet fetches the request object, and checks its signature against the verifier's published keys. It is valid, and it asks for two claims. |
| 4 | Alice — idptools.com, the wallet | Step 2: only the requested claims disclosed, a Key Binding JWT, the answer encrypted to the verifier | Step two chooses what to disclose: only what was asked for. The wallet adds a key binding JWT, signed with the credential's holder key, over this request's nonce and the verifier's identity. The answer is encrypted to the key the verifier published in its request. Present sends it. |
| 5 | Alice — idptools.com, the wallet | Step 3: every check on the answer passes; the verifier answers 200 | Step three shows what the wallet sent, and the verifier's reply: HTTP 200, accepted. |
| 6 | Administrator — admin console | Open verifications: accepted, with the two claims | In the console, under Open verifications, the outcome is accepted, with the two claims Alice disclosed. |
| 7 | Administrator — admin console | A second verification: response type vp_token id_token, for SIOPv2 | A second verification asks for more: the response type vp token id token, which is Self-Issued OpenID Provider version 2. The wallet must also sign an ID Token of its own. |
| 8 | Alice — idptools.com, the wallet | The wallet answers under SIOPv2; the request is read and its signature checked | The wallet switches to SIOP version 2, and reads the new request. Its signature is valid. |
| 9 | Alice — idptools.com, the wallet | A self-issued ID Token, signed by the credential's holder key, beside the presentation | Beside the presentation, the wallet signs a self-issued ID token. Its issuer is its subject, and it is signed by the key the credential is bound to, so the verifier learns the same holder made both. |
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

* [Post-quantum verifiable credentials](verifiable-credential-pqc-videos.md): the same two videos with ML-DSA-65, ML-KEM-768 and X-Wing at every phase
* [Verifiable credentials and wallets](verifiable-credentials.md)
* [Configuring OpenID4VCI](configure-oid4vci.md) and [OpenID4VCI and status lists](oid4vci.md)
* [Configuring OpenID4VP and wallet sign-in](configure-oid4vp.md) and [OpenID4VP and wallet sign-in](oid4vp.md)
* [OpenID Connect and SAML, with idptools.com](oidc-saml-flow-demos.md): ten videos of the sign-in flows
