---
title: "Post-quantum JWT signatures: ML-DSA, verified on idptools.com"
---

# Post-quantum JWT signatures: ML-DSA, verified on idptools.com

iya-sts signs JSON Web Tokens with **ML-DSA**, the post-quantum signature algorithm of FIPS 204, under the JOSE names RFC 9964 gives it (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). This page shows the two settings that put ML-DSA on a realm's access tokens and an application's ID tokens, and a video of the authorization code flow whose tokens are then verified, signature and claims, on [idptools.com](https://idptools.com).

* TOC
{:toc}

## The two settings

**`keys.postQuantumSigning` is on by default**, so every realm already publishes its ML-DSA keys in `/oauth2/jwks` (key type `AKP`), lists their algorithms in discovery, and signs with one when asked. Nothing is signed with ML-DSA until one of these asks:

| What it signs | Setting | Where | Value in the video |
|---|---|---|---|
| **Access tokens** (and refresh tokens), and any other JOSE signature that names no algorithm of its own | the realm's `keys.signingAlgorithms`: the first usable algorithm is the realm's default | Configuration → **Settings** → *Key material*, then **Save Key material** | `ML-DSA-65,RS256` |
| **ID tokens** of one application | the application's `oauthIdTokenSignedResponseAlg` (a client registering itself sends `id_token_signed_response_alg`) | Directory → Applications → the application, **advanced view** | `ML-DSA-65` |

* **RS256 stays in the realm's list.** OpenID Connect Discovery requires it among the ID token algorithms, and the realm refuses a list without it.
* **An application's choices come from the realm's list**, so the realm's list is set first. Left unset, an application's ID tokens stay RS256, which OpenID Connect requires for a client that registered no algorithm.
* **`oauth2.accessTokenSigningAlg` offers the post-quantum algorithms too since 1.2.0 (#2685)**, so access tokens can be moved to ML-DSA by that one setting as well; the video moves them with the realm's list, which works either way.
* **Both take effect at once**, with no restart.

The same two settings through the management API:

```bash
# The realm: ML-DSA-65 first, RS256 kept
curl -s -X POST "$STS/admin-api/config/set" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"key": "keys.signingAlgorithms", "value": "ML-DSA-65,RS256"}'

# The application, created with its ID token algorithm
curl -s -X POST "$STS/admin-api/applications/create" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "identifier": "idptools-ml-dsa", "name": "idptools.com, ML-DSA tokens",
    "protocols": ["oauth2", "oidc"],
    "fields": {
      "oauthRedirectUri": ["https://idptools.com/callback"],
      "appCorsOrigin": ["https://idptools.com"],
      "oauthAllowedScope": ["openid", "profile", "email"],
      "oauthGrantType": ["authorization_code", "refresh_token"],
      "oauthResponseType": ["code"],
      "oauthIdTokenSignedResponseAlg": "ML-DSA-65"
    }}'
```

To sign everything a realm signs with post-quantum algorithms only, see `keys.pqcOnly` in [Signature algorithms](crypto.md#signing-post-quantum-only); the [migration plan](post-quantum-migration.md#jose-and-jwt-signing) says what the ecosystem still limits.

## What the tokens look like

The access token's header, from the video:

```json
{
  "typ": "at+jwt",
  "x5u": "https://localhost:18671/pki/chain/default/8cade70a….pem",
  "alg": "ML-DSA-65",
  "kid": "sts-ml-dsa-65-9548592e"
}
```

* **The signature is 3,309 bytes**, FIPS 204's size for ML-DSA-65, against 256 for RS256 with a 2048-bit key. A token is correspondingly larger; a deployment that carries tokens in headers or cookies should allow for it.
* **The public key in the key set is 1,952 bytes**, as an `AKP` JSON Web Key with `"alg": "ML-DSA-65"`.
* **`x5u` names the key's certificate chain**: each published signing key is certified by the realm's JOSE signing Issuing CA.

### The `at_hash` of an ML-DSA ID token

OpenID Connect Core section 3.1.3.6 makes `at_hash` the left half of the hash the ID token's `alg` uses. RS256, ES384 and PS512 name their hash; ML-DSA names none, so iya-sts uses the hash of the same security level:

| Algorithm | Hash for `at_hash`, `c_hash`, `s_hash` |
|---|---|
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | SHA-256, SHA-384, SHA-512 (NIST categories 2, 3, 5) |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | SHA-256 |
| a composite (`ML-DSA-44-ES256` …) | its traditional component's hash; `ML-DSA-87-Ed448` SHAKE256 with a 114-byte output |
| `EdDSA` | SHA-512 |

A relying party checking `at_hash` on an ML-DSA ID token has to make the same choice. idptools.com does: its token details page learned this table while this video was made (id-proto-debugger #619).

## The video

* **Video:** [jwt-ml-dsa-code-flow.mp4](videos/jwt-ml-dsa-code-flow.mp4) (5 min 55 s)

  <video controls preload="metadata" width="100%" src="videos/jwt-ml-dsa-code-flow.mp4"></video>

* **What you see:**
  * The administrator puts `ML-DSA-65` first in the realm's signing algorithms, on the Configuration page's Key material section, where post-quantum signing is already on.
  * The administrator creates the application, with the code flow's settings and, in the advanced view, ML-DSA-65 as its ID token signing algorithm.
  * Alice runs the authorization code flow with PKCE from idptools.com, signs in with her password and an authenticator code, and the debugger exchanges the code for an access token and an ID token.
  * On idptools.com's **token details** page, each token's header names `ML-DSA-65`; **Verify Signature** against the realm's JWKS URL says it is verified; **Claims Validation**, with the signature checked as part of it, passes every check, scrolled through to the summary line.
* **Recorded against** iya-sts 1.2.0 in product mode, on a fresh container, the way the [OpenID Connect and SAML videos](oidc-saml-flow-demos.md) were; the tools are listed under [Tools used](#tools-used).

### Verifying a token on idptools.com yourself

1. Run a flow on idptools.com's OAuth2/OIDC page against your realm, and follow the **Access Token** or **ID Token** link under the token endpoint's results.
2. Under the decoded token, set **Verification Type** to **JWKS (URL)** and the key to your realm's key set, `https://<host>/oauth2/jwks` (`/realm/<name>/oauth2/jwks` for a named realm), then **Verify Signature**. The debugger fetches the key set, picks the key by its `kid`, and verifies ML-DSA in the browser.
3. Under **Claims Validation**, choose the JWT purpose (*OAuth2 Access Token (RFC 9068)* or *OIDC ID Token*), give the expected issuer and audience, tick **Verify the signature as part of this check**, and **Validate Claims**.

The key set must be readable from the browser: the application's CORS origin (`appCorsOrigin`) is what lets idptools.com read it.

## Tools used

The tools this video was made with:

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

## Narration

21 shots, voiced by Kokoro-82M as in the [other videos](oidc-saml-flow-demos-production.md#the-voice).

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum · Authorization code with ML-DSA-signed tokens | This is the authorization code flow with PKCE, with its access token and its ID token signed with ML-DSA, the post-quantum signature algorithm of FIPS 204. The client is idptools dot com, a debugger that runs entirely in the browser, and it verifies both signatures there. The identity provider is iya STS, in product mode. |
| 2 | Administrator — admin console | Configuration → Settings → Key material: signing algorithms ML-DSA-65, RS256 | First, the realm. On the Configuration page, under Settings, is the Key material section. Post-quantum signing is already true, by default, so the realm publishes ML-DSA keys and a client may ask for them. The signing algorithms list puts ML-DSA-65 first, which makes it the realm's default, and access tokens are signed with it. RS256 stays in the list, because OpenID Connect Discovery requires it. Saving the section takes effect at once. |
| 3 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 4 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings make it work. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls the token endpoint from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. This is a public client, and PKCE protects the code instead. |
| 5 | Administrator — admin console | Grant types: authorization_code, refresh_token. Response type: code | The grant types are ticked: authorization code, and refresh token. Left empty, product mode would allow exactly these two by default, and no other grant. The response type is code. Left empty, it would default to code alone. Once a list is declared, the client is held to exactly what it names. |
| 6 | Administrator — admin console | Advanced view: ID token signing algorithm, ML-DSA-65 | One more setting, in the advanced view. The ID token signing algorithm is ML-DSA-65. Its choices come from the realm's list. Left unset, the ID token would stay RS256, which OpenID Connect requires for a client that registered no algorithm. |
| 7 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 8 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, which now lists ML-DSA-65 first among its ID token signing algorithms, and fills in every endpoint. |
| 9 | Alice — idptools.com, the client | Code flow, client ID, scopes, PKCE on; Authorize sends Alice to iya-sts | The authorization code flow, the client ID, and the scopes. PKCE is on, and the redirect URI is the one just registered. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 10 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 11 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 12 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 13 | Alice — idptools.com, the client | Back at the client with an authorization code | Back at idptools dot com, with an authorization code. |
| 14 | Alice — idptools.com, the client | The code and the PKCE verifier exchanged for ML-DSA-signed tokens | The debugger exchanges the code at the token endpoint, sending the PKCE code verifier instead of a secret. Back come an access token and an ID token for Alice, both signed with ML-DSA-65. |
| 15 | Alice — idptools.com, the client | Token details: the access token's header names ML-DSA-65 | The access token, on the token details page of the debugger. Its header names the algorithm, ML-DSA-65, and the key ID of the key that signed it. The signature is three thousand three hundred and nine bytes, about thirteen times the size of an RS256 signature. |
| 16 | Alice — idptools.com, the client | Verify Signature against the realm's JWKS URL: verified | To verify it, the verification type is JWKS URL, and the URL is the key set iya STS publishes. The Verify Signature button fetches the key set, finds the ML-DSA key by its key ID, and checks the signature in the browser. It is verified. |
| 17 | Alice — idptools.com, the client | Claims Validation as an RFC 9068 access token, signature included: every check passes | Claims validation, for an RFC 9068 access token, with the expected issuer and audience, and the signature checked again as part of it. Every check passes, including the algorithm and the token type. |
| 18 | Alice — idptools.com, the client | The ID token: its header names ML-DSA-65 too | Back to the debugger, and on to the ID token. Its header names ML-DSA-65 as well, because the application asked for it. |
| 19 | Alice — idptools.com, the client | Verify Signature with the same JWKS URL: verified | The same key set verifies the ID token's signature. |
| 20 | Alice — idptools.com, the client | Claims Validation as an OpenID Connect ID token, signature included: at_hash checked with SHA-384 | Claims validation, as an OpenID Connect ID token, with the expected issuer and audience, and the signature checked again as part of it. The at hash claim ties this ID token to its access token. ML-DSA names no hash for it, so iya STS uses SHA-384, the hash of the same security level, and the debugger checks it the same way. Every check passes. |
| 21 | Closing card | ML-DSA tokens: the realm's signing list for access tokens, the application's ID token algorithm for ID tokens | Two settings sign this flow with ML-DSA. The realm's signing algorithms list puts ML-DSA-65 first, which signs the access tokens. The application's ID token signing algorithm signs its ID tokens. A client that can verify ML-DSA, like this debugger, checks both against the key set iya STS publishes. |

## Related

* [Signature algorithms](crypto.md): every per-realm signing and accept list, and `keys.pqcOnly`
* [Post-quantum migration plan](post-quantum-migration.md#jose-and-jwt-signing): JOSE signing today and next
* [Configuring OpenID Connect flows](configure-oidc-flows.md)
* [OpenID Connect and SAML, with idptools.com](oidc-saml-flow-demos.md): ten videos of the classical flows
