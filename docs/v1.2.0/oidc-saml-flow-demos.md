---
title: "OpenID Connect and SAML, with idptools.com: demonstration videos"
---

# OpenID Connect and SAML, with idptools.com: demonstration videos

Ten short videos register an application in iya-sts and sign a person in to it, once for every OpenID Connect flow in which a person signs in, and once for each SAML browser profile. Each one shows the **smallest registration that works** in product mode, says what every setting is for, and says what an empty list would have allowed.

The client is [idptools.com](https://idptools.com), the hosted OAuth2/OIDC/SAML2 Debugger. It runs entirely in the browser, so it can talk to an identity provider on `localhost`, as long as the provider lets the browser read its answers (the CORS origin every OpenID Connect video sets).

Every video was recorded against iya-sts 1.2.0 in **product mode**, on its own fresh container, with the embedded store written to disk (`persistence.mode=ldif`), the key-encryption key mounted as a file, and the management API's client secret delivered by `ADMIN_API_CLIENT_SECRET` ([Docker Compose](docker-compose.md) describes the same arrangement). Product mode requires a second factor of everybody; the person signing in, Alice, uses an authenticator app (TOTP), and in these recordings her codes came from `oathtool`.

**Not shown:** the password grant (product mode refuses it), the client credentials grant (no person signs in), and the SAML artifact binding and profile, which need a server of the service provider's own; idptools.com has none.

Every token in these ten is signed with RS256, the default. [Post-quantum JWT signatures](post-quantum-jwt-signatures.md) has the same code flow with its access token and ID token signed with ML-DSA, and both verified on idptools.com.

| # | Flow | Video |
|---|---|---|
| 1 | [Authorization code with PKCE](#1-authorization-code-with-pkce) | 2 min 57 s |
| 2 | [Implicit flow, ID token only](#2-implicit-flow-id-token-only) | 3 min 05 s |
| 3 | [Implicit flow, ID token and access token](#3-implicit-flow-id-token-and-access-token) | 3 min 44 s |
| 4 | [Hybrid flow, code and ID token](#4-hybrid-flow-code-and-id-token) | 3 min 20 s |
| 5 | [Hybrid flow, code and access token](#5-hybrid-flow-code-and-access-token) | 3 min 54 s |
| 6 | [Hybrid flow, code, ID token and access token](#6-hybrid-flow-code-id-token-and-access-token) | 3 min 58 s |
| 7 | [Device authorization](#7-device-authorization) | 3 min 15 s |
| 8 | [SAML 2.0, HTTP-Redirect to HTTP-POST](#8-saml-20-http-redirect-to-http-post) | 3 min 19 s |
| 9 | [SAML 2.0, HTTP-POST to HTTP-POST](#9-saml-20-http-post-to-http-post) | 3 min 19 s |
| 10 | [SAML 1.1, Browser/POST profile](#10-saml-11-browserpost-profile) | 2 min 46 s |

## Tools used

The tools these videos were made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The hosted [idptools.com](https://idptools.com) protocol debugger |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor | `oathtool`, for the authenticator app's codes |
| Phone (video 7) | The Android emulator, driven with `adb` and recorded with Android's `screenrecord` |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

---

## 1. Authorization code with PKCE

* **Family:** OpenID Connect.
* **Video:** [01-oidc-code-pkce.mp4](videos/01-oidc-code-pkce.mp4) (2 min 57 s)

  <video controls preload="metadata" width="100%" src="videos/01-oidc-code-pkce.mp4"></video>

* **What you see:**
  * The administrator creates the application on the console's **New application** page, then Alice runs the code flow from idptools.com.
  * PKCE is on in the debugger, and its code verifier is what the token endpoint checks instead of a secret.
  * **Get Token** returns an access token, a refresh token and an ID token.
* **Key takeaway:** A public client with PKCE: a redirect URI, a CORS origin, and its scopes.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-code`, name *idptools.com, code flow*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `authorization_code`, `refresh_token`, ticked.
    * `oauthResponseType`: `code`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 1 was made](oidc-saml-flow-demos-production.md#video-1), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [idptools.com](https://idptools.com)

---

## 2. Implicit flow, ID token only

* **Family:** OpenID Connect.
* **Video:** [02-oidc-implicit-id-token.mp4](videos/02-oidc-implicit-id-token.mp4) (3 min 05 s)

  <video controls preload="metadata" width="100%" src="videos/02-oidc-implicit-id-token.mp4"></video>

* **What you see:**
  * The application declares the `id_token` response type, and the ID token comes back in the URL fragment.
  * No access token is issued, and the token endpoint is never called.
* **Key takeaway:** An ID-token-only client: the id_token response type, a redirect URI, a CORS origin, its scopes.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-implicit-idt`, name *idptools.com, implicit flow, id token only*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `implicit`, ticked.
    * `oauthResponseType`: `id_token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 2 was made](oidc-saml-flow-demos-production.md#video-2), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oidc-flows](configure-oidc-flows.md)
  * [idptools.com](https://idptools.com)

---

## 3. Implicit flow, ID token and access token

* **Family:** OpenID Connect.
* **Video:** [03-oidc-implicit-id-token-token.mp4](videos/03-oidc-implicit-id-token-token.mp4) (3 min 44 s)

  <video controls preload="metadata" width="100%" src="videos/03-oidc-implicit-id-token-token.mp4"></video>

* **What you see:**
  * The realm's waiver is set first, then the application is allowed `id_token token` in the console's advanced view.
  * An access token and an ID token come back in the URL fragment.
* **Key takeaway:** An access token from the authorization endpoint takes a realm waiver and a per-application allowance.
* **Configuration behind the video:**
  * **Realm settings changed, on camera:** `oauth2.allowImplicitTokenResponses` = `true` (OAuth 2.0 / OIDC → Global settings), the RFC 9700 waiver that lets an application be allowed response types carrying an access token.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-implicit`, name *idptools.com, implicit flow, id token and access token*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `implicit`, ticked.
    * `oauthResponseType`: `id_token token`, ticked.
    * `oauthAllowedTokenResponseTypes` (advanced view): `id_token token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 3 was made](oidc-saml-flow-demos-production.md#video-3), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oidc-flows](configure-oidc-flows.md)
  * [idptools.com](https://idptools.com)

---

## 4. Hybrid flow, code and ID token

* **Family:** OpenID Connect.
* **Video:** [04-oidc-hybrid-code-id-token.mp4](videos/04-oidc-hybrid-code-id-token.mp4) (3 min 20 s)

  <video controls preload="metadata" width="100%" src="videos/04-oidc-hybrid-code-id-token.mp4"></video>

* **What you see:**
  * The ID token and an authorization code come back together in the URL fragment; **Get Token** exchanges the code, with PKCE, for an access token, a refresh token and an ID token.
* **Key takeaway:** Code and ID token: the hybrid response type declared, with the code grant's pair, a redirect URI, a CORS origin, its scopes.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-hybrid-idt`, name *idptools.com, hybrid flow, code and id token*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `authorization_code`, `implicit`, `refresh_token`, ticked.
    * `oauthResponseType`: `code id_token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 4 was made](oidc-saml-flow-demos-production.md#video-4), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oidc-flows](configure-oidc-flows.md)
  * [idptools.com](https://idptools.com)

---

## 5. Hybrid flow, code and access token

* **Family:** OpenID Connect.
* **Video:** [05-oidc-hybrid-code-token.mp4](videos/05-oidc-hybrid-code-token.mp4) (3 min 54 s)

  <video controls preload="metadata" width="100%" src="videos/05-oidc-hybrid-code-token.mp4"></video>

* **What you see:**
  * The realm's waiver and the application's allowance for `code token` are both set, and the authorization endpoint returns a code and an access token; **Get Token** exchanges the code.
* **Key takeaway:** Code and access token: the hybrid response type, plus a realm waiver and a per-application allowance.
* **Configuration behind the video:**
  * **Realm settings changed, on camera:** `oauth2.allowImplicitTokenResponses` = `true` (OAuth 2.0 / OIDC → Global settings), the RFC 9700 waiver that lets an application be allowed response types carrying an access token.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-hybrid-at`, name *idptools.com, hybrid flow, code and access token*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `authorization_code`, `implicit`, `refresh_token`, ticked.
    * `oauthResponseType`: `code token`, ticked.
    * `oauthAllowedTokenResponseTypes` (advanced view): `code token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 5 was made](oidc-saml-flow-demos-production.md#video-5), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oidc-flows](configure-oidc-flows.md)
  * [idptools.com](https://idptools.com)

---

## 6. Hybrid flow, code, ID token and access token

* **Family:** OpenID Connect.
* **Video:** [06-oidc-hybrid-code-id-token-token.mp4](videos/06-oidc-hybrid-code-id-token-token.mp4) (3 min 58 s)

  <video controls preload="metadata" width="100%" src="videos/06-oidc-hybrid-code-id-token-token.mp4"></video>

* **What you see:**
  * The realm's waiver and the application's allowance for `code id_token token` are both set, and the authorization endpoint returns all three; **Get Token** exchanges the code.
* **Key takeaway:** Code, ID token and access token: the hybrid response type, plus a realm waiver and a per-application allowance.
* **Configuration behind the video:**
  * **Realm settings changed, on camera:** `oauth2.allowImplicitTokenResponses` = `true` (OAuth 2.0 / OIDC → Global settings), the RFC 9700 waiver that lets an application be allowed response types carrying an access token.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-hybrid-all`, name *idptools.com, hybrid flow, code, id token and access token*, protocol families OAuth 2.0, OpenID Connect.
    * `oauthRedirectUri`: `https://idptools.com/callback`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `authorization_code`, `implicit`, `refresh_token`, ticked.
    * `oauthResponseType`: `code id_token token`, ticked.
    * `oauthAllowedTokenResponseTypes` (advanced view): `code id_token token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 6 was made](oidc-saml-flow-demos-production.md#video-6), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oidc-flows](configure-oidc-flows.md)
  * [idptools.com](https://idptools.com)

---

## 7. Device authorization

* **Family:** OpenID Connect.
* **Video:** [07-oidc-device.mp4](videos/07-oidc-device.mp4) (3 min 15 s)

  <video controls preload="metadata" width="100%" src="videos/07-oidc-device.mp4"></video>

* **What you see:**
  * idptools.com plays the device: **Authorize** asks the device authorization endpoint for a user code.
  * Alice opens the verification address on her phone (an Android emulator running Chrome, trusting the instance's root CA), signs in with her password and a TOTP code on the phone's keyboard, and approves the code on **Is this your device?**.
  * Back on the device, **Get Token** collects an access token, a refresh token and an ID token.
* **Key takeaway:** A device client: the realm's device setting, the device code grant, a CORS origin, its scopes.
* **Configuration behind the video:**
  * **Realm settings changed, on camera:** `oauth2.deviceAuthorization` = `true` (OAuth 2.0 / OIDC → Global settings), which publishes the device authorization endpoint.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `idptools-device`, name *idptools.com, device authorization*, protocol families OAuth 2.0, OpenID Connect.
    * `appCorsOrigin`: `https://idptools.com`.
    * `oauthAllowedScope`: `openid`, `profile`, `email`.
    * `oauthGrantType`: `urn:ietf:params:oauth:grant-type:device_code`, `refresh_token`, ticked.
    * No client secret: a public client (`oauthTokenEndpointAuthMethod` `none`, the default when no secret is given).
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 7 was made](oidc-saml-flow-demos-production.md#video-7), every line of its narration.
* **Documentation:**
  * [oauth-oidc](oauth-oidc.md)
  * [configure-oauth2-grants](configure-oauth2-grants.md)
  * [idptools.com](https://idptools.com)

---

## 8. SAML 2.0, HTTP-Redirect to HTTP-POST

* **Family:** SAML 2.0.
* **Video:** [08-saml2-redirect-post.mp4](videos/08-saml2-redirect-post.mp4) (3 min 19 s)

  <video controls preload="metadata" width="100%" src="videos/08-saml2-redirect-post.mp4"></video>

* **What you see:**
  * idptools.com makes the key pair that signs its AuthnRequest before the console registers it; Generate Keys needs nothing from the identity provider.
  * The application lists idptools.com as a CORS origin. idptools.com reads iya-sts's metadata from the browser, and a metadata request names no client, so it is allowed only for an origin some application in the realm lists. Without it, Load Metadata fails and Call IdP goes to the debugger's default address.
  * The AuthnRequest travels in the URL (HTTP-Redirect, the signature in the query string); the response is posted back (HTTP-POST).
* **Key takeaway:** A SAML 2.0 service provider: its entity ID, its assertion consumer service, the certificate that signs its requests, and, for a client that runs in the browser, a CORS origin.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `https://idptools.com/saml/sp`, name *idptools.com, SAML 2.0*, protocol families SAML 2.0.
    * `samlAssertionConsumerService`: `https://idptools.com/samlacs`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `samlSigningCertificate`: the certificate idptools.com's **Generate Keys** made a moment before, pasted.
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 8 was made](oidc-saml-flow-demos-production.md#video-8), every line of its narration.
* **Documentation:**
  * [saml2-sso](saml2-sso.md)
  * [configure-saml](configure-saml.md)
  * [idptools.com](https://idptools.com)

---

## 9. SAML 2.0, HTTP-POST to HTTP-POST

* **Family:** SAML 2.0.
* **Video:** [09-saml2-post-post.mp4](videos/09-saml2-post-post.mp4) (3 min 19 s)

  <video controls preload="metadata" width="100%" src="videos/09-saml2-post-post.mp4"></video>

* **What you see:**
  * As video 8, with the AuthnRequest posted in a form (HTTP-POST, the signature enveloped in the XML).
* **Key takeaway:** A SAML 2.0 service provider: its entity ID, its assertion consumer service, the certificate that signs its requests, and, for a client that runs in the browser, a CORS origin.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `https://idptools.com/saml/sp`, name *idptools.com, SAML 2.0*, protocol families SAML 2.0.
    * `samlAssertionConsumerService`: `https://idptools.com/samlacs`.
    * `appCorsOrigin`: `https://idptools.com`.
    * `samlSigningCertificate`: the certificate idptools.com's **Generate Keys** made a moment before, pasted.
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 9 was made](oidc-saml-flow-demos-production.md#video-9), every line of its narration.
* **Documentation:**
  * [saml2-sso](saml2-sso.md)
  * [configure-saml](configure-saml.md)
  * [idptools.com](https://idptools.com)

---

## 10. SAML 1.1, Browser/POST profile

* **Family:** SAML 1.1.
* **Video:** [10-saml11-browser-post.mp4](videos/10-saml11-browser-post.mp4) (2 min 46 s)

  <video controls preload="metadata" width="100%" src="videos/10-saml11-browser-post.mp4"></video>

* **What you see:**
  * The relying party is registered for SAML 1.1 alone, with no certificate: SAML 1.1 sends no request to sign. It lists idptools.com as a CORS origin, as in video 8.
  * idptools.com loads the SAML 1.1 metadata iya-sts publishes for this relying party. That document names both SAML 2.0 and SAML 1.1, so the debugger leaves its version alone and Alice sets it to 1.1.
* **Key takeaway:** A SAML 1.1 relying party: its entity ID, its assertion consumer service, and, for a client that runs in the browser, a CORS origin. There is no request to sign.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its defaults.
  * **The application, made on camera** (Directory → Applications → New application):
    * Identifier `https://idptools.com/saml/sp`, name *idptools.com, SAML 1.1*, protocol families SAML 1.1.
    * `samlAssertionConsumerService`: `https://idptools.com/samlacs`.
    * `appCorsOrigin`: `https://idptools.com`.
  * **Off camera:** the bootstrap administrator's first sign-in (a new password and an authenticator app), then Alice made with a password by `POST /admin-api/users/create`; at her first sign-in she chose a new password and enrolled an authenticator app. Her TOTP codes in the video come from `oathtool` holding that app's secret.
* **Narration and production:** [how video 10 was made](oidc-saml-flow-demos-production.md#video-10), every line of its narration.
* **Documentation:**
  * [saml11](saml11.md)
  * [configure-saml](configure-saml.md)
  * [idptools.com](https://idptools.com)

---

## How these videos were made

The tools are listed under [Tools used](#tools-used). [How these videos were made](oidc-saml-flow-demos-production.md) has the details, the pronunciations, and every line of each video's narration.
