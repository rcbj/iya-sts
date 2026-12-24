---
title: "OpenID Connect and SAML, with idptools.com: how the videos were made"
---

# OpenID Connect and SAML, with idptools.com: how the videos were made

This page goes with [OpenID Connect and SAML, with idptools.com: demonstration videos](oidc-saml-flow-demos.md). It says how the ten videos were recorded and narrated, and gives every line of each video's narration with the caption shown under it.

## The tools

* **The service:** a fresh iya-sts 1.2.0 container per video, in product mode. Nothing is staged in the service: every page is what it draws.
* **The client:** the hosted [idptools.com](https://idptools.com), unmodified. Chrome was started trusting each container's certificate by its public key (`--ignore-certificate-errors-spki-list`), so idptools.com could call `https://localhost`.
* **The browsers:** Google Chrome, driven from Node.js scripts over the Chrome DevTools Protocol. The administrator's console is a headless Chrome; Alice's is a visible window. Both are recorded with `Page.startScreencast`, frame by frame, with a drawn pointer the viewer can follow.
* **Alice's phone (video 7):** the Android emulator (a Pixel image, Android API 37 with Google APIs) running its own Chrome, which trusts the instance through the iya-sts Root CA installed as a user CA. Taps are real touches (`adb shell input`, with Android's touch indicator on) and typing goes through the on-screen keyboard; DevTools is used only to find where each element is. The screen is recorded with Android's `screenrecord`.
* **Alice's second factor:** an authenticator app enrolled off camera at her first sign-in; each code typed in a video was generated at that moment by `oathtool --totp` from the same secret.
* **Setup off camera:** the bootstrap administrator's first sign-in, and Alice made through `POST /admin-api/users/create`. Everything each video configures, it configures on camera in the console.
* **The scripts:** written and run by Claude Code, Anthropic's coding agent.
* **Composition and encoding:** Pillow draws each 1280×1040 frame (a band naming whose screen it is, the recording, a caption band) and the cards; FFmpeg encodes H.264 and AAC at 30 frames a second with `+faststart`.

## The voice

* **Narrator:** [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0, run locally through `kokoro-onnx`, voice `af_heart` (American English) at speed 1.0. No narration was sent to an online service.
* **Pauses:** half a second between sentences, and half a second of silence before the first word of every video. No sentence is a single word: one alone between two pauses sounds cut off.
* **Pronunciation:** "OpenID" is spoken "Open I D", the `openid` scope included, and "idptools.com" is spoken "I D P Tools dot com". The captions keep the real spelling.

## Licences

Every tool here permits commercial use, and none of them places a licence on what it produced: the videos, their frames and their narration. idptools.com is used as any visitor uses it.

| Tool | Licence |
|---|---|
| Kokoro-82M v1.0, the model and its voices, `af_heart` among them | Apache-2.0 |
| `kokoro-onnx` | MIT |
| ONNX Runtime | MIT |
| `phonemizer` and eSpeak NG, which turn the text into phonemes for Kokoro | GPL-3.0 or later. Running them places no terms on the audio; the GPL would matter only if they were redistributed. |
| Node.js, and Chromium's DevTools Protocol | MIT; BSD-3-Clause |
| Google Chrome, on the desktop and on the emulated phone | Google's terms of service, which allow recording what it displays |
| The Android Emulator, `adb` and the Android system image (video 7) | the Android Software Development Kit License; Apache-2.0 for the platform tools |
| `oathtool` (OATH Toolkit), for Alice's codes | GPL-3.0 or later; it is run, not redistributed |
| Pillow | MIT-CMU |
| The DejaVu fonts in the bands and cards | Bitstream Vera licence, free for any use, in images included |
| FFmpeg, as built by Ubuntu with x264 | GPL-2.0 or later. It places no terms on the video it encodes. |

The videos are H.264. The AVC patent pool has charged no royalty for internet video that is free to the people watching it, and these videos are.

## The editing rules

* **Each shot is timed to its narration,** at least its words plus 0.8 seconds.
* **Waiting is cut, cleanly:** a stretch where nothing on screen changes is shortened to 0.8 seconds.
* **No failed attempt is shown.** A take that went wrong was recorded again.
* **Every grant and response type a flow uses is ticked,** and the narration says what an empty list would have allowed instead.

## Video 1: Authorization code with PKCE {#video-1}

* **Video:** [OIDC and SAML demo 1 of 10: authorization code with PKCE](https://www.youtube.com/watch?v=BVeKzj_QgxE)
* **Configuration:** [Configuration behind video 1](oidc-saml-flow-demos.md#1-authorization-code-with-pkce), on the videos page.
* **Narration:** 13 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 1 of 10 · Authorization code with PKCE | This is the authorization code flow with PKCE, the flow almost every OpenID Connect application should use. The client is idptools dot com, a debugger that runs entirely in the browser. The identity provider is iya STS, in product mode. First the smallest registration that works, then a person signs in. |
| 2 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 3 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings make it work. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls the token endpoint from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. This is a public client, and PKCE protects the code instead. |
| 4 | Administrator — admin console | Grant types: authorization_code, refresh_token. Response type: code | The grant types are ticked: authorization code, and refresh token. Left empty, product mode would allow exactly these two by default, and no other grant. The response type is code. Left empty, it would default to code alone. Once a list is declared, the client is held to exactly what it names. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 6 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 7 | Alice — idptools.com, the client | Code flow, client ID, scopes, PKCE on; Authorize sends Alice to iya-sts | The authorization code flow, the client ID, and the scopes. PKCE is on, and the redirect URI is the one just registered. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 8 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 10 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 11 | Alice — idptools.com, the client | Back at the client with an authorization code | Back at idptools dot com, with an authorization code. |
| 12 | Alice — idptools.com, the client | The code and the PKCE verifier exchanged for tokens | The debugger exchanges the code at the token endpoint, sending the PKCE code verifier instead of a secret. Back come an access token and an ID token for Alice. |
| 13 | Closing card | A public client with PKCE: a redirect URI, a CORS origin, and its scopes | A public client with PKCE needs three settings: a redirect URI, a CORS origin when the client runs in a browser, and the scopes it may ask for. |

## Video 2: Implicit flow, ID token only {#video-2}

* **Video:** [OIDC and SAML demo 2 of 10: implicit flow, ID token only](https://www.youtube.com/watch?v=28Gzmt38qFw)
* **Configuration:** [Configuration behind video 2](oidc-saml-flow-demos.md#2-implicit-flow-id-token-only), on the videos page.
* **Narration:** 12 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 2 of 10 · Implicit flow, ID token only | This is the implicit flow with an ID token only. The ID token comes straight back from the authorization endpoint, in the URL fragment. No access token is issued, and the token endpoint is never called. The client is idptools dot com, and the identity provider is iya STS, in product mode. |
| 2 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 3 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings come first. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. Nothing is ever exchanged at the token endpoint, so there is nothing for a secret to protect. |
| 4 | Administrator — admin console | Grant type: implicit. Response type: id_token | The grant type is implicit, the one RFC 7591 pairs with this response type. Left empty, product mode would allow only the authorization code and refresh token grants. The response type is ID token, and it must be ticked. Left empty, the response types would default to code alone. iya STS checks response types at the authorization endpoint, and grant types at the token endpoint. This flow never calls the token endpoint, so here the response type is what decides. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 6 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 7 | Alice — idptools.com, the client | Implicit flow, ID token only; Authorize sends Alice to iya-sts | The implicit flow with an ID token, the client ID, and the scopes. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 8 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 10 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 11 | Alice — idptools.com, the client | The ID token, straight from the authorization endpoint | Back at idptools dot com, the ID token arrived in the URL fragment, signed by iya STS. There is no code to exchange, and no access token. |
| 12 | Closing card | An ID-token-only client: the id_token response type, a redirect URI, a CORS origin, its scopes | An ID token only client needs the ID token response type declared, a redirect URI, a CORS origin when it runs in a browser, and the scopes it may ask for. |

## Video 3: Implicit flow, ID token and access token {#video-3}

* **Video:** [OIDC and SAML demo 3 of 10: implicit flow, ID token and access token](https://www.youtube.com/watch?v=tZonecEoqzE)
* **Configuration:** [Configuration behind video 3](oidc-saml-flow-demos.md#3-implicit-flow-id-token-and-access-token), on the videos page.
* **Narration:** 14 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 3 of 10 · Implicit flow, ID token and access token | This is the implicit flow that returns both an ID token and an access token from the authorization endpoint. It is the oldest browser flow, and the one the OAuth security advice now tells clients not to use. Product mode refuses it, so this video shows the two settings that let it through. The client is idptools dot com, and the identity provider is iya STS. |
| 2 | Administrator — admin console | OAuth 2.0 / OIDC → Global settings: allow implicit token responses | First, the realm. On the OAuth page, under Global settings, allow implicit token responses is set to true, and the page is saved. RFC 9700, the OAuth security best current practice, says not to send an access token from the authorization endpoint, so product mode refuses it. This setting waives that rule for the realm, and then only for applications allowed it one by one. |
| 3 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 4 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings come first. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. The tokens come from the authorization endpoint, and nothing is exchanged. |
| 5 | Administrator — admin console | Grant type: implicit. Response type: id_token token | The grant type is implicit, the one RFC 7591 pairs with this response type. Left empty, product mode would allow only the authorization code and refresh token grants. The response type is ID token token, and it must be ticked. Left empty, the response types would default to code alone. iya STS checks response types at the authorization endpoint, and grant types at the token endpoint. |
| 6 | Administrator — admin console | Advanced view: allowed token response types, id_token token | One more setting, in the advanced view: allowed token response types, with id token token ticked. Without it, the realm's waiver does not reach this application. |
| 7 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 8 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 9 | Alice — idptools.com, the client | Implicit flow, ID token and access token; Authorize sends Alice to iya-sts | The implicit flow with an ID token and an access token, the client ID, and the scopes. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 10 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 11 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 12 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 13 | Alice — idptools.com, the client | An access token and an ID token, both in the URL fragment | Back at idptools dot com, an access token and an ID token, both in the URL fragment. That is exactly what RFC 9700 warns about, which is why it takes two deliberate settings. |
| 14 | Closing card | An access token from the authorization endpoint takes a realm waiver and a per-application allowance | An access token from the authorization endpoint takes a waiver on the realm, and an allowance on the application. Without both, product mode refuses it. |

## Video 4: Hybrid flow, code and ID token {#video-4}

* **Video:** [OIDC and SAML demo 4 of 10: hybrid flow, code and ID token](https://www.youtube.com/watch?v=vIUvJgdEhaU)
* **Configuration:** [Configuration behind video 4](oidc-saml-flow-demos.md#4-hybrid-flow-code-and-id-token), on the videos page.
* **Narration:** 13 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 4 of 10 · Hybrid flow, code and ID token | This is the hybrid flow with code and ID token. The authorization endpoint returns an ID token and an authorization code together. The client learns who signed in at once, and exchanges the code for its access token. The client is idptools dot com, and the identity provider is iya STS, in product mode. |
| 2 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 3 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings come first. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. This is a public client, and PKCE protects the code instead. |
| 4 | Administrator — admin console | Grant types: authorization_code, implicit, refresh_token. Response type: code id_token | Grant types: authorization code, implicit, and refresh token. Authorization code and implicit are the pair RFC 7591 gives this response type, and refresh token lets the client renew. Left empty, product mode would allow only the authorization code and refresh token grants. The response type is code id token, and it must be ticked. Left empty, the response types would default to code alone. iya STS checks response types at the authorization endpoint, and grant types at the token endpoint. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 6 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 7 | Alice — idptools.com, the client | Hybrid flow, code id_token; Authorize sends Alice to iya-sts | The hybrid flow, code id token, the client ID, and the scopes. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 8 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 10 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 11 | Alice — idptools.com, the client | Back at the client: an ID token and a code | Back at idptools dot com, with two things in the URL fragment: an ID token, which tells the client who signed in straight away, and an authorization code. |
| 12 | Alice — idptools.com, the client | The code and the PKCE verifier exchanged for tokens | Then the debugger's Get Token button exchanges the code at the token endpoint, with the PKCE code verifier instead of a secret. Back come an access token, a refresh token, and an ID token. |
| 13 | Closing card | Code and ID token: the hybrid response type declared, with the code grant's pair, a redirect URI, a CORS origin, its scopes. | The hybrid flow needs its response type declared, with the grant types RFC 7591 pairs with it, a redirect URI, a CORS origin, and its scopes. |

## Video 5: Hybrid flow, code and access token {#video-5}

* **Video:** [OIDC and SAML demo 5 of 10: hybrid flow, code and access token](https://www.youtube.com/watch?v=8sSORMTcTMM)
* **Configuration:** [Configuration behind video 5](oidc-saml-flow-demos.md#5-hybrid-flow-code-and-access-token), on the videos page.
* **Narration:** 15 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 5 of 10 · Hybrid flow, code and access token | This is the hybrid flow with code and access token. The authorization endpoint returns an access token at once, and an authorization code to exchange for more. Because an access token leaves the authorization endpoint, product mode refuses it unless the realm and the application both allow it. The client is idptools dot com, and the identity provider is iya STS. |
| 2 | Administrator — admin console | OAuth 2.0 / OIDC → Global settings: allow implicit token responses | First, the realm. On the OAuth page, under Global settings, allow implicit token responses is set to true, and the page is saved. RFC 9700, the OAuth security best current practice, says not to send an access token from the authorization endpoint, so product mode refuses it. This setting waives that rule for the realm, and then only for applications allowed it one by one. |
| 3 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 4 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings come first. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. This is a public client, and PKCE protects the code instead. |
| 5 | Administrator — admin console | Grant types: authorization_code, implicit, refresh_token. Response type: code token | Grant types: authorization code, implicit, and refresh token. Authorization code and implicit are the pair RFC 7591 gives this response type, and refresh token lets the client renew. Left empty, product mode would allow only the authorization code and refresh token grants. The response type is code token, and it must be ticked. Left empty, the response types would default to code alone. iya STS checks response types at the authorization endpoint, and grant types at the token endpoint. |
| 6 | Administrator — admin console | Advanced view: allowed token response types, code token | One more setting, in the advanced view: allowed token response types, with code token ticked. Without it, the realm's waiver does not reach this application. |
| 7 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 8 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 9 | Alice — idptools.com, the client | Hybrid flow, code token; Authorize sends Alice to iya-sts | The hybrid flow, code token, the client ID, and the scopes. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 10 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 11 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 12 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 13 | Alice — idptools.com, the client | Back at the client: a code and an access token | Back at idptools dot com, with an authorization code and an access token, both in the URL fragment. |
| 14 | Alice — idptools.com, the client | The code and the PKCE verifier exchanged for tokens | Then the debugger's Get Token button exchanges the code at the token endpoint, with the PKCE code verifier instead of a secret. Back come an access token, a refresh token, and an ID token. |
| 15 | Closing card | Code and access token: the hybrid response type, plus a realm waiver and a per-application allowance. | Any response type that carries an access token needs the realm's waiver and the application's allowance, on top of the hybrid flow's own settings. |

## Video 6: Hybrid flow, code, ID token and access token {#video-6}

* **Video:** [OIDC and SAML demo 6 of 10: hybrid flow, code, ID token and access token](https://www.youtube.com/watch?v=gyWPZ8u9omo)
* **Configuration:** [Configuration behind video 6](oidc-saml-flow-demos.md#6-hybrid-flow-code-id-token-and-access-token), on the videos page.
* **Narration:** 15 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 6 of 10 · Hybrid flow, code, ID token and access token | This is the hybrid flow that returns everything at once: an authorization code, an ID token, and an access token. The access token leaving the authorization endpoint is what product mode refuses by default, so this video shows both settings that allow it. The client is idptools dot com, and the identity provider is iya STS. |
| 2 | Administrator — admin console | OAuth 2.0 / OIDC → Global settings: allow implicit token responses | First, the realm. On the OAuth page, under Global settings, allow implicit token responses is set to true, and the page is saved. RFC 9700, the OAuth security best current practice, says not to send an access token from the authorization endpoint, so product mode refuses it. This setting waives that rule for the realm, and then only for applications allowed it one by one. |
| 3 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 4 | Administrator — admin console | Redirect URI, CORS origin, allowed scopes. No secret: a public client | Three settings come first. The redirect URI, idptools dot com slash callback. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no client secret. This is a public client, and PKCE protects the code instead. |
| 5 | Administrator — admin console | Grant types: authorization_code, implicit, refresh_token. Response type: code id_token token | Grant types: authorization code, implicit, and refresh token. Authorization code and implicit are the pair RFC 7591 gives this response type, and refresh token lets the client renew. Left empty, product mode would allow only the authorization code and refresh token grants. The response type is code id token token, and it must be ticked. Left empty, the response types would default to code alone. iya STS checks response types at the authorization endpoint, and grant types at the token endpoint. |
| 6 | Administrator — admin console | Advanced view: allowed token response types, code id_token token | One more setting, in the advanced view: allowed token response types, with code id token token ticked. Without it, the realm's waiver does not reach this application. |
| 7 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 8 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 9 | Alice — idptools.com, the client | Hybrid flow, code id_token token; Authorize sends Alice to iya-sts | The hybrid flow, code id token token, the client ID, and the scopes. The debugger's Authorize button then sends Alice's browser to the authorization endpoint of iya STS. |
| 10 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 11 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 12 | Alice — iya-sts sign-in | Consent, asked once per application | The first time, Alice is asked whether this application may have access. She allows it. |
| 13 | Alice — idptools.com, the client | Back at the client: a code, an access token and an ID token | Back at idptools dot com, with all three in the URL fragment: an authorization code, an access token, and an ID token. |
| 14 | Alice — idptools.com, the client | The code and the PKCE verifier exchanged for tokens | Then the debugger's Get Token button exchanges the code at the token endpoint, with the PKCE code verifier instead of a secret. Back come an access token, a refresh token, and an ID token. |
| 15 | Closing card | Code, ID token and access token: the hybrid response type, plus a realm waiver and a per-application allowance. | The response type with all three needs the realm's waiver and the application's allowance, on top of the hybrid flow's own settings. |

## Video 7: Device authorization {#video-7}

* **Video:** [OIDC and SAML demo 7 of 10: device authorization](https://www.youtube.com/watch?v=JDm_e4K196w)
* **Configuration:** [Configuration behind video 7](oidc-saml-flow-demos.md#7-device-authorization), on the videos page.
* **Narration:** 14 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | OpenID Connect · 7 of 10 · Device authorization | This is the device authorization grant, for a device with no browser of its own, such as a television or a command-line tool. The device shows a short code, the person approves it in a browser somewhere else, and the device collects the tokens. idptools dot com plays the device, and the identity provider is iya STS, in product mode. |
| 2 | Administrator — admin console | OAuth 2.0 / OIDC → Global settings: device authorization on | First, the realm. On the OAuth page, under Global settings, device authorization is set to true, and the page is saved. It is off by default, and while it is off, iya STS publishes no device authorization endpoint. |
| 3 | Administrator — admin console | Applications → New application: an identifier, a name, OAuth 2.0 and OpenID Connect | In the admin console, a new application. Its identifier becomes the client ID. Tick OAuth 2.0 and OpenID Connect. |
| 4 | Administrator — admin console | CORS origin and allowed scopes. No redirect URI, no secret | Two settings come first. The CORS origin, because this client calls iya STS from the browser. And the scopes it may ask for: openid, profile and email. In product mode, a client is issued only the scopes it declared. There is no redirect URI, because nothing is ever sent back to the device, and no secret: this is a public client. |
| 5 | Administrator — admin console | Grant types: device_code and refresh_token. Response types: none | The grant types are the device code grant, and refresh token. Left empty, product mode would allow only the authorization code and refresh token grants. The device code grant is not among them, so it must be ticked. There are no response types, because the device never visits the authorization endpoint. |
| 6 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 7 | Alice — idptools.com, the client | idptools.com reads iya-sts's discovery document | Now Alice's browser, on idptools dot com. The debugger reads the discovery document of iya STS, and fills in every endpoint. |
| 8 | Alice — idptools.com, the client | Device authorization; Authorize asks iya-sts for a user code | The device authorization grant, the client ID, and the scopes. Here the debugger's Authorize button does not leave the page. It asks the device authorization endpoint of iya STS for a code. |
| 9 | Alice — idptools.com, the client | The user code and the verification address | Back comes a short user code, and the address where a person enters it. A television would show these on the screen. |
| 10 | Alice's phone — Android, Chrome | On her phone: the verification page, then Alice's password | Alice opens that address on her phone, and iya STS asks for her username and password. |
| 11 | Alice's phone — Android, Chrome | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 12 | Alice's phone — Android, Chrome | Is this your device? Alice approves the code she was shown | iya STS shows the code, and asks Alice whether this is her device. She approves it, because she started this sign-in herself. |
| 13 | Alice — idptools.com, the client | The device collects its tokens | Back on the device, the debugger's Get Token button sends the device code to the token endpoint. Now that Alice has approved it, back come an access token, a refresh token, and an ID token. |
| 14 | Closing card | A device client: the realm's device setting, the device code grant, a CORS origin, its scopes | A device client needs device authorization turned on for the realm, the device code grant declared, a CORS origin when it runs in a browser, and its scopes. |

## Video 8: SAML 2.0, HTTP-Redirect to HTTP-POST {#video-8}

* **Video:** [OIDC and SAML demo 8 of 10: SAML 2.0, HTTP-Redirect to HTTP-POST](https://www.youtube.com/watch?v=1daxaaNW674)
* **Configuration:** [Configuration behind video 8](oidc-saml-flow-demos.md#8-saml-20-http-redirect-to-http-post), on the videos page.
* **Narration:** 12 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | SAML · 8 of 10 · SAML 2.0, HTTP-Redirect to HTTP-POST | This is SAML 2.0 web browser single sign-on, with the request sent over the HTTP Redirect binding and the response posted back over HTTP POST. The service provider is idptools dot com, and the identity provider is iya STS, in product mode. The artifact binding is left out, because it needs a server of its own, and idptools dot com runs only in the browser. |
| 2 | Service provider — idptools.com | The service provider's entity ID, its ACS, and a new signing key | First, on idptools dot com, the service provider. Its entity ID and its assertion consumer service are fixed by the site. The debugger's Generate Keys button makes the key pair it signs its requests with. Product mode accepts only a signed request, so iya STS needs this certificate. |
| 3 | Administrator — admin console | Applications → New application: the entity ID as the identifier, SAML 2.0 | In the admin console, a new application. Its identifier is the service provider's entity ID, https colon slash slash idptools dot com slash saml slash s p. Tick SAML 2.0. |
| 4 | Administrator — admin console | The ACS, the CORS origin, and the request-signing certificate | Three settings. The assertion consumer service, idptools dot com slash saml a c s, the only address iya STS will post a response to. The CORS origin, idptools dot com, because the debugger runs in the browser, and reads the identity provider's metadata from there. And the signing certificate, pasted from the debugger. A request signed with any other key is refused. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 6 | Alice — idptools.com, the client | idptools.com loads iya-sts's SAML 2.0 metadata | Back on idptools dot com, in Alice's browser. The debugger loads the SAML metadata of iya STS, which names its entity ID, its single sign-on addresses, and its signing certificate. The CORS origin just registered is what lets the page read it. |
| 7 | Alice — idptools.com, the client | AuthnRequest over HTTP-Redirect; the response over HTTP-POST; Call IdP | The request binding is HTTP Redirect, so the signed authentication request travels in the URL, and the response binding is HTTP POST. The debugger's Call I D P button sends it. |
| 8 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 10 | Alice — iya-sts sign-in | Consent, asked once per service provider | The first time, Alice is asked whether this service provider may sign her in. She allows it. |
| 11 | Alice — idptools.com, the client | The signed SAML response, posted to the assertion consumer service | iya STS posts the signed SAML response back to the assertion consumer service of idptools dot com. The debugger shows the response, the assertion, and its attributes, with Alice as the subject. |
| 12 | Closing card | A SAML 2.0 service provider: its entity ID, its ACS, its request-signing certificate, and a CORS origin | A SAML 2.0 service provider needs its entity ID as the identifier, its assertion consumer service, and the certificate that signs its requests. A client that runs in the browser, like idptools dot com, also needs its CORS origin, to read the metadata. |

## Video 9: SAML 2.0, HTTP-POST to HTTP-POST {#video-9}

* **Video:** [OIDC and SAML demo 9 of 10: SAML 2.0, HTTP-POST to HTTP-POST](https://www.youtube.com/watch?v=aRuPjNjzZtI)
* **Configuration:** [Configuration behind video 9](oidc-saml-flow-demos.md#9-saml-20-http-post-to-http-post), on the videos page.
* **Narration:** 12 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | SAML · 9 of 10 · SAML 2.0, HTTP-POST to HTTP-POST | This is SAML 2.0 web browser single sign-on, with both the request and the response sent over the HTTP POST binding. The service provider is idptools dot com, and the identity provider is iya STS, in product mode. The artifact binding is left out, because it needs a server of its own, and idptools dot com runs only in the browser. |
| 2 | Service provider — idptools.com | The service provider's entity ID, its ACS, and a new signing key | First, on idptools dot com, the service provider. Its entity ID and its assertion consumer service are fixed by the site. The debugger's Generate Keys button makes the key pair it signs its requests with. Product mode accepts only a signed request, so iya STS needs this certificate. |
| 3 | Administrator — admin console | Applications → New application: the entity ID as the identifier, SAML 2.0 | In the admin console, a new application. Its identifier is the service provider's entity ID, https colon slash slash idptools dot com slash saml slash s p. Tick SAML 2.0. |
| 4 | Administrator — admin console | The ACS, the CORS origin, and the request-signing certificate | Three settings. The assertion consumer service, idptools dot com slash saml a c s, the only address iya STS will post a response to. The CORS origin, idptools dot com, because the debugger runs in the browser, and reads the identity provider's metadata from there. And the signing certificate, pasted from the debugger. A request signed with any other key is refused. |
| 5 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 6 | Alice — idptools.com, the client | idptools.com loads iya-sts's SAML 2.0 metadata | Back on idptools dot com, in Alice's browser. The debugger loads the SAML metadata of iya STS, which names its entity ID, its single sign-on addresses, and its signing certificate. The CORS origin just registered is what lets the page read it. |
| 7 | Alice — idptools.com, the client | AuthnRequest over HTTP-POST; the response over HTTP-POST; Call IdP | The request binding is HTTP POST, so the signed authentication request travels in a form the browser posts, with the signature inside the XML, and the response binding is HTTP POST too. The debugger's Call I D P button sends it. |
| 8 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 10 | Alice — iya-sts sign-in | Consent, asked once per service provider | The first time, Alice is asked whether this service provider may sign her in. She allows it. |
| 11 | Alice — idptools.com, the client | The signed SAML response, posted to the assertion consumer service | iya STS posts the signed SAML response back to the assertion consumer service of idptools dot com. The debugger shows the response, the assertion, and its attributes, with Alice as the subject. |
| 12 | Closing card | A SAML 2.0 service provider: its entity ID, its ACS, its request-signing certificate, and a CORS origin | A SAML 2.0 service provider needs its entity ID as the identifier, its assertion consumer service, and the certificate that signs its requests. A client that runs in the browser, like idptools dot com, also needs its CORS origin, to read the metadata. |

## Video 10: SAML 1.1, Browser/POST profile {#video-10}

* **Video:** [OIDC and SAML demo 10 of 10: SAML 1.1 Browser/POST profile](https://www.youtube.com/watch?v=AERc2qXNcHg)
* **Configuration:** [Configuration behind video 10](oidc-saml-flow-demos.md#10-saml-11-browserpost-profile), on the videos page.
* **Narration:** 10 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | SAML · 10 of 10 · SAML 1.1, Browser/POST profile | This is SAML 1.1, with the Browser POST profile. It is older than SAML 2.0, and still found in long-lived enterprise systems. The relying party is idptools dot com, and the identity provider is iya STS, in product mode. The artifact profile is left out, because it needs a server of its own. |
| 2 | Administrator — admin console | Applications → New application: the entity ID as the identifier, SAML 1.1 | In the admin console, a new application. Its identifier is the service provider's entity ID, https colon slash slash idptools dot com slash saml slash s p. Tick SAML 1.1. |
| 3 | Administrator — admin console | The ACS and the CORS origin. No certificate: SAML 1.1 has no request to sign | Two settings more. The assertion consumer service, idptools dot com slash saml a c s, the only address iya STS will post a response to. And the CORS origin, idptools dot com, so the debugger can read the metadata from the browser. No certificate is needed. In SAML 1.1, the relying party sends no request to sign, only its name, and where to send the answer. |
| 4 | Administrator — admin console | The application, created | Create the application, and the console shows its new entry, registered by an administrator. |
| 5 | Alice — idptools.com, the client | idptools.com loads this relying party's SAML 1.1 metadata; version 1.1; Call IdP | On idptools dot com in Alice's browser. The debugger loads the SAML 1.1 metadata iya STS publishes for this relying party. That metadata names both SAML 2.0 and 1.1, so the protocol version is set to 1.1 by hand. Then the debugger's Call I D P button sends Alice to the single sign-on address, carrying the relying party's name and its consumer address. |
| 6 | Alice — iya-sts sign-in | Alice's username and password | iya STS asks for Alice's username and password. |
| 7 | Alice — iya-sts sign-in | A TOTP code: product mode requires a second factor | Product mode requires a second factor of everybody. Alice's is a time-based one-time password. In these demos the code comes from oath tool, a command-line generator holding the same secret an authenticator app would. |
| 8 | Alice — iya-sts sign-in | Consent, asked once per service provider | The first time, Alice is asked whether this service provider may sign her in. She allows it. |
| 9 | Alice — idptools.com, the client | The SAML 1.1 response, posted to the assertion consumer service | iya STS posts a signed SAML 1.1 response back to the assertion consumer service of idptools dot com. The debugger shows the response, the assertion, and its attributes, with Alice as the subject. |
| 10 | Closing card | A SAML 1.1 relying party: its entity ID, its ACS, and a CORS origin | A SAML 1.1 relying party needs its entity ID as the identifier, and its assertion consumer service. A client that runs in the browser also needs its CORS origin. There is no request to sign, so no certificate. |
