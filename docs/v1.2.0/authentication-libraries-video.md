---
title: "Video: the authentication libraries, with the Node.js demos"
---

# Video: the authentication libraries

A narrated tour of the [Iya authentication libraries](authentication-libraries.md),
recorded against an iya-sts running in **product mode**. It covers the
languages and platforms they come in, the protocols they speak and what each
one can do, then uses the six Node.js demonstration applications as the
examples.

What the video shows:

* **What the libraries are**: the relying party's side of OpenID Connect,
  GNAP, SAML 2.0 and WS-Federation, in seven server-side languages, plus two
  in-browser clients and native clients for macOS and Android.
* **Where they are published**: the [Authentication libraries](authentication-libraries.md)
  page, language by language.
* **What each protocol's library does**, and what every library shares:
  a CAEP and RISC receiver, the embedded policy enforcement point
  (`iya-pep`), trust in iya-sts's own certificate chain, and the post-quantum
  signatures iya-sts publishes.
* **The Node.js demos**, each in its own container, with Alice signing in to
  each in turn:
  * `oidc-caep-risc-nodejs`: a confidential client with PKCE, PAR and DPoP,
    its verified ID Token, and its Shared Signals stream
  * `wsfed-caep-nodejs`: WS-Federation sign-in
  * `gnap-caep-risc-nodejs`: GNAP with a key proved by mutual TLS
  * `saml2-sp-nodejs`: single sign-on with an encrypted assertion, and its
    embedded policy enforcement point
  * `oidc-caep-client` and `gnap-caep-js`: the two in-browser clients
* **Continuous access evaluation**: an administrator ends Alice's sign-on
  session at iya-sts, and CAEP `session-revoked` signs her out of the SAML
  demo and reaches the browser OpenID Connect client within seconds.

* TOC
{:toc}

## The video

* **Video:** [authentication-libraries.mp4](videos/authentication-libraries.mp4) (6 min 12 s)

  <video controls preload="metadata" width="100%" src="videos/authentication-libraries.mp4"></video>

## Tools used

The tools this video was made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Applications recorded | The six Node.js demonstration applications of the authentication libraries, each in a Docker container of its own |
| Browser control and screen capture | Google Chrome (headless for the documentation page, a visible window for Alice, because product mode refuses a headless browser's sign-in on risk), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## The setup

**Each demo was registered by its own repository's install script.** The
instance is a fresh product-mode service with its default realm and one
person, Alice, who signs in with a password and an authenticator code. Each
library repository's install script registered its demo application at
that instance, with the demo's keys, redirect addresses and Shared Signals
stream. No application was registered by hand.

**The libraries are the 14 December 2026 releases.** Making the video found
problems in them, which have since been fixed in the libraries and in
iya-sts. One setting was relaxed
for this recording: `transactions.enforce` was `warn` rather than `on`,
because the install scripts then did not send `Iya-Transaction-ID`. They do
now.

**The session is ended off camera.** In shot 19 the administrator's call to
`/admin-api` that ends Alice's session is made by the recording script, not
shown in a console.

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | The iya STS authentication libraries | The iya STS authentication libraries: the languages and platforms they come in, the protocols they speak, what they can do, and the Node.js demos as examples. |
| 2 | Slide | The relying party's side of the protocols iya STS implements | These libraries are the application's side of the protocols iya STS implements, packaged, so an application signs people in without writing the protocol itself, and is told when it should sign them out. |
| 3 | Slide | Seven server-side languages, two browser clients, macOS and Android | There are four server-side libraries, one per protocol: OpenID Connect, GNAP, SAML 2.0 and WS-Federation. Each exists in seven languages. Two more run in the browser, and two are native: Swift for macOS, and Kotlin for Android. That is thirty-two libraries, on each language's own registry. |
| 4 | iya-sts documentation — Authentication libraries | rcbj.github.io/iya-sts › Authentication libraries: every library, its registry and its documentation | Every library is listed on the iya STS documentation site, with the registry it is published on, its repository and its documentation. Node, Python, Java, Rust, Go, C sharp, and C and C plus plus; then Swift and Android. |
| 5 | Slide | What each protocol's library does | What they do, by protocol. OpenID Connect: the code flow with PKCE, PAR, DPoP, issuer identification, three kinds of client authentication, encrypted ID tokens, and a token cache that refreshes. GNAP: three kinds of key proof, redirect and push interaction, key-bound tokens. SAML: signed requests and three response bindings, validated strictly, encrypted assertions. WS-Federation: sign-in, sign-out and clean-up. |
| 6 | Slide | What every library shares: Shared Signals, iya-pep, strict TLS, post-quantum | And what they all share. A CAEP and RISC receiver that ends sessions. The embedded policy enforcement point. Trust in iya STS's own certificate chain. And the post-quantum signatures iya STS publishes: ML-DSA, SLH-DSA and the composites, with ML-KEM decryption. |
| 7 | Slide | The examples: the six Node.js demos, each in its own container | The examples are the six Node.js demos. Each is a small application in its own container, registered at this iya STS by the repository's install script. Alice signs in to each in turn. |
| 8 | Alice's browser — oidc-caep-risc-nodejs demo (localhost:18801) | Server-side OpenID Connect: a confidential client — Authorization Code with PKCE, PAR and DPoP | First, the server-side OpenID Connect library, in a traditional web application. It is a confidential client: Authorization Code with PKCE, a pushed authorization request, and DPoP-bound tokens. Alice signs in at iya STS, with her password and an authenticator code. |
| 9 | Alice's browser — oidc-caep-risc-nodejs demo (localhost:18801) | Identity: the ID token's claims, checked by the library; the tokens stay on the server | The application shows who signed in, from the verified ID token: the subject, the issuer, and a multi-factor sign-in. The access and refresh tokens stay in the server's per-session cache, which refreshes them. |
| 10 | Alice's browser — oidc-caep-risc-nodejs demo (localhost:18801) | CAEP & RISC events: one Shared Signals poll stream (RFC 8936), and a verification event on request | Every server-side library is also a Shared Signals receiver. It opens one poll stream at iya STS, for ten CAEP and RISC events, and ends the session on the ones that mean it. Request a verification event, and it arrives. |
| 11 | Alice's browser — wsfed-caep-nodejs demo (localhost:18804) | WS-Federation relying party: wsignin1.0, a SAML 2.0 assertion in a WS-Trust response | WS-Federation's passive requestor profile: sign-in, sign-out and clean-up. The token is a SAML 2.0 assertion in a WS-Trust response, its signature verified, and the claims follow. |
| 12 | Alice's browser — gnap-caep-risc-nodejs demo (localhost:18802) | Server-side GNAP (RFC 9635): a registered key proved by mutual TLS; key-bound tokens | GNAP, RFC ninety-six thirty-five. The client's key is registered, and here it is proved by mutual TLS; HTTP message signatures and detached JWS are the other two. Alice approves the grant, and the token is bound to that key. |
| 13 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | SAML 2.0 service provider: signed AuthnRequests; the response by POST, Redirect or Artifact | Next, the SAML 2.0 service provider. It signs its authentication request, and takes the response by POST, Redirect, or Artifact. Alice is already signed in at iya STS, so this is single sign-on. |
| 14 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | The assertion arrived encrypted, was decrypted with the SP's key, and its signature verified | The assertion arrived encrypted to the service provider's key. The library decrypted it, verified the signature, and checked it strictly. The attributes follow. |
| 15 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | The embedded PEP (iya-pep): this application's own policy, decided in process | Each server-side library can carry iya-pep, the embedded policy enforcement point. It pulls this application's own policy from iya STS and decides in process. Order forty-two: permitted. Attribute-protected needs a directory attribute that is not in the assertion; the PEP asks iya STS's policy information point for it. |
| 16 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | Policy enforcement: decisions, the cached policy, the PEP's registration and heartbeat | The policy enforcement tab shows the decisions, the cached policy and when it is pulled again, and the PEP's registration with iya STS. A changed policy reaches it as an event. |
| 17 | Alice's browser — oidc-caep-client demo (localhost:18805) | In-browser OpenID Connect public client: PKCE, PAR and DPoP with a key held in the tab | The two browser clients run entirely in the page. The OpenID Connect public client: no secret; PKCE, PAR, and DPoP with a key held in this tab, issuer identification, and its tokens cached and refreshed in session storage. |
| 18 | Alice's browser — gnap-caep-js demo (localhost:18806) | In-browser GNAP client: each browser is a client instance with a key of its own | And the browser GNAP client: each browser is a client instance, with its own key, generated in the page. Alice approves the grant; the tokens are bound to that key, and rotated. |
| 19 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | An administrator ends Alice's sign-on session at iya STS … | Now, continuous access evaluation. Back at the SAML application, on its events tab, an administrator ends Alice's session at iya STS. |
| 20 | Alice's browser — saml2-sp-nodejs demo (localhost:18803) | … CAEP session-revoked arrives on the stream within seconds, and the library ends the session | Within seconds, CAEP session revoked arrives on the stream, and the library ends the session. Alice is signed out of this application. |
| 21 | Alice's browser — oidc-caep-client demo (localhost:18805) | The browser client hears it too: session-revoked on its own stream, its tokens dropped | And the browser OpenID Connect client, on its own stream, is told too. It drops the tokens it held for that session. |
| 22 | Slide | Getting started | To start: install the package for your language, run the repository's install script against your iya STS, and bring the demo up. The documentation page lists every package and links each library's guide. |
| 23 | Closing card | Four protocols, seven languages, the browser, macOS and Android — with Shared Signals and policy in every one | Four protocols, seven server languages, two browser clients, macOS and Android, and in each one the same checks, Shared Signals, and the embedded policy enforcement point. |

## Related

* [Authentication libraries](authentication-libraries.md): every library, its registry and its documentation
* [OpenID Connect and CAEP clients](client-libraries.md)
* [Shared Signals](shared-signals.md)
* [Video: post-quantum and hybrid cryptography in iya-sts](pqc-hybrid-overview-video.md)
