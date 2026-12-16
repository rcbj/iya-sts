---
title: "WS-Federation with idptools.com: the passive requestor profile, in one video"
---

# WS-Federation with idptools.com: the passive requestor profile

A narrated video. iya-sts is the WS-Federation identity provider and [idptools.com](https://idptools.com) is the relying party: a debugger that runs entirely in the browser. iya-sts runs in product mode with its defaults; the only configuration is one application, made on camera.

* TOC
{:toc}

## The video

* **Video:** [ws-federation-passive-requestor.mp4](videos/ws-federation-passive-requestor.mp4) (4 min 30 s)

  <video controls preload="metadata" width="100%" src="videos/ws-federation-passive-requestor.mp4"></video>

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

## The one application

| Field | Value | Why |
|---|---|---|
| Identifier | `urn:idptools:wsfed` | the relying party's realm, the value it sends as `wtrealm`; the create copies it into `wsfedRealm` |
| Protocols | WS-Federation | |
| `wsfedReplyUrl` | `https://idptools.com/wsfed` | in product mode the only address iya-sts posts a token to for this realm |
| `appCorsOrigin` | `https://idptools.com` | the debugger reads the federation metadata from the browser |

Nothing else is configured: the token type, the signing certificate, the two-factor step-up, single sign-on and sign-out are all defaults. The same application through the management API:

```bash
curl -s -X POST "$STS/admin-api/applications/create" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{
    "identifier": "urn:idptools:wsfed", "name": "idptools.com, WS-Federation",
    "protocols": ["wsfed"],
    "fields": {
      "wsfedReplyUrl": ["https://idptools.com/wsfed"],
      "appCorsOrigin": ["https://idptools.com"]
    }}'
```

## What the relying party does, in order

| Step | What | Specification |
|---|---|---|
| 1 | **Load Metadata** from `/FederationMetadata/2007-06/FederationMetadata.xml`: the passive requestor endpoint, the sign-out endpoint, the token service and the signing certificate | WS-Federation 1.2 section 3 |
| 2 | `wsignin1.0` with `wtrealm`, `wreply`, `wctx` and `wct`, and `wauth` set to `http://schemas.microsoft.com/claims/multipleauthn` | WS-Federation 1.2 section 13.2.1 |
| 2 | The request is not signed: the passive profile defines no signature on a sign-in request, and iya-sts trusts the registered realm and its registered reply address | |
| 3 | Alice signs in with her password, then the one-time code `wauth` demanded (a step-up), then consents once | |
| 4 | The response posted to `wreply`: `wa`, `wctx` returned unchanged, and `wresult`, an RSTR carrying a **SAML 1.1** assertion (the default) | WS-Federation 1.2 section 13.2.2; SAML 1.1 |
| 4 | **Validate Signature** against the certificate from the metadata: valid | XML Signature |
| 5 | A second sign-in whose `wreq` holds an RST with TokenType `urn:oasis:names:tc:SAML:2.0:assertion`; Alice's session already has both factors, so there is no sign-in screen, and the token is a **SAML 2.0** assertion, again valid | WS-Federation 1.2 section 13.2.1 |
| 6 | **Sign Out**: `wsignout1.0` ends Alice's session, shared by every protocol, and iya-sts calls the relying party's clean-up address | WS-Federation 1.2 section 13.2.4 |

[Configuring WS-Federation](configure-ws-federation.md) covers every setting the video leaves at its default, and [WS-Federation](ws-federation.md) the behaviour.

## How it was made

Recorded against iya-sts 1.2.0 in product mode on a fresh container, the way the [OpenID Connect and SAML videos](oidc-saml-flow-demos.md) were; the tools are listed under [Tools used](#tools-used).

## Narration

19 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | WS-Federation · the passive requestor profile | This is WS-Federation, the passive requestor profile. The identity provider is iya STS, in product mode, with its defaults. The relying party is idptools dot com, a debugger that runs entirely in the browser. |
| 2 | Administrator — admin console | Applications → New application: WS-Federation | In the admin console of iya STS, a new application for the relying party. Its identifier is its realm, urn idptools W S fed, the value the relying party will send as W T realm. Tick WS-Federation. |
| 3 | Administrator — admin console | The reply address, and the CORS origin | Two settings. The reply address, idptools dot com slash W S fed: in product mode, the only address iya STS will post a token to for this realm. And the CORS origin, idptools dot com, so the debugger can read the metadata from the browser. |
| 4 | Administrator — admin console | The relying party, created | Create the application. Nothing else is configured. |
| 5 | Alice — idptools.com, the relying party | Load Metadata: iya-sts's signed federation metadata | Now Alice's browser, on idptools dot com, which plays the relying party. It loads iya STS's federation metadata, from the path A D F S uses. The metadata names the passive requestor endpoint, the sign-out endpoint, the token service, and the certificate that signs every token. |
| 6 | Alice — idptools.com, the relying party | wtrealm, wreply, wctx and wct; wauth asks for two factors | The sign-in request. The realm is the relying party just registered, and the reply address is the one registered with it. The context is any value the relying party wants back, and the current time goes along with it. The authentication type, multiple authn, demands two factors, so a password alone will not do. |
| 7 | Alice — idptools.com, the relying party | No signature on the request: the passive profile does not use one | The debugger can sign the request, but the passive requestor profile defines no signature on a sign-in request, and iya STS checks none: it trusts the realm because it is registered, and the reply address because it is registered with it. So signing is off, and this is the request. |
| 8 | Alice — iya-sts sign-in | iya-sts: Alice's username and password | Call I d P sends the browser to iya STS, which asks for Alice's username and password. |
| 9 | Alice — iya-sts sign-in | The second factor wauth asked for: a one-time code | Because the relying party demanded two factors, she enters the one-time code from her authenticator app. |
| 10 | Alice — iya-sts sign-in | Consent: may this relying party know who she is? | The first time, iya STS asks Alice whether this relying party may be told who she is. She allows it, and is not asked again. |
| 11 | Alice — idptools.com, the relying party | The response: wa, wresult and wctx, posted back to wreply | iya STS posts the response to the reply address, and idptools dot com shows what came back: the action, the context, returned unchanged, and the result, a WS-Trust token response around a SAML 1.1 assertion, signed by iya STS. |
| 12 | Alice — idptools.com, the relying party | The token, and its details: issuer, subject, attributes, conditions | The token itself, and then its details: the issuer, the subject, Alice's attributes from her directory entry, the audience, which is the relying party's realm, and how she signed in. |
| 13 | Alice — idptools.com, the relying party | Validate Signature: valid, against the certificate in the metadata | Validate Signature checks the token's signature against the signing certificate from iya STS's metadata. It is valid. |
| 14 | Alice — idptools.com, the relying party | A second sign-in: wreq asks for a SAML 2.0 token | Back on the request page, a second sign-in. This time the request carries a W S Trust request for a security token, whose token type asks for SAML 2.0 instead of the default SAML 1.1. The demand for two factors stays. |
| 15 | Alice — idptools.com, the relying party | Single sign-on: no sign-in screen, a SAML 2.0 assertion | Alice is still signed in to iya STS, and her session already has both factors, so there is no sign-in screen this time: the response comes straight back, and it carries a SAML 2.0 assertion. |
| 16 | Alice — idptools.com, the relying party | The token, and its details: issuer, subject, attributes, conditions | The token itself, and then its details: the issuer, the subject, Alice's attributes from her directory entry, the audience, which is the relying party's realm, and how she signed in. |
| 17 | Alice — idptools.com, the relying party | Validate Signature: valid, against the certificate in the metadata | Validate Signature checks the token's signature against the signing certificate from iya STS's metadata. It is valid. |
| 18 | Alice — idptools.com, the relying party | Sign Out: wsignout1.0 ends the session | Last, sign out. The debugger sends a sign-out message, and iya STS ends Alice's session, the one every protocol here shares, and calls the relying party's clean-up address. |
| 19 | Closing card | One application: the realm, a reply address, a CORS origin | For a WS-Federation relying party, iya STS needs one application: its realm as the identifier, its reply address, and, for a relying party in a browser, a CORS origin. The token type, the two-factor step-up, single sign-on and sign-out all work with the defaults. |

## Related

* [WS-Federation](ws-federation.md) and [Configuring WS-Federation](configure-ws-federation.md)
* [WS-Trust](ws-trust.md), whose RSTR the response carries
* [OpenID Connect and SAML, with idptools.com](oidc-saml-flow-demos.md): ten videos of the sign-in flows
* [Verifiable credentials with idptools.com](verifiable-credential-videos.md): issuance and presentation
