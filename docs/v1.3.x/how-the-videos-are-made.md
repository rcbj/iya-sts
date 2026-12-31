---
title: "How the videos are made"
---

# How the videos are made

Every video in this documentation was made the same way: by scripts, with no
screen recorder application and no video editor. Nobody moved a mouse or typed
into a browser for the camera. A script drove the browser, a second script
voiced the narration on this machine, and a third drew each frame and handed
the frames and the voice to FFmpeg. This page says how each step works, and
then, video page by video page, which tools that video used.

* TOC
{:toc}

## Who did what

* **The scripts:** written and run by Claude Code, Anthropic's coding agent.
  It planned each video's shots, wrote the narration, drove the recording,
  and rendered the result.
* **The people:** the project's maintainer decided what each video shows,
  how its words are pronounced and how it is edited, and approved every take
  before it was published.

## The service and the client

* **The service** is iya-sts 1.2.0 in a Docker container, in **product
  mode**, made fresh for the recording. Nothing in a video is staged in the
  service: every page is what the service draws, and every value is one it
  produced. Setup that is not the point of a video (the first administrator's
  sign-in, the people a video needs) is done before the recording through the
  management API, `/admin-api`; everything a video configures, it configures
  on camera.
* **The client** is whatever a real deployment would use: the hosted
  [idptools.com](https://idptools.com), the
  [protocol debugger](https://github.com/rcbj/id-proto-debugger) run locally,
  or OpenSSL. None of them was modified for a recording.

## Driving the browser

* **One Chrome per window.** Each person on screen (an administrator, a person
  signing in) has a Google Chrome of their own, with its own profile, so their
  sessions never mix. A console nobody needs to see the edges of is headless;
  a window whose browser prompts matter is visible.
* **The Chrome DevTools Protocol.** Node.js scripts talk to each Chrome over
  the DevTools Protocol, through the `ws` package, with no Selenium or
  Playwright in between.
* **Real input.** A click is a real mouse event (`Input.dispatchMouseEvent`)
  at the element's position, and typing goes in one character at a time
  (`Input.insertText`), so the page sees what it would see from a person.
* **A pointer the viewer can follow.** A headless browser has no cursor, so
  the script draws one, and a highlight around what is about to be clicked,
  through the CSS object model. That changes no script on the page, and the
  page's Content Security Policy stays exactly as the service sent it.
* **Trusting the instance.** Chrome is started trusting the container's
  certificates by their public keys (`--ignore-certificate-errors-spki-list`),
  so a hosted client can call `https://localhost` and no certificate warning
  appears.
* **Second factors.** A code from an authenticator app is worked out at the
  moment it is typed, by `oathtool --totp`, from the secret enrolled before the
  recording. A passkey that is not the subject of a video is held by Chrome's
  virtual authenticator.
* **A phone.** Where a video needs one, it is the Android emulator running its
  own Chrome: taps are real touches sent with `adb`, typing goes through the
  on-screen keyboard, and Android's `screenrecord` records the screen.

## Capturing the picture

Each Chrome records itself with its own screencast (`Page.startScreencast`):
the page, frame by frame, each frame stamped with the time it was drawn. As the
script moves from one shot to the next it marks the time, so every frame
belongs to exactly one shot of the narration. A terminal, as in the HTTPS
listeners video, is drawn from the real output of the command that was run.

## The narration

* **Written shot by shot.** Each video is a list of shots, and each shot has
  the words the narrator says and the shorter caption shown under the picture.
* **The voice** is [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0,
  an open-weight text-to-speech model, run locally through `kokoro-onnx`, in
  its `af_heart` voice (American English) at speed 1.0. **The voice is
  synthetic.** No narration was sent to an online service.
* **One recording per shot**, with half a second between sentences and half a
  second of silence before the first word of a video.
* **Pronunciation.** Where the model says a word wrongly, the script hands it a
  spelling it says rightly, and the caption keeps the real one: "OpenID" is
  spoken "Open I D", "idptools.com" "I D P Tools dot com", DPoP "Dee pop",
  and "ML-DSA-65" letter by letter.

## Fitting the picture to the voice

The voice sets the pace. Each shot lasts from its words plus 0.8 seconds to its
words plus 2.5 seconds:

* a stretch where the picture does not change (a wait for a page, a touch or a
  PIN) is cut to 0.8 seconds;
* what is left, if it is still longer than the words, is played faster, never
  slower;
* if the action is shorter than the words, the last frame is held until the
  narrator finishes.

A title or closing card lasts its words plus 1.2 seconds. A diagram taller than
the screen is held at the top, scrolled down smoothly and held at the bottom.

## Composing the frames

Python with Pillow draws every frame at 1280×1040: a band at the top naming
whose screen it is, the recording scaled to fit, and a caption band under it,
in the DejaVu fonts. The title, diagram and closing cards are drawn the same
way.

## Encoding

FFmpeg joins the frames, each with its own duration, and the narration into an
MP4: H.264 video (`libx264`) and AAC audio, at 30 frames a second, with
`+faststart` so a browser can play it before it has downloaded.

## Publishing

The videos are published on YouTube, on the channel
[@iyasec](https://www.youtube.com/@iyasec), and each page plays them in
YouTube's privacy-enhanced player (`www.youtube-nocookie.com`), which sets no
cookie until the video is played. A video's *Watch on YouTube* link opens it
on YouTube itself. A script uploads each MP4 through the YouTube Data API
with its title and a description linking back to its page here.

The six videos of [post-quantum passkeys on a YubiKey](pqc-passkey-demos.md),
and the [introduction](introduction-video.md), are not on YouTube: this site
plays them from their MP4 files.

## Licences

Every tool here permits commercial use, and none of them places a licence on
what it produced. The table is on
[how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## Video by video

What each video page's videos were made with.

### Introducing Iya-STS, in five minutes {#introduction-video}

[Introducing Iya-STS, in five minutes](introduction-video.md)

| Step | Tool |
|---|---|
| Footage | Cut from the other videos' recordings, made on Iya-STS 1.2.0 in product mode. Nothing was recorded for this one |
| YubiKey | A real YubiKey, with its PIN and touch given by a person at the browser's own prompt |
| Cutting and encoding | FFmpeg: each clip is cut at its shot, fitted to the new narration and given a new caption. H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the scripts |

### Post-quantum TLS on the HTTPS listeners {#https-listeners-video}

[Post-quantum TLS on the HTTPS listeners](https-listeners-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | OpenSSL 3.5 `s_client`, in an Alpine Linux container; its real output is drawn as the terminal |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

Chrome trusted the instance by the SPKI pins of its two leaf certificates and the Root. Each terminal command was run for real in the OpenSSL 3.5 container, and its output is what the video shows.

### Post-quantum and hybrid cryptography, an overview {#pqc-hybrid-overview-video}

[Post-quantum and hybrid cryptography, an overview](pqc-hybrid-overview-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

### Every sign-in flow, with idptools.com {#oidc-saml-flow-demos}

[Every sign-in flow, with idptools.com](oidc-saml-flow-demos.md)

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

[How the flow videos were made](oidc-saml-flow-demos-production.md) has the pronunciations, the editing rules, and every line of each video's narration with the caption shown under it.

### Post-quantum JWT signatures (ML-DSA) {#post-quantum-jwt-signatures}

[Post-quantum JWT signatures (ML-DSA)](post-quantum-jwt-signatures.md)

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

### WS-Trust, post-quantum on every leg {#ws-trust-post-quantum-video}

[WS-Trust, post-quantum on every leg](ws-trust-post-quantum-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The hosted [idptools.com](https://idptools.com) protocol debugger |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

### WS-Federation, with idptools.com {#ws-federation-video}

[WS-Federation, with idptools.com](ws-federation-video.md)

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

### Issuing and presenting a credential, with idptools.com {#verifiable-credential-videos}

[Issuing and presenting a credential, with idptools.com](verifiable-credential-videos.md)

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

### Post-quantum credential issuance and presentation {#verifiable-credential-pqc-videos}

[Post-quantum credential issuance and presentation](verifiable-credential-pqc-videos.md)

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

### LDAP over LDAPS, with the protocol debugger {#ldap-video}

[LDAP over LDAPS, with the protocol debugger](ldap-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The [protocol debugger](https://github.com/rcbj/id-proto-debugger), run locally |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

### The authentication libraries, with the Node.js demos {#authentication-libraries-video}

[The authentication libraries, with the Node.js demos](authentication-libraries-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Clients recorded | The six Node.js demonstration applications of the [authentication libraries](authentication-libraries.md), each in a Docker container of its own and registered by its repository's install script |
| Browser control and screen capture | Google Chrome (headless for the documentation page, a visible window for the person signing in, because product mode refuses a headless browser's sign-in on risk), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor | `oathtool`, for the authenticator app's codes |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

The administrator's call to `/admin-api` that ends the person's session, in the continuous access evaluation shots, was made by the recording script off camera.

### Delegation and impersonation, token by token {#delegation-videos}

[Delegation and impersonation, token by token](delegation-videos.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The [protocol debugger](https://github.com/rcbj/id-proto-debugger), run locally |
| Browser control and screen capture | Google Chrome (headless for the console, a visible window for the client), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor (videos 2, 4, 5 and 6) | `oathtool`, for the authenticator app's codes |
| Sequence diagrams | From the article [Iya-STS: Delegation Chains, Token By Token](https://medium.com/p/f44c6b843f20) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

### SCIM servers and SCIM clients {#scim-video}

[SCIM servers and SCIM clients, in one video](scim-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode, with two trust realms |
| Client recorded | iya-sts itself: one realm's outbound SCIM client, pushing to the other realm's `/scim/v2` |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

The two realms, the loopback dial, acme's custom attribute and administrator, and partner's application and its secret were made by the recording script off camera, through `/admin-api`.

### CAEP and RISC: the Shared Signals iya-sts sends {#caep-risc-video}

[CAEP and RISC: the Shared Signals iya-sts sends, in one video](caep-risc-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The Node.js demonstration application of [`oidc-caep-risc-nodejs`](authentication-libraries.md), in a Docker container of its own, registered on camera on the admin console |
| Browser control and screen capture | Google Chrome (headless for the administrator, a visible window for Alice, because product mode refuses a headless browser's sign-in on risk), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Second factor | `oathtool`, for the authenticator app's codes |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

Alice, her password and her authenticator app, and the demo application's configuration file, were made by the recording script off camera. The temporary password the reset showed on camera was read off the page by the script for Alice's next sign-in. The demo application was held paused while the administrator made the changes, so that its reaction is seen as it happens, and its own return to its home page was held back for a few seconds, so that its notice can be read.

### Risk scoring, in one video {#risk-scoring-video}

[Risk scoring, in one video](risk-scoring-video.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode, with two extra Docker networks (the café and the flagged network), each with a small Node.js forwarding proxy on it |
| Client recorded | iya-sts itself: the realm's user portal and the admin console |
| Browser control and screen capture | Google Chrome (headless for the administrator, a visible window for each sign-in, because product mode refuses a headless browser's sign-in on risk), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`). The new computer and the other person's computer are Chrome reporting another browser and operating system (`Network.setUserAgentOverride`) |
| Second factor | `oathtool`, for the authenticator app's codes |
| Datasets | Downloaded from DB-IP, the Tor Project and FireHOL before the recording, and uploaded on camera through the console's form (`DOM.setFileInputFiles`), so no file dialog appears |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

Alice's first sign-in, where she chose her password and set up her authenticator app, was made by the recording script off camera, as was the wait while the city database loaded in the background.

### Federation between two trust realms, one video per protocol {#federation-videos}

[Federation between two trust realms, in five videos](federation-videos.md)

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode, a fresh instance for each video, with two trust realms in it |
| Client recorded | Payroll, the development companion's demonstration application, in a Docker container of its own, a public OpenID Connect client of the service-provider realm |
| Browser control and screen capture | Google Chrome (headless for the administrator, a visible window for Alice, because product mode refuses a headless browser's sign-in on risk), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`). HR Cloud's WS-Federation metadata is uploaded on camera through the console's form (`DOM.setFileInputFiles`), so no file dialog appears |
| Second factor | `oathtool`, for the authenticator app's codes |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

Made by the recording script, off camera:

* **Alice's first sign-in**, where she chose her password and set up her authenticator app;
* **the two outbound settings** that let one realm dial the other over the back channel;
* **Payroll's registration** at HR Cloud and its container;
* **Acme's signing certificate**, read from Acme's metadata for the field it is pasted into;
* **the client secret** generated on camera, which the script read off the page into a file for the field it is pasted into, so it is shown blurred.

The five scripts are one generator with a part per protocol, so the five videos share their shots wherever the protocols do.

### Iya-STS and agentgateway, in two videos {#agentgateway-tutorial-video}

[Iya-STS and agentgateway: a person's delegation to an AI agent, in two videos](agentgateway-tutorial-video.md)

| Step | Tool |
|---|---|
| Service recorded | Iya-STS 1.3.0, in development, in a Docker container in development mode, with a PostgreSQL 18 store reached over TLS |
| Gateway recorded | agentgateway 1.8.1, its published container image, configured on camera on its own web page and not changed |
| Clients recorded | The payroll assistant and the payroll service, small demonstration programs of the development companion, in a Docker container of their own; a script stands in for the language model, so the assistant does the same thing every time |
| Mailbox | Mailpit, a mail catcher with a web page, as Alice's mailbox; Iya-STS sends to it over STARTTLS |
| Browser control and screen capture | Google Chrome, headless, one for each window (the administrator, Alice, Dana and agentgateway's page), driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Behind the scenes | The blue-band pages are drawn in a further Chrome from the run's own messages: a small module loaded into the service writes down each external authorization and AuthZEN message as it arrives and as it leaves, and changes or delays nothing. The map and the sequence diagrams are SVG drawn by Python scripts, rendered by headless Chrome |
| Second factor | `oathtool`, for the authenticator app's codes |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts, at 1280×1080 |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| The short version | Cut from the full video with FFmpeg, at the boundaries of whole shots, so no sentence is cut. It has a new title card and closing card, voiced in the same voice, and two shots have new words in that voice, where a scene they referred to was left out. One shot starts after its first sentence, at the pause. On the audit log, one frame is held for the length of the shot |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording, rendering and cutting scripts |

The realm, the people and every secret were made by the recording script off camera, including the gateway's client secret, which is set outside the picture.

### Iya-STS and ContextForge as an agent, in two videos {#contextforge-diagram-video}

[Iya-STS and ContextForge: an AI agent's delegation, in two videos](contextforge-videos.md)

Both films show ContextForge registered as an agent, each agent on an agent host of its own, and the host naming the agent's application.

| Step | Tool |
|---|---|
| Service recorded | Iya-STS 1.3.0, in development, in a Docker container in product mode, with a PostgreSQL store. One take, recorded in product mode with the payment going through after Alice approves it, is the run both films show |
| Gateway recorded | IBM's ContextForge MCP gateway 1.1.3, its published container image, configured as the realm's documentation says |
| Clients recorded | The payroll assistant and the payroll service, small demonstration programs of the development companion, in a Docker container of their own; a script stands in for the language model, so the assistant does the same thing every time |
| Browser control and screen capture | Google Chrome, headless, one for each window (the administrator, Alice and Dana), driven by Node.js scripts over the Chrome DevTools Protocol, and captured with its own screencast; this is the hands-on tutorial. ContextForge's setup is shown as the messages sent to its API |
| The diagram | One large sequence diagram, drawn as SVG by a Python script from the tokens and messages of the recorded run; each token is decoded beside the step that carries it, and the claims the narration names are lit as they are spoken. A box diagram of the parties shows each agent inside its host, beside the application the host names |
| Scenes | Each scene of the diagram film is drawn into a file of its own and drawn again only when something it is drawn from changed |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts, at 1920×1080 |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording, drawing and rendering scripts |

