---
unlisted: true
title: "Post-quantum passkeys: how the demonstration videos were made"
---

# Post-quantum passkeys: how the demonstration videos were made

This page goes with [Post-quantum passkeys: demonstration videos](pqc-passkey-demos.md).
It says how the six videos were recorded and narrated: the tools, the voice,
the editing rules, and for each video its configuration and every line of its
narration. Anyone who wants to make the same kind of recording, or check what
a video claims against what the service did, should find what they need here.

## The tools

* **The service:** a fresh iya-sts 1.2.0 container per video, in product
  mode, built from the 1.2.0 development branch. Nothing in a video is staged in the
  service: every page is what the service draws, and every number is one it
  counted.
* **The browsers:** Google Chrome, driven from Node.js scripts over the
  Chrome DevTools Protocol (CDP). The scripts click, scroll and fill forms the
  way a person would, and move a drawn pointer so the viewer can follow.
* **The administrator's and analyst's pages:** recorded with CDP's
  `Page.startScreencast`, which captures the page itself, frame by frame.
* **Alice's shots with a YubiKey:** a visible Chrome window recorded with
  FFmpeg's screen grab (`x11grab`, 15 frames a second), because the
  browser's own security key and PIN prompts are not part of the page and
  a screencast cannot see them. The YubiKey is a real one that can make
  ML-DSA passkeys; its PIN was typed and the key touched by a person, on
  camera, with no keystrokes injected.
* **Everybody else's passkeys:** CDP's WebAuthn virtual authenticator, off
  camera. It enrolled and signed in the 40 demonstration people behind video
  3's report, and holds the report analyst's passkey.
* **Setup off camera:** the management API (`/admin-api`) created the
  realms, people, groups, applications and activation links, and set and
  reset the settings each video's configuration lists.
* **Payroll:** the dummy application in the development companion container
  ([Docker Compose](docker-compose.md)), an OpenID Connect public client.
* **The scripts:** written and run by Claude Code, Anthropic's coding agent.
* **Composition:** Python with Pillow draws each frame at 1280×1040: a
  title band naming whose screen it is, the recording, and a caption band.
  The title, diagram and closing cards are drawn the same way.
* **Encoding:** FFmpeg joins the frames and the narration into an H.264
  and AAC MP4 at 30 frames a second, with `+faststart` so a browser can
  play it before it has downloaded.

## The voice

* **Narrator:** [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0
  (Apache-2.0), run locally through `kokoro-onnx` 0.6.1. No narration was
  sent to an online service.
* **Voice:** `af_heart`, American English, at speed 1.0.
* **Pauses:** each shot's narration is spoken one sentence at a time, with
  half a second between sentences, and every video starts with half a second
  of silence before the first word.
* **Pronunciation:** "YubiKey" is spoken from the text "Yubee key" (and
  "Yubico" from "Yubeeco"), because the phonemizer otherwise says
  "you-bye-key". The captions keep the real spelling. Where a word was
  still read wrongly, the line was reworded rather than respelled: video 1
  says the audit log "shows" the ceremonies, not "records" them.
* **Tried first:** Piper, voice `en_US-hfc_female-medium` at length scale
  1.14. Kokoro replaced it for every video.

## Licences

Every tool here permits commercial use, and none of them places a licence on
what it produced: the videos, their frames and their narration.

| Tool | Licence |
|---|---|
| Kokoro-82M v1.0, the model and its voices, `af_heart` among them | Apache-2.0 |
| `kokoro-onnx` 0.6.1 | MIT |
| ONNX Runtime | MIT |
| `phonemizer` and eSpeak NG, which turn the text into phonemes for Kokoro | GPL-3.0 or later. Running them places no terms on the audio; the GPL would matter only if they were redistributed. |
| Node.js, and Chromium's DevTools Protocol | MIT; BSD-3-Clause |
| Google Chrome | Google's terms of service, which allow recording what it displays |
| Pillow | MIT-CMU |
| The DejaVu fonts in the bands and cards | Bitstream Vera licence, free for any use, in images included |
| FFmpeg, as built by Ubuntu with x264 | GPL-2.0 or later. As with eSpeak NG, it places no terms on the video it encodes. |
| `ykman`, to reset the YubiKey between takes | BSD-2-Clause |

The videos are H.264. The AVC patent pool has charged no royalty for
internet video that is free to the people watching it, and these videos are.

## The editing rules

* **Each shot is timed to its narration.** A shot runs at least as long as
  its words, plus 0.8 seconds.
* **Waiting is cut, cleanly.** A stretch where nothing on screen changes is
  shortened to 0.8 seconds, and a wait for a person is cut out only where
  the frames on either side of the cut match.
* **What is left over the words plays faster,** never the PIN: the PIN
  being typed plays at real speed, every digit on screen.
* **No failed attempt is shown.** A take with a mistyped PIN or a missed
  touch was recorded again.

## Video 1: A post-quantum YubiKey registered, and the passkey labelled {#video-1}

* **Video:** {% include video-link.html file="01-register-pqc-yubikey.mp4" %}
* **Configuration:** [Configuration behind video 1](pqc-passkey-demos.md#1-a-post-quantum-yubikey-registered-and-the-passkey-labelled), on the videos page.
* **Narration:** 8 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 1 of 6 · Registering a PQC-ready YubiKey | This is iya STS, an identity provider that accepts post-quantum passkeys. Alice is about to register a YubiKey that can make an ML-DSA passkey. |
| 2 | Admin console | The realm asks for ML-DSA first, then classical algorithms | The realm asks every authenticator for ML-DSA first: ML-DSA-87, then 65, then 44, then the classical algorithms. An authenticator that can't make ML-DSA falls back to a classical one, so nobody is shut out. |
| 3 | Alice's browser (a real YubiKey) | Alice opens her activation link and chooses a security key | Alice opens the activation link her administrator sent her, and chooses a passkey on a security key. |
| 4 | Alice's browser (a real YubiKey) | The standard passkey prompt: PIN, then a touch of the YubiKey | The browser shows the standard security key prompt. She enters her PIN and touches her YubiKey. |
| 5 | Alice's browser (a real YubiKey) | She signs in with the passkey alone | Her account is ready. She signs in with the passkey alone. No password. |
| 6 | Alice's browser (a real YubiKey) | Details: ML-DSA-87, post-quantum, attestation verified | On her passkeys page, the details say it plainly: ML-DSA-87, post-quantum. The YubiKey's attestation was verified too. This preview key's certificate authority is not published yet, so no trusted root vouches for it. |
| 7 | Admin console | Every ceremony is audited with its algorithm | The audit log shows both ceremonies, the registration and the sign-in, each with the algorithm used. |
| 8 | Closing card | Accepted, verified and labelled, with nothing new for the user | Post-quantum passkeys are accepted, verified and plainly labelled, and the person does nothing they would not do for a classical passkey. |

## Video 2: An administrator changes the algorithm order {#video-2}

* **Video:** {% include video-link.html file="02-algorithm-ordering.mp4" %}
* **Configuration:** [Configuration behind video 2](pqc-passkey-demos.md#2-an-administrator-changes-the-algorithm-order), on the videos page.
* **Narration:** 7 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 2 of 6 · Governing which algorithms are offered | Which signature algorithms a passkey may use is a policy decision, not a code change. Here is how an administrator governs it in iya STS. |
| 2 | Admin console | Today this realm asks for ES256 first | Today this realm sends ES256 first in pub key cred params, then ML-DSA-44, then RS256. Almost every authenticator will make a classical passkey. |
| 3 | Admin console | Reorder: ML-DSA-87, ML-DSA-65, ML-DSA-44, then ES256 · drop RS256 | On the Settings tab, the administrator ticks ML-DSA-87 and ML-DSA-65, puts ML-DSA-87 first, then 65 and 44, keeps ES256 as the classical fallback, and drops RS256. |
| 4 | Admin console | Saved: what a registration now requests, in order | After saving, the Metadata tab shows exactly what a registration now sends, in order, and why each other algorithm is left out. It takes effect at once, with no restart. |
| 5 | Admin console | At least one algorithm must stay offered | The console won't save an empty list: with nothing ticked, Save is disabled. |
| 6 | Management API | The same change through the management API | Everything on this page can be done through the management API too, so the same policy can be applied from automation. |
| 7 | Closing card | Granular control steers authenticators toward post-quantum algorithms | Organisations steer authenticators toward the post-quantum algorithms they prefer, per realm, and with named policies per group or application. |

## Video 3: Reporting: the classical and ML-DSA passkey inventory, and its use {#video-3}

* **Video:** {% include video-link.html file="03-passkey-reporting.mp4" %}
* **Configuration:** [Configuration behind video 3](pqc-passkey-demos.md#3-reporting-the-classical-and-ml-dsa-passkey-inventory-and-its-use), on the videos page.
* **Narration:** 7 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 3 of 6 · Who holds what, and what is used | Before anyone can be moved to post-quantum passkeys, somebody has to know who holds what, and which passkeys are actually used. Here is the inventory, and the usage, in iya STS. |
| 2 | Admin console | Monitoring → Passkeys: who holds which kind | This realm has forty-three people. Thirty-five hold a passkey, and twenty-two of them hold a post-quantum one. Thirteen still hold only classical passkeys, and eight hold none at all. |
| 3 | Admin console | The classical-only people, listed and exportable | The thirteen are one click away, by name, with the algorithm each one holds, and the list can be exported as CSV or JSON for whoever runs the migration. |
| 4 | Report analyst's browser | passkeyHistory: post-quantum adoption by day | The reports application keeps a count every day. Post-quantum adoption by day shows the move: on the fifth, fourteen people held an ML-DSA passkey, forty-one percent of passkey holders. By this morning's count, twenty-one, sixty-two percent. |
| 5 | Report analyst's browser | passkeyCeremonies: sign-ins, by algorithm | Holding a passkey is not the same as using one. The ceremony source counts the sign-ins themselves. Grouped by algorithm, twenty still used classical ES256, and the rest used ML-DSA. |
| 6 | Report analyst's browser | Classical sign-ins, by application | And the classical sign-ins, by application: every one of the wiki's sign-ins is still classical, while payroll has started to move. That is where to push next. |
| 7 | Closing card | Inventory and usage show where the migration stands | Who holds what, and what is actually used, together show where the migration stands, and who has not moved yet. |

## Video 4: Two passkeys on one YubiKey: ML-DSA beside an existing ES256 {#video-4}

* **Video:** {% include video-link.html file="04-dual-registration.mp4" %}
* **Configuration:** [Configuration behind video 4](pqc-passkey-demos.md#4-two-passkeys-on-one-yubikey-ml-dsa-beside-an-existing-es256), on the videos page.
* **Narration:** 8 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 4 of 6 · ML-DSA beside ES256, on one YubiKey | Can one security key hold a classical passkey and a post-quantum passkey for the same account, without one replacing the other? |
| 2 | Admin console | One switch: a post-quantum passkey gets a lane of its own | Normally, a second passkey for the same account on the same key replaces the first. The administrator turns on one setting: post-quantum alongside classical. Now a post-quantum passkey gets a lane of its own. |
| 3 | Alice's browser (a real YubiKey) | Alice's YubiKey already holds a classical ES256 passkey | Alice signs in with the passkey she already has. Her passkeys page shows it: ES256, classical. |
| 4 | Alice's browser (a real YubiKey) | A second user handle; the account is named alice+ml-dsa | She adds a post-quantum passkey on the same YubiKey. The service gives it a second, random user handle, and names the account alice plus ml-dsa. So the key stores it as a separate account, and leaves the classical one alone. |
| 5 | Alice's browser (a real YubiKey) | Both passkeys coexist: classical and post-quantum | Both are listed. One classical, one post-quantum, side by side. |
| 6 | Alice's browser (a real YubiKey) | Either one signs Alice in | At her next sign-in, the browser offers both accounts on the key. She picks the post-quantum one. Either one signs her in. |
| 7 | Admin console | The audit log records which lane and algorithm were used | The audit log records which lane, and which algorithm, each sign-in used. |
| 8 | Closing card | Mixed-mode coexistence: migrate without lockouts | Classical where ML-DSA isn't supported yet. Post-quantum where it is. Nobody is locked out. |

## Video 5: After sign-in, the person is asked for an ML-DSA passkey {#video-5}

* **Video:** {% include video-link.html file="05-post-login-upgrade.mp4" %}
* **Configuration:** [Configuration behind video 5](pqc-passkey-demos.md#5-after-sign-in-the-person-is-asked-for-an-ml-dsa-passkey), on the videos page.
* **Narration:** 8 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 5 of 6 · Asking people to upgrade, after they sign in | People in this realm already sign in with classical passkeys, and the administrator wants every one of them to add a post-quantum passkey as well. The way to move people onto post-quantum passkeys is to ask them, at sign-in, while they're already there. |
| 2 | Admin console | A post-quantum passkey activity for the finance group | The administrator gives the finance group a post-login activity: upgrade to a post-quantum passkey. People can put it off for three days at a time, and have fourteen days in all. |
| 3 | Alice's browser (a real YubiKey) | Alice signs in with her classical passkey, as usual | Alice, in finance, signs in with her classical passkey, as she always has. |
| 4 | Alice's browser (a real YubiKey) | Before the application, a prompt explains why | Before she reaches the application, the service holds her sign-in, and explains why it's asking. She could skip it, for three days. |
| 5 | Alice's browser (a real YubiKey) | Self-service upgrade: prove the old passkey, create the ML-DSA one | She chooses to upgrade. First, she uses her current passkey once, to show it's hers. Then the post-quantum passkey is created on the same YubiKey, and replaces the old one there. |
| 6 | Alice's browser (a real YubiKey) | The held sign-in goes on; she is in, with one ML-DSA passkey | The held sign-in carries on, and she's in. Nothing was lost. Her passkeys page now shows one passkey: ML-DSA, post-quantum. |
| 7 | Admin console | Progress is tracked: one fewer classical-only person | The passkey report shows the progress: one fewer person on a classical passkey, one more on post-quantum. |
| 8 | Closing card | Low-friction migration, well ahead of enforcement | A migration campaign that runs inside ordinary sign-ins, well before anything is enforced. |

## Video 6: Enforcement: a classical passkey refused where ML-DSA is required {#video-6}

* **Video:** {% include video-link.html file="06-enforcement.mp4" %}
* **Configuration:** [Configuration behind video 6](pqc-passkey-demos.md#6-enforcement-a-classical-passkey-refused-where-ml-dsa-is-required), on the videos page.
* **Narration:** 9 shots.

| Shot | On screen | Caption | Narration |
|---|---|---|---|
| 1 | Title card | Post-quantum passkeys · 6 of 6 · Requiring a post-quantum passkey | Once people have post-quantum passkeys, an application can require one. What matters is what the person sees when they arrive with the wrong one. |
| 2 | Admin console | Payroll's passkey policy: post-quantum required at sign-in | Payroll's passkey policy requires a post-quantum passkey at sign-in. For now, it narrows the list of keys the browser is offered, to her post-quantum ones only. |
| 3 | Alice's browser (a real YubiKey) | The silent trap: the browser only says the key isn't registered | Alice opens payroll and signs in with her password. Then, out of habit, she touches the classical YubiKey on her desk. Her post-quantum key is in a drawer. The browser was only told about the post-quantum key, so all it can say is that this key isn't registered. Nothing says why. That's a help desk ticket. |
| 4 | Diagram card | Narrowing the list hides the reason; listing every key lets the service say it | Narrowing the list hides the reason. Listing every key she holds lets the ceremony run, and then the service can refuse it, and say why. |
| 5 | Admin console | The administrator switches payroll to list-and-refuse | So the administrator switches payroll to list and refuse. |
| 6 | Alice's browser (a real YubiKey) | The golden path: an explicit refusal, and what to do instead | Same sign-in, same classical key. This time the key is recognised, and the service refuses it plainly: payroll requires a post-quantum passkey, and here's where to add one. |
| 7 | Alice's browser (a real YubiKey) | With her ML-DSA key, the same sign-in goes through, and she is in payroll | She fetches her post-quantum YubiKey and signs in again. This time it goes through. She allows payroll the access it asks for, the first time, and she's in: her payslip, and payroll can see she signed in with a password and a security key. |
| 8 | Admin console | Every refusal is recorded, with its reason | And every refusal is on the audit log, with its reason, for whoever is asked about it. |
| 9 | Closing card | Strict enforcement, without confused people or help desk tickets | Strict post-quantum enforcement, without confusing anyone. |
