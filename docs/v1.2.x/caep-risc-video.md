---
title: "CAEP and RISC: the Shared Signals iya-sts sends, in one video"
---

# CAEP and RISC: the Shared Signals iya-sts sends

A narrated video about the [Shared Signals](shared-signals.md) iya-sts transmits: what the three specifications are, the event types each defines, what makes iya-sts send each one, and what a receiver does with them. The receivers are the admin console, the user portal and an outside application, the Node.js demo of [`oidc-caep-risc-nodejs`](authentication-libraries.md). iya-sts runs in **product mode**, and the configuration is done on camera, on the admin console.

What the video shows:

* **The specifications:** SSF 1.0 as the pipe, with its own two events; CAEP 1.0's eight session events; RISC 1.0's fourteen account events; and the events iya-sts adds of its own;
* **The configuration:** the transmitter metadata, the three receiver streams iya-sts seeds for itself, the CAEP and RISC settings, the signal-response policy, and the demo application registered with the `client_credentials` grant, the `ssf.read` and `ssf.manage` scopes and the roles **SSF_READ** and **SSF_MANAGE**;
* **The demo application's stream:** it creates its own poll stream (RFC 8936), which opens on a page of its own under **Protocols → Shared Signals**;
* **A CAEP `token-claims-change` sent by hand** about Alice's session, which the application records and lets the session continue;
* **A change of e-mail address** (RISC `identifier-changed` and `recovery-information-changed`) and **a password reset marked compromised** (CAEP `credential-change` and `session-revoked`, RISC `account-credential-change-required` and `credential-compromise`);
* **The application ending Alice's session** when `session-revoked` arrives;
* **The user portal:** the forced password change, Security activity with every event about Alice and what the portal did with it, and the RISC opt-out with its waiting period;
* **The console:** Signals received, **Monitoring → Shared Signals → Overview** and the RISC accounts register.

* TOC
{:toc}

## The video

* **Video:** [CAEP and RISC: the Shared Signals Iya-STS sends](https://www.youtube.com/watch?v=kHmhhIeleWc) (9 min 20 s)

  {% include video.html file="caep-and-risc-signals.mp4" length="9 min 20 s" %}
  [Watch on YouTube](https://www.youtube.com/watch?v=kHmhhIeleWc)

## The setup

**One realm, the default one,** in product mode, with Alice as the one person, signed in with a password and an authenticator app.

**The demo application.** `oidc-caep-risc-nodejs`'s demo, a traditional web application on `localhost:18801`. It signs Alice in with the Authorization Code flow and PKCE, as a confidential client (`client_secret_basic`). As a Shared Signals receiver, it asks for a token with the `client_credentials` grant and the scopes `ssf.read` and `ssf.manage`, creates its own stream, and polls it. Registered on camera, under **Directory → Applications**:

| Field | Value |
|---|---|
| Grants | `authorization_code`, `refresh_token`, `client_credentials` |
| Response type | `code` |
| Client authentication | `client_secret_basic` |
| Redirect URI | the demo's `/callback`, and its sign-out return |
| Scopes | `openid`, `profile`, `email`, `offline_access`, `ssf.read`, `ssf.manage` |
| Roles | **SSF_READ** and **SSF_MANAGE**, under **Directory → Roles → Give a person, a group or an application a role**: the scopes alone grant nothing |

The application's own configuration (its issuer, client id and secret, and the Root certificate it trusts) is shown on a card. Without the `client_credentials` grant, or without the two roles, its receiver cannot start ([Configuring Shared Signals](configure-shared-signals.md)).

**What the receivers act on.** Every receiver acts only on an event whose signature verified, and only on the events the signal-response policy (`xacml.signalResponsePolicy`) lets act. The console and the portal revoke only their own tokens for that person, never the identity provider's session ([Signals received](signals-received.md)).

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | CAEP and RISC · the Shared Signals iya STS sends | Shared Signals in iya STS: the CAEP and RISC events it sends, what makes each one go out, and what the console, the portal, and an outside application do with them. Configured on camera. |
| 2 | Card | Three OpenID specifications: SSF is the pipe, CAEP and RISC are what flows through it | Three OpenID specifications, final in September twenty twenty five. The Shared Signals Framework is the pipe: a stream from a transmitter to a receiver, by push or poll, carrying Security Event Tokens, signed JWTs. CAEP is the vocabulary for sessions and access; RISC for the account itself. |
| 3 | Administrator — iya STS admin console | Protocols › Shared Signals: discovery, stream management, and RFC 8936 poll | In the console, Protocols, Shared Signals. The metadata tab lists what a receiver uses: the transmitter configuration at dot well known, S S F configuration; the stream management API; and poll delivery, RFC eighty-nine thirty-six. |
| 4 | Administrator — iya STS admin console | Three receivers already: the console, the portal and reports each have a stream of their own | S S F is on by default. Three streams already exist: the admin console, the user portal and the reports application are receivers of this transmitter, each with its own stream, polling over the loopback interface, and verifying every signed event like any outside receiver would. |
| 5 | Administrator — iya STS admin console | CAEP: the eight event types, each sent on its own when its act happens here | The CAEP tab. Its eight event types are about sessions and access: a session established, presented or revoked; token claims changed; a credential changed; assurance level, device compliance, and risk level changes. Auto emit is on: each is sent by itself when the act it describes happens in iya STS. |
| 6 | Administrator — iya STS admin console | RISC: fourteen account events; the holder's opt-out waits risc.optOutDelayHours | The RISC tab: fourteen events about the account itself: disabled, enabled or purged; an identifier changed or recycled; a credential compromised, or one that must be changed; recovery activated or its information changed; and the holder's opt in and opt out. Here too auto emit is on. An opt out takes effect only after a delay, twenty four hours by default. |
| 7 | Administrator — iya STS admin console | Receivers act in product mode; development only records (ssf.actOnSignalsInDevelopment) | Two settings decide what this service's own receivers do. In product mode, as here, they act on a verified event; in development they only record it, unless act on signals in development is on. And which events they act on is an XACML policy, signal response. |
| 8 | Administrator — iya STS admin console | Register the demo application: OIDC, client credentials too, and the scopes ssf.read and ssf.manage | Now an outside receiver: a demo web application. Register it in Applications, New. OpenID Connect; a client secret; the authorization code and refresh token grants, and client credentials too, because its receiver manages its stream with a token of its own. Its redirect URIs, and the scopes, including S S F read and S S F manage. |
| 9 | Administrator — iya STS admin console | The application holds SSF_READ and SSF_MANAGE: only then may it read and manage a stream | The scopes alone grant nothing. The application must hold the roles S S F read and S S F manage, under Roles, give an application a role. |
| 10 | Card | The demo application's side: demo/oidc.json | On the application's side, one configuration file: the provider's discovery URL, its client I D and secret, the scopes, the Root certificate to trust, and the S S F transmitter, polled every three seconds. |
| 11 | Alice's browser | Alice signs in to the portal: CAEP session-established | Alice signs in to the user portal, with her password and an authenticator code. A new session at iya STS: CAEP session established. |
| 12 | Alice's browser | Single sign-on to the demo application, after one consent | Then the demo application. She is already signed in at iya STS, so this is single sign on; she allows the scopes once. |
| 13 | Alice's browser | The library opened its own poll stream: these are the events that end this session | Its CAEP and RISC events tab. At the sign in, the library opened a poll stream of its own at iya STS, for ten event types. Five of them end the session here: session revoked, account disabled or purged, credential compromise, and sessions revoked. |
| 14 | Administrator — iya STS admin console | A fourth stream: the demo application's, RFC 8936 poll, ten event types | Back in the console, a fourth stream: the demo application's, made by the application itself through the stream management API. Each stream opens on a page of its own: poll delivery, ten event types, and the controls that act on it. |
| 15 | Administrator — iya STS admin console | Emit one by hand: CAEP token-claims-change about Alice's session | Any event can also be sent on demand. On the CAEP tab, find Alice's session, and emit token claims change: her claims at the provider have changed. |
| 16 | Alice's browser | The demo receives it within seconds; token-claims-change does not end the session | In Alice's browser, the demo's event log has it within seconds: token claims change, verified, with the new claims. It is recorded, and the session continues: this application would refresh its claims, not sign her out. |
| 17 | Administrator — iya STS admin console | Change Alice's address: RISC identifier-changed and recovery-information-changed | Now some acts. In Users, Alice, Credentials, an administrator changes her email address. That is RISC identifier changed, about the old address, and recovery information changed, because it is also her recovery address. |
| 18 | Administrator — iya STS admin console | Reset her password, marked compromised: CAEP credential-change, RISC credential-compromise | Then the important one. Reset her password, and tick: the password was compromised. iya STS sends CAEP credential change; RISC account credential change required, because she must choose a new one; and RISC credential compromise. A reset also signs her out of everything iya STS holds, so session revoked goes out too. |
| 19 | Alice's browser | The demo application receives session-revoked and ends Alice's session there | Back in Alice's browser, on the demo's events tab. At its next poll the application collects the events waiting on its stream, verifies them, and on session revoked it ends her session. It learned this only from the signal: nothing else told it. |
| 20 | Card | What the demo application did, from its log | Its log says what happened: the session revoked event ended one local session. The library verified the event's signature against iya STS's keys first. |
| 21 | Alice's browser | The portal must sign in again; the reset forces a new password | The portal's token went with the reset, so the portal signs her in again. With the temporary password, she must choose a new one first. |
| 22 | Alice's browser | Security activity: every signal about Alice, verified, and what the portal did with it | The portal is a receiver too. Security activity shows every event about Alice, and only about her: each signed by the identity provider and verified, and what the portal did with it. Credential compromise; account credential change required; recovery information changed. Identifier changed is not here: it names her old address, which no longer identifies her, and the portal matches people fail closed. |
| 23 | Alice's browser | The holder's choice (RISC 2.8): opt out starts now and takes effect after 24 hours | RISC also gives the account holder a choice: stop sharing these events. Opting out sends opt out initiated at once, but takes effect only after twenty four hours, so that somebody who has just taken the account over cannot silence it. She cancels: opt out cancelled. |
| 24 | Administrator — iya STS admin console | Monitoring › Signals received: the console's own inbox, each SET verified, with its reaction | The console's own inbox, Signals received. Every event delivered to the console's stream, its signature and audience checked, and what the console did. The console sees everybody: here is identifier changed, about her old address. Its reaction revokes only the console's own tokens for that person, and Alice holds none, so nothing was revoked. |
| 25 | Administrator — iya STS admin console | Monitoring › Shared Signals › Overview: what the transmitter has done, counted | The counters are under Monitoring: Shared Signals, Overview. The streams and what they delivered, then for CAEP and for RISC, what is tracked and how many events went out. |
| 26 | Administrator — iya STS admin console | RISC accounts: what has been said about Alice's account, and her opt-out state | And the RISC register: per account, how many of each event have gone out, and the holder's opt state. |
| 27 | Card | CAEP's eight events, and what sends each one in iya STS | What sends each CAEP event. A sign in establishes a session; single sign on presents it; any sign out revokes it. Step up moves the assurance level. A password, key, certificate or credential changing is credential change. A directory attribute that feeds a token is token claims change, and device compliance and risk come from the device register and risk scoring. |
| 28 | Card | RISC's fourteen events, and what sends each one in iya STS | And RISC. Disabling, enabling and deleting an account, over the console, SCIM or LDAP. A changed email or phone, and an address reused within the recycle window. A compromise detected: a breached password, a cloned security key, a certificate revoked for key compromise. Resets and recovery codes. And the holder's own opt in and opt out. |
| 29 | Card | Two from SSF itself, and iya STS's own: keys, certificates, announcements | S S F has two events of its own: verification and stream updated. And iya STS adds its own: rotated signing keys, a changed TLS certificate, and the console's broadcast announcements. |
| 30 | Card | What iya STS's own receivers do: act only on a verified event, by policy | The rules iya STS's own receivers follow. Nothing acts unless the signature verified. The signal response policy decides which events act. A receiver revokes only its own tokens for that person, matched fail closed, never the provider's session. |
| 31 | Card | What an application can do with a signal | What else could an application do? End its session and drop refresh tokens on a revocation or a disabled account. Refresh claims at once on token claims change. Demand step up when assurance falls or risk rises. Treat a compromised credential as a breach. Re-verify a changed identifier, and quarantine a device that is no longer compliant. |
| 32 | Closing card | Every act that matters to a relying party is a signed signal it can act on | Every act in iya STS that matters to a relying party becomes a signed, verifiable signal: CAEP for sessions and access, RISC for the account. Its own console and portal act on them by policy, and any application can do the same. |

## How it was made

The tools, and how the recording, the narration and the captions were put together, are on [How the videos are made](how-the-videos-are-made.md#caep-risc-video).

## Related

* [Shared Signals: SSF, CAEP, RISC](shared-signals.md) and [Configuring Shared Signals](configure-shared-signals.md)
* [CAEP events](caep-events.md): what makes each CAEP event go out
* [Signals received](signals-received.md): the console and the portal as receivers
* [The authentication libraries](authentication-libraries.md): `oidc-caep-risc-nodejs` and its demo
