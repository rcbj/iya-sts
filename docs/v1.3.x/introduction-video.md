---
title: "Introducing Iya-STS, in five minutes"
---

# Introducing Iya-STS, in five minutes

A narrated introduction to Iya-STS and its main use cases: signing people in
to web applications, with passkeys and YubiKeys, and what else the service
does around that sign-in.

What the video shows:

* **What Iya-STS is:** one service that speaks every sign-in protocol family,
  over one directory of people and applications, with
  [trust realms](trust-realms.md) that keep organizations apart;
* **Web applications:** one registered on the admin console, then a person
  signed in to it with OpenID Connect and with SAML 2.0, and the
  [authentication libraries](authentication-libraries.md) for applications
  you write;
* **Passkeys and YubiKeys:** Alice registers a YubiKey when she activates her
  account, then signs in with it alone, with no password; and the passkey
  policy that decides which keys an application accepts;
* **The other use cases,** briefly: federation, provisioning, risk scoring,
  Shared Signals, delegation, verifiable credentials and post-quantum
  cryptography;
* **What is in progress:** identity for AI agents, in development for 1.3.0
  and not part of the 1.2.0 release.

* TOC
{:toc}

## The video

* **Video:** [introducing-iya-sts.mp4](videos/introducing-iya-sts.mp4) (4 min 44 s)

  <video controls preload="metadata" width="100%" src="videos/introducing-iya-sts.mp4"></video>

## Using a YubiKey with Iya-STS

| Credential on the YubiKey | What it does here | Set it up |
|---|---|---|
| FIDO2 / WebAuthn passkey | Signs a person in, alone or as a second factor | [Passkeys and WebAuthn](passkeys.md) |
| Smart card (PIV) | Certificate sign-in over TLS, and Kerberos PKINIT | [Smart-card guide](smart-cards-guide.md) |
| YubiKey OTP | A second factor, validated by Iya-STS with a key programmed for it. Off by default | [YubiKey OTP](yubiotp.md) |
| OATH TOTP | A second factor, with an authenticator app such as Yubico Authenticator | [Authentication](authentication.md#totp-mfa) |
| OATH HOTP | A second factor, typed by the YubiKey's OTP slot | [One-time code tokens](one-time-code-tokens.md) |
| OpenPGP | A registered key, for the encrypted mail Iya-STS sends. It does not sign anybody in | [OpenPGP keys and encrypted mail](openpgp.md) |

[Hardware tokens](hardware-tokens.md) is the register of who holds which key,
and how a lost one is reported.
[Phishing-resistant sign-in](phishing-resistance.md) says how an application
requires a passkey or a smart card.

## The shots

| # | Footage from | On screen | Narration |
|---|---|---|---|
| 1 | Title card | Iya-STS: one identity service, in five minutes | This is Iya-STS, an identity service for people, applications and services. In five minutes: what it is, how it signs people in to web applications, with passkeys and YubiKeys, and what else it does. |
| 2 | Card | One service, every protocol family, over one directory | It is an OpenID provider, a SAML identity provider, a directory, a certificate authority and a policy engine, in one container, or a cluster of them. Every protocol works from the same two records: a person, and an application. Version one is OpenID Certified, as a provider, in all seven conformance profiles. |
| 3 | [Federation](federation-videos.md) | Trust realms: separate people, keys and settings in one service | Everything is run from the admin console, or its management API. Each trust realm has its own people, applications, signing keys and policies, so one service can hold several organizations, or test and production, apart. |
| 4 | [Sign-in flows](oidc-saml-flow-demos.md) | Web applications: register one with OpenID Connect | Start with a web application. Register it: a name, its protocol, where to send people back, and the scopes it may ask for. |
| 5 | [Sign-in flows](oidc-saml-flow-demos.md) | OpenID Connect: the authorization code flow, with PKCE | The application sends Alice to Iya-STS. She signs in, and comes back with a code, which the application exchanges for its tokens. |
| 6 | [Sign-in flows](oidc-saml-flow-demos.md) | A second factor: a passkey, or a one-time code | In product mode, by default, a password is never enough on its own. The second factor can be a passkey, or a one-time code: from an authenticator app, Yubico Authenticator included, or from a token. |
| 7 | [Sign-in flows](oidc-saml-flow-demos.md) | SAML 2.0: the same person, the same sign-in, a signed assertion | An application that speaks SAML gets the same sign-in, and a signed assertion. WS-Federation and Kerberos applications are covered too, so older systems and new ones share one sign-in. |
| 8 | [Authentication libraries](authentication-libraries-video.md) | Authentication libraries: seven server languages, browsers, macOS and Android | And for applications you write, there are open source authentication libraries: seven server languages, browser clients, macOS and Android. Alice signs in here with just one of them. |
| 9 | Passkey recordings | Passkeys: Alice chooses a security key when she activates her account | Now, how Alice proves who she is. When she activates her account, she can choose a passkey: on her phone or laptop, or on a security key, like a YubiKey. |
| 10 | Passkey recordings | Registering a YubiKey: its PIN, then a touch | She enters her YubiKey's PIN, and touches it. The private key is made on the YubiKey, and never leaves it. |
| 11 | Passkey recordings | Signing in: the YubiKey alone, with no password | To sign in: the YubiKey, its PIN, and a touch. No password. And because the passkey only answers to this site, a phishing page gets nothing it can use. |
| 12 | Passkey recordings | Passkey policy: per realm, per group or per application | The administrator decides what each application needs: which passkeys are accepted, whether they may be synced, a minimum PIN length, and which authenticator models are approved, checked by attestation. And an application can insist on a phishing-resistant sign-in, with the key held in hardware. |
| 13 | Card | One YubiKey, several credentials, one register | And a YubiKey is more than a passkey. Iya-STS enrolls PIV smart card certificates, checked with Yubico's attestation. It validates YubiKey OTP itself, and accepts one-time codes. It registers OpenPGP keys, for encrypted mail. And a register of hardware tokens shows who holds each key, and what is on it. If a key is lost, one report retires every credential on it. |
| 14 | [Federation](federation-videos.md) | Federation: partners sign their own people in | Beyond sign in. Federation: a partner signs its own people in, and Iya-STS turns that into a sign-in for your application. |
| 15 | [SCIM](scim-video.md) | SCIM: people and groups provisioned from one system to the next | Provisioning: people and groups arrive from the systems that manage them, and are pushed onward, with SCIM. A change made in one place reaches the next. |
| 16 | [Risk scoring](risk-scoring-video.md) | Risk scoring: the right password, refused at high risk | Risk: every sign-in can be scored. Here somebody has Alice's real password, and is refused anyway: the network, the computer and the failed guesses before it do not look like her. |
| 17 | [CAEP and RISC](caep-risc-video.md) | Shared Signals: a session ended at Iya-STS ends in the application | Shared Signals: when an administrator ends her session, the application hears about it within seconds, and signs her out too. |
| 18 | [Delegation](delegation-videos.md) | Delegation: every service acting for a person is named in the token | Delegation: when one service calls another for a person, the token names the person and every service in the chain, and each exchange is on record. |
| 19 | [Verifiable credentials](verifiable-credential-videos.md) | Verifiable credentials: issued to a wallet, and presented back | Digital credentials: Iya-STS issues them to a person's wallet, and checks them when they are presented. |
| 20 | [Post-quantum overview](pqc-hybrid-overview-video.md) | Post-quantum cryptography, surface by surface | And post-quantum cryptography is built in, for signatures, key exchange and passkeys, with a setting for each surface. Realms can move at their own pace, because classical algorithms still work beside it. |
| 21 | Card | In progress for Iya-STS 1.3.0: identity for AI agents | One look ahead. Version one point three, now in development, gives AI agents identities of their own: a responsible owner, limited delegation from a person, and human approval for sensitive actions. |
| 22 | Closing card | One identity service for web applications, people and their YubiKeys | That is Iya-STS: one identity service, for your web applications, your people, and their YubiKeys. The documentation has the setup steps for everything shown here. |

## How it was made

It is cut from the recordings of the other videos, with new narration. The
tools are on
[How the videos are made](how-the-videos-are-made.md#introduction-video).

## Related

* [Getting started](getting-started.md)
* [Authentication pathways](authentication-pathways.md): every way a person can sign in
* [Certifications](certifications.md)
