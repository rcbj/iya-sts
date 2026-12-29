---
title: Requirements for passkeys and smart cards
---

# Requirements for passkeys and smart cards

What has to be in place before people can sign in with a **passkey**
(FIDO2/WebAuthn, on a security key or on the device itself) or with a **PIV
smart card** (a certificate on a YubiKey or another card). It covers the
service, the browser, the operating system and the key or card.

* TOC
{:toc}

## Summary

| | Passkeys | PIV smart cards |
|---|---|---|
| **What the browser uses** | WebAuthn | TLS client-certificate authentication |
| **Address of the service** | HTTPS, a DNS name (not an IP address), and a certificate the browser trusts | HTTPS, and a certificate the browser trusts |
| **Between the browser and the service** | Any proxy or CDN that keeps the host name | A TLS connection that reaches the service, or a proxy set up to pass the certificate on |
| **Software on the computer** | Usually none | None on macOS. Windows and Linux may need a driver or module; see [below](#operating-systems-and-browsers-for-piv) |
| **The authenticator** | A FIDO2 security key with a PIN or fingerprint set, or a device with a screen lock | A PIV card or a YubiKey with the PIV application, holding a certificate the service accepts |
| **On by default** | Yes | Certificate sign-in is. Issuing PIV certificates is not |

## The service

These apply to both.

* **A running iya-sts**, as a container ([Getting started](getting-started.md)).
  Development mode can keep everything in memory. A deployment in product
  mode needs a persistent store and a source for its key-encryption key
  ([Persistence](persistence.md), [Security in product mode](product-security.md)).
* **HTTPS, with a certificate that every browser trusts.** Where the service
  uses its own certificate authority, install its Root on each computer first
  ([Trust the server certificate in your browser](getting-started.md#trust-the-server-certificate-in-your-browser)).
  Clicking through a certificate warning is not enough: Chrome
  [refuses WebAuthn on a site with a certificate error](https://chromium.googlesource.com/chromium/src/+/719ceecd0a7d7f7930d8361dccda2aee4e805229).
* **TLS 1.2 or later** in the browser, or TLS 1.3 where the service requires it
  ([Configuring TLS](configure-tls.md)).
* **An account for each person** in the service's directory.

## The browser

Every page needs a current browser with JavaScript, cookies and session
storage allowed. [Browser requirements](browser-requirements.md) has the full
list. No browser version is checked.

* **For passkeys**, the browser must support WebAuthn. Current versions of
  Chrome, Edge, Firefox and Safari do.
* **For PIV**, the browser must be able to use a certificate from a smart card
  for TLS client authentication. This depends on the operating system as much
  as on the browser; see [below](#operating-systems-and-browsers-for-piv).

## Passkeys

### Requirements for the service's address

* **Use a DNS name.** WebAuthn does not allow an IP address as the domain a
  passkey belongs to. `localhost` works for testing.
* **Choose the name before people register.** A passkey works only for the
  domain it was made for (its *RP ID*), which is the service's host name by
  default. To use several host names, set `webauthn.rpId` and
  `webauthn.allowedOrigins` first
  ([Several host names](passkeys.md#several-host-names)).

### Security keys

* **FIDO2 is required** to sign in with no password or no username. The
  YubiKey 5 Series and the Security Key Series support it. A key that supports
  only U2F, such as the YubiKey 4 Series, does not meet the default
  requirement below.
* **Set a PIN or a fingerprint.** The service asks for user verification by
  default (`webauthn.userVerification` is `required`). A YubiKey has
  [no FIDO2 PIN from the factory](https://support.yubico.com/s/article/Understanding-YubiKey-PINs).
  Some browsers offer to set one at registration. Otherwise use Yubico
  Authenticator or `ykman fido access change-pin`.
* **Leave room on the key** for sign-in with no username, which stores a
  credential on the key. A YubiKey 5 holds
  [25 on firmware before 5.7, and 100 from 5.7](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-overview.html).

### Operating systems for security keys

| System | What to know |
|---|---|
| **Windows 10 and 11** | Windows provides the security key prompt for every browser. No extra software is needed. If a registration fails in some browsers on Windows, clear `ES384` in `webauthn.algorithms` ([Settings](passkeys.md#settings)) |
| **macOS** | No extra software is needed |
| **Linux** | The browser talks to the key itself, so the person needs permission to use the device. systemd 244 and later [normally arranges this](https://developers.yubico.com/yubikey-manager/Device_Permissions.html); an older system needs udev rules |
| **iOS and iPadOS** | Safari supports security keys over NFC and over the device's connector |
| **Android** | Prefer USB. Support for a key's PIN over NFC depends on the version of Google Play services and has been incomplete, so test your own devices before you rely on NFC |

Yubico keeps a table of
[WebAuthn support by browser and system](https://developers.yubico.com/WebAuthn/WebAuthn_Browser_Support).

### Passkeys on a phone or computer

The device needs a screen lock (a PIN, a password, a fingerprint or a face).
A passkey kept by a phone or a password manager is usually synced to the
person's other devices. A realm can refuse those
([Device-bound passkeys only](passkeys.md#device-bound-passkeys-only-or-one-kind-of-authenticator)).

### Needed only for some features

| To do this | You also need |
|---|---|
| Accept only approved models of security key | The FIDO metadata, or the maker's root certificate ([Only approved authenticator models](passkeys.md#only-approved-authenticator-models)) |
| Record a security key by serial number, so that reporting it lost retires its passkeys | **Enterprise attestation**: keys provisioned by their maker for your domain or browsers that your organization manages, the domain in `webauthn.attestationEnterpriseRpIds`, and a trusted attestation ([Enterprise attestation](passkeys.md#enterprise-attestation)). In Chrome and Edge the browser policy is `SecurityKeyPermitAttestation` |
| Register post-quantum (ML-DSA) passkeys | A browser, operating system and authenticator that all support them ([Where ML-DSA passkeys are expected to work](passkeys.md#where-ml-dsa-passkeys-are-expected-to-work)). Others can use a classical passkey unless the realm forbids it |

## PIV smart cards

### Requirements for the connection

* **The card's certificate must reach the service.** It is presented in the
  TLS handshake, so a load balancer that passes TCP through works, and a proxy
  or CDN that ends TLS does not unless it is set up to pass the certificate on
  ([A TLS-terminating proxy](configure-tls.md#a-tls-terminating-proxy-in-front-of-certificate-sign-in),
  [Presenting a client certificate through a CDN](cdn.md#presenting-a-client-certificate)).
* **The listener must ask for a certificate.** The main port does by default.
  To ask only people who choose a smart card, use
  [a listener of its own for the card](configure-tls.md#a-listener-of-its-own-for-the-card-the-handoff).
  That port must also be open in your firewall.
* **The service must trust the card's issuer.** Certificates from this
  service's own authority are trusted by default. For cards from another
  authority, [add its certificates](configure-tls.md#trust-a-ca-for-client-certificates)
  and [say whose card is whose](smart-cards-guide.md#accept-outside-federal-piv-and-cac-cards).
* **Revocation must be reachable.** In product mode a certificate sign-in needs
  a verified revocation status, so the service must reach the CRL or OCSP
  addresses that an outside card names
  ([Require a verified revocation status](configure-tls.md#require-a-verified-revocation-status)).
* **A second factor, in product mode.** A card counts as one factor, so people
  also need a second one, such as a passkey or an authenticator app, unless
  `authn.allowOptionalSecondFactor` is on.

### The card

* **A YubiKey with the PIV application**, such as the YubiKey 5 Series, or
  another PIV card or CAC. Yubico's Security Key Series is FIDO only and cannot
  be used for PIV.
* **For attestation, a YubiKey with firmware 4.3 or later**, and a key
  [generated on the YubiKey](https://developers.yubico.com/PIV/Introduction/YubiKey_and_PIV.html),
  not imported. Attestation from other makers' cards is not read.
* **A certificate for signing in, in slot 9a** (PIV Authentication).
* **A changed PIN, PUK and management key.** A YubiKey's PIV PIN is `123456`
  and its PUK `12345678` until you
  [change them](https://developers.yubico.com/PIV/Introduction/Admin_access.html).
* **A reader**, for a card that is not a USB key.

### To issue PIV certificates from this service

1. An administrator adds the PIV profiles (`piv-auth` for signing in) to
   `est.allowedProfiles`. They are not in it by default.
2. Whoever enrolls the key has
   [`ykman`](https://docs.yubico.com/software/yubikey/tools/ykman/), Yubico's
   command-line tool, to generate the key, make the request and import the
   certificate. The service does not write to the card.
3. For Kerberos with MIT `kinit`, the key in slot 9a is RSA.

The steps are in
[Issue your own YubiKey PIV certificates with attestation](smart-cards-guide.md#issue-your-own-yubikey-piv-certificates-with-attestation).

### Operating systems and browsers for PIV

| System | What is needed |
|---|---|
| **Windows** | Chrome and Edge use the Windows certificate store. Windows' own driver can use a card that already holds a certificate. Install the [YubiKey Smart Card Minidriver](https://docs.yubico.com/software/yubikey/tools/minidriver/md_features.html) for elliptic-curve keys, or to manage certificates and PINs from Windows |
| **macOS** | 10.15 or later has [PIV support built in](https://support.apple.com/guide/deployment/depd0b888248/web), which Safari uses. It expects certificates in slots [9a and 9d](https://support.apple.com/guide/deployment/supported-smart-card-functions-on-mac-depc47f60521/web) |
| **Linux** | `pcscd` running and [OpenSC](https://github.com/OpenSC/OpenSC/wiki) installed. Chrome and Chromium also need the OpenSC module added to the person's NSS database, as below. A snap package of Chromium needs [access to `pcscd`](https://documentation.ubuntu.com/desktop/en/latest/how-to/enable-smart-cards-in-snapped-browsers) |
| **Firefox, on any system** | Load the OpenSC module under **Settings → Privacy & Security → Security Devices**. On Windows and macOS, Firefox can use the system's certificates instead, with [`security.osclientcerts.autoload`](https://blog.mozilla.org/security/2020/04/14/expanding-client-certificates-in-firefox-75/) set to `true` |
| **iOS and iPadOS** | 16 or later, a YubiKey 5 Series key, and [Yubico Authenticator](https://docs.yubico.com/software/yubikey/tools/authenticator/auth-guide/smartc-Introduction.html) with its smart card extension turned on. Safari then offers the certificate |
| **Android** | Not covered here. Use a passkey |

To add the module for Chrome or Chromium on Linux, close the browser and run
this with the path your distribution uses:

```bash
modutil -dbdir sql:$HOME/.pki/nssdb -add OpenSC \
  -libfile /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
```

## Check that it works

* **A passkey:** sign in to the portal, open **Passkeys** (`/portal/keys`) and
  register one. Sign out, then sign in with it.
* **A smart card:** insert the card, close and reopen the browser, and open
  `/tls/sign-in` on the service. The browser asks for the certificate and the
  PIN. The answer says whether a certificate was `presented` and `verified`.
  In product mode a person who still owes a second factor gets no session
  there and signs in on the sign-in screen.

If the browser never asks for a certificate, it cannot see the card (check
the operating system row above), or something in front of the service ended
the TLS connection.

## What has been tested

The service's own tests cover passkeys with a software authenticator, and PIV
with `yubico-piv-tool`, OpenSC, `curl` and MIT `kinit`
([Tested with real clients](hardware-tokens.md#tested-with-real-clients)).
Registration and sign-in with a physical YubiKey in Chrome are shown in the
[passkey videos](pqc-passkey-demos.md). The operating system and browser notes
on this page come from their makers' documentation, checked in December 2026,
and not from tests of every combination. Try your own before a rollout.

## Related

* [Browser requirements](browser-requirements.md)
* [Passkeys and WebAuthn](passkeys.md)
* [Smart cards](smart-cards.md) and the [smart-card guide](smart-cards-guide.md)
* [Hardware tokens](hardware-tokens.md)
