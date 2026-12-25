// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/policy_authn.tsp
//
// Written by hand (#1390). THIS IS THE SOURCE of this object's table:
// `models/tools/generate.mjs` compiles it during the image build and `common/authn_policy.ts`
// reads the result. The comments are the ones that sat on these rows there.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

// A NAMED AUTHENTICATION POLICY'S TWO LISTS (#1148).
// ITS PRECEDENCE (#1237): the policy an application names and the
// policies a person's groups name compete, and the lowest wins.
@entry(#{
  id: "policy.authn",
  source: "policy_kinds:authn",
  container: "ou=authnPolicies",
  ownContainer: true,
  authored: true,
  // THE MECHANISMS the policy decides on, each with its built-in setting as a
  // first factor (`primary`) and as a second (`secondFactor`); `null` where it
  // can never take that role, so it has no setting at all. The policy's
  // stsAuthn<Id>Primary and stsAuthn<Id>SecondFactor rows are built from these
  // by common/authn_policy.ts, which says nothing else about them; the order is
  // the order a page draws them in.
  mechanisms: #[
    #{id: "password", label: "Password", primary: true, secondFactor: true},
    // TWO ROWS AND ONE KIND OF KEY (#1135). Until then `passkey` was a key
    // enrolled in the `primary` role and `securityKey` one in the `mfa` role.
    // A key has no role now: both rows are asked at each sign-in, of every key
    // a person holds (`webauthnPolicy.useAllowed()`), and a key may be enrolled
    // while either accepts one. The ids are stored attribute names and stay.
    #{id: "passkey", label: "Passkey (passwordless)", primary: true, secondFactor: null},
    #{id: "securityKey", label: "Passkey (second factor)", primary: null, secondFactor: true},
    #{id: "totp", label: "Authenticator app (TOTP)", primary: null, secondFactor: true},
    // #1955 P4: a counter-based token (RFC 4226), a YubiKey's OTP slot or a
    // vendor's pre-provisioned token. OFF BY DEFAULT, an alternative second
    // factor an operator turns on. `optional`: a save that omits it keeps
    // the profile's current value, so an API client written before it is
    // not refused (backwards compatibility).
    #{id: "hotp", label: "One-time code token (HOTP)", primary: null, secondFactor: false, optional: true},
    // #1955 P5: Yubico's published modhex OTP. Off by default, as `hotp` is.
    // `optional`, the same omit-save.
    #{id: "yubico-otp", label: "YubiKey OTP", primary: null, secondFactor: false, optional: true},
    #{id: "recoveryCode", label: "Recovery code", primary: null, secondFactor: true},
    #{id: "emailCode", label: "Emailed six-digit code", primary: false, secondFactor: false, email: true},
    #{id: "emailLink", label: "Emailed sign-in link", primary: false, secondFactor: false, email: true},
    #{id: "certificate", label: "TLS client certificate", primary: true, secondFactor: null},
    // #2031: a smart card (PIV/CAC) certificate, told apart from other TLS
    // client certificates by evidence the service holds (an attested PIV
    // key, a PIV slot profile, an outside card's UUID, a profile marked
    // `smartCard`). `follows`: while the policy stores no value, it is
    // whatever `certificatePrimary` is, so a policy written before it keeps
    // its meaning. `optional`, as `hotp` is.
    #{id: "smartCard", label: "Smart card (PIV/CAC) certificate", primary: true, secondFactor: null, optional: true, follows: "certificatePrimary"},
    // #2031: the PIV card authentication key (slot 9e), which needs no PIN.
    // A card-auth certificate is a smart card too, so it needs this row AND
    // `smartCard`. While unset it follows the piv.cardAuthSignIn setting.
    #{id: "smartCardCardAuth", label: "PIV card authentication key (no PIN)", primary: false, secondFactor: null, optional: true, follows: "setting:piv.cardAuthSignIn"},
    #{id: "kerberos", label: "Kerberos (SPNEGO)", primary: true, secondFactor: null},
    // #2031: a SPNEGO sign-in whose ticket carries this realm's
    // pkinit-smartcard indicator. While unset it follows `kerberosPrimary`.
    #{id: "pkinitSmartCard", label: "Kerberos PKINIT with a smart card", primary: true, secondFactor: null, optional: true, follows: "kerberosPrimary"},
    #{id: "wallet", label: "Wallet presentation", primary: true, secondFactor: true},
    #{id: "federation", label: "Federation partner", primary: true, secondFactor: null}
  ],
  objectClasses: #[
    #{
      name: "stsAuthnPolicy",
      what: "This service's class for an authentication policy: which mechanisms are accepted as a first and as a second factor, and when a second factor is required. The entry is named by the PROFILE (`cn=default`)."
    }
  ]
})
model PolicyAuthn {
  @attr(#{
    kind: "single",
    what: "`if-held`: a person is asked for a second factor when they hold one (or their entry says stsMfaRequired). `always`: everybody in this realm is, and somebody who holds none is sent to enrol one at their next sign-in. This replaced authn.mfaRequired. There is no \"never\": a held factor is always asked for.",
    field: #{key: "requireSecondFactor", type: "enum", values: #["if-held", "always"], dflt: "if-held", label: "Second factor required"}
  })
  stsAuthnRequireSecondFactor?: string;
  // #246 (rcbj, 2026-09-26): whether the people who can change everything
  // must use a second factor "will vary by organization", so it is this
  // policy's to say, in the default realm and inherited. `offer` is the
  // default FOR NOW, at rcbj's word: an administrator with no second factor
  // is shown the set-up step with an Ignore button, every sign-in.
  @attr(#{
    kind: "single",
    what: "For anybody holding a console role (Admin Read, Admin Write or Security Administrator) who holds no second factor. `offer`: they are shown the step that sets one up, with an Ignore button, at every sign-in. `always`: they must set one up before they are signed in — except the default realm's built-in administrator (admin.bootstrapUsername), who is only ever offered one, so a service is never left with nobody who can sign in. `if-held`: as everybody else, by the field above. WEAKER THAN `always`: an administrator on a password alone is an administrator anyone with the password is.",
    field: #{key: "requireSecondFactorForAdministrators", type: "enum", values: #["if-held", "offer", "always"], dflt: "offer", label: "Second factor for administrators"}
  })
  stsAuthnRequireSecondFactorForAdministrators?: string;
  // #2031, design X4's `attested-hardware` as realm policy. Not a mechanism
  // row: nothing is presented AS attested hardware, it is a property of the
  // passkey, key, certificate or smart card that answered. `optional`, so a
  // save that omits it keeps the profile's value.
  @attr(#{
    kind: "single",
    what: "`no`: no requirement beyond the mechanism rows. `always`: a session starts only where the credential that completed the sign-in (a passkey, a security key, a certificate or a smart card) is on an active hardware token whose attestation the register recorded, the same test an application's `attested-hardware` mechanism makes. A password, an authenticator app, an emailed code, a wallet, a federation partner or a Kerberos ticket alone is refused. The default realm's built-in administrator (admin.bootstrapUsername) is exempt, so a service is never left with nobody who can sign in.",
    field: #{key: "requireAttestedHardware", type: "enum", values: #["no", "always"], dflt: "no", label: "Attested hardware token required", optional: true}
  })
  stsAuthnRequireAttestedHardware?: string;
  @attr(#{
    kind: "single",
    what: "A password on the sign-in screen. As a SECOND factor it is the password asked for after a wallet or other passwordless first factor."
  })
  stsAuthnPasswordPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A password on the sign-in screen. As a SECOND factor it is the password asked for after a wallet or other passwordless first factor."
  })
  stsAuthnPasswordSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "Any passkey (WebAuthn credential) the person holds, signing them in with no password. A passkey has no role: this row says, at each sign-in, whether any of them may be a first factor in this realm, unless the first factors of the authentication policy an application names (appAuthnPolicy) say otherwise."
  })
  stsAuthnPasskeyPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "Any passkey (WebAuthn credential) the person holds, asked for after a first factor. A passkey has no role: this row says, at each sign-in, whether any of them may be a second factor in this realm, unless the second factors of the authentication policy an application names (appAuthnPolicy) say otherwise."
  })
  stsAuthnSecurityKeySecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "An RFC 6238 one-time code. Never a first factor: this service holds the same shared secret the app does. Off here, nobody may ENROL one; a person who already holds one is still asked for it, because an off switch that downgraded every enrolled account to a password alone would do something other than it says (this row replaced totp.enabled, and keeps its contract)."
  })
  stsAuthnTotpSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "An RFC 4226 one-time code from a counter-based token (#1955): a YubiKey's OTP slot, or a vendor's token an administrator imported from a PSKC seed file. Never a first factor. OFF BY DEFAULT, and it must be turned on for this realm before anybody can enrol, claim or be assigned an HOTP token, so no HOTP token is used at sign-in until it is. Off here, nobody may ENROL or claim one; a person who already holds one is still asked for it, as an authenticator app's holder is."
  })
  stsAuthnHotpSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A YubiKey OTP (Yubico's published modhex one-time password, #1955). Never a first factor: this service holds the AES key. OFF BY DEFAULT, and it must be turned on for this realm (with yubiotp.offered) before anybody can enrol, claim or be assigned a YubiKey OTP, so none is used at sign-in until it is. Off here, nobody may ENROL, assign or claim one, even when yubiotp.offered is on; a person who already holds one is still asked for it."
  })
  stsAuthnYubicoOtpSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A single-use code from a set the person generated. Off here, no new set may be generated; a set already held still works (this row replaced backupCodes.enabled, and keeps its contract)."
  })
  stsAuthnRecoveryCodeSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A six-digit code mailed to the person's VERIFIED address. NIST SP 800-63B-4 section 3.1.3.1: \"Email SHALL NOT be used for out-of-band authentication\", because a mailbox may be reached with a password alone, and mail may be read in transit or rerouted. Off by default for that reason; turn it on only where that is an accepted risk."
  })
  stsAuthnEmailCodePrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A six-digit code mailed to the person's VERIFIED address. NIST SP 800-63B-4 section 3.1.3.1: \"Email SHALL NOT be used for out-of-band authentication\", because a mailbox may be reached with a password alone, and mail may be read in transit or rerouted. Off by default for that reason; turn it on only where that is an accepted risk."
  })
  stsAuthnEmailCodeSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A single-use link mailed to the person's VERIFIED address, which completes the sign-in only in the browser that started it. NIST SP 800-63B-4 section 3.1.3.1: \"Email SHALL NOT be used for out-of-band authentication\", because a mailbox may be reached with a password alone, and mail may be read in transit or rerouted. Off by default for that reason; turn it on only where that is an accepted risk."
  })
  stsAuthnEmailLinkPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A single-use link mailed to the person's VERIFIED address, which completes the sign-in only in the browser that started it. NIST SP 800-63B-4 section 3.1.3.1: \"Email SHALL NOT be used for out-of-band authentication\", because a mailbox may be reached with a password alone, and mail may be read in transit or rerouted. Off by default for that reason; turn it on only where that is an accepted risk."
  })
  stsAuthnEmailLinkSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A verified TLS client certificate that is not a smart card: GET /tls/sign-in, or Continue with your certificate on the sign-in screen. A smart card certificate is the smart card row's, which follows this one while unset (#2031)."
  })
  stsAuthnCertificatePrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A smart card (PIV/CAC) certificate, at GET /tls/sign-in or Continue with your certificate: an attested PIV key, a certificate enrolled here under a PIV slot profile, an outside card mapped by its card UUID (piv.externalIssuers, stsPivCardUuid), or one under a certSignIn.profiles profile marked smartCard. ABSENT, it follows stsAuthnCertificatePrimary, so a policy written before it keeps its meaning (#2031)."
  })
  stsAuthnSmartCardPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A PIV card authentication (slot 9e) certificate, whose key works without a PIN. It is a smart card too, so the smart card row must also be on. ABSENT, it follows the piv.cardAuthSignIn setting (#2031)."
  })
  stsAuthnSmartCardCardAuthPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "GET /authn/spnego with a Kerberos ticket, other than PKINIT with a smart card, which is its own row and follows this one while unset (#2031)."
  })
  stsAuthnKerberosPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "GET /authn/spnego with a Kerberos ticket that carries this realm's pkinit-smartcard indicator: the KDC issued it on PKINIT from a smart card. ABSENT, it follows stsAuthnKerberosPrimary (#2031)."
  })
  stsAuthnPkinitSmartCardPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "/authn/wallet with a credential this realm issued, or a SIOPv2 self-issued ID Token from an enrolled key. As a SECOND factor, the wallet presented after a password."
  })
  stsAuthnWalletPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "/authn/wallet with a credential this realm issued, or a SIOPv2 self-issued ID Token from an enrolled key. As a SECOND factor, the wallet presented after a password."
  })
  stsAuthnWalletSecondFactor?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "A sign-in asserted by a configured federation partner."
  })
  stsAuthnFederationPrimary?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "From the moment it is sent. At most ten minutes, NIST SP 800-63B-4 section 3.1.3.2's bound for an out-of-band secret.",
    field: #{key: "emailCodeTtlS", type: "int", dflt: 300, min: 60, max: 600, unit: "seconds", email: true, label: "How long an emailed code or link is valid"}
  })
  stsAuthnEmailCodeTtlS?: int32;
  @attr(#{
    kind: "single",
    what: "How many wrong codes one sign-in step accepts before it is ended and the person starts again. The per-person and per-network rate limits apply as well.",
    field: #{key: "emailCodeAttempts", type: "int", dflt: 5, min: 1, max: 10, unit: "attempts", email: true, label: "Wrong codes before the sign-in step ends"}
  })
  stsAuthnEmailCodeAttempts?: int32;
  @attr(#{
    kind: "single",
    what: "A new code or link replaces the last one, which stops working. At most three are sent for one sign-in step.",
    field: #{key: "emailResendS", type: "int", dflt: 60, min: 15, max: 600, unit: "seconds", email: true, label: "Shortest wait before another code or link is sent"}
  })
  stsAuthnEmailResendS?: int32;
  @attr(#{
    kind: "single",
    what: "NIST SP 800-63B-4 section 3.2.2 asks for no more than 100. The person, and their administrators, are told, and the person turns it on again from the portal.",
    field: #{key: "emailFailureLimit", type: "int", dflt: 100, min: 5, max: 100, unit: "failures", email: true, label: "Consecutive failures before a person's email factor is turned off"}
  })
  stsAuthnEmailFailureLimit?: int32;
  // A REMEMBERED BROWSER MAY STAND IN FOR THE SECOND FACTOR (#265, rcbj):
  // off by default, for a period an administrator sets per realm (30 days by
  // default), and never at the admin console or the user portal. It is a
  // policy of the REALM because it is a statement about which evidence the
  // realm accepts — the rest of this table's question.
  @attr(#{
    kind: "single",
    what: "OFF BY DEFAULT. On, a person signing in on a browser they chose to remember is not asked for their second factor again within the period below of last giving it on that browser. NEVER at the admin console, the user portal or the protocol debugger; never for an administrator; never while the sign-in's risk is medium or higher; and the sign-in is then ONE factor to every relying party — amr [\"pwd\"] and acr \"1\", as a password alone — so an application asking for \"mfa\" is refused it. The browser is recognised by a bearer cookie: whoever copies the cookie skips the second factor too, until the copy is caught.",
    field: #{key: "rememberedBrowserSkipsSecondFactor", type: "bool", dflt: false, label: "A remembered browser may skip the second factor"}
  })
  stsAuthnRememberedBrowserSkipsSecondFactor?: boolean;
  @attr(#{
    kind: "single",
    what: "Counted from the last time the person gave their second factor on that browser. After it they are asked again, and giving it starts the period again.",
    field: #{key: "rememberedBrowserDays", type: "int", dflt: 30, min: 1, max: 400, unit: "days", label: "How long a remembered browser skips the second factor"}
  })
  stsAuthnRememberedBrowserDays?: int32;
  @attr(#{
    what: "What the profile is for, for the next person."
  })
  description?: (string)[];
  @attr(#{
    kind: "multi",
    what: "On a NAMED authentication policy (#1148, #1237): a first-factor mechanism a sign-in it applies to allows — where the application (appAuthnPolicy) or one of the person's groups (stsAuthnPolicy) names it and its precedence is the lowest named — password, password-mfa, webauthn, attested-hardware (a passkey or certificate on a hardware token proven by attestation, #1955), spnego, wallet or federation, one value each. None allows every one the realm allows."
  })
  stsAuthnPolicyMechanism?: (string)[];
  @attr(#{
    kind: "multi",
    what: "On a NAMED authentication policy (#1148, #1237): a second factor a sign-in it applies to allows — where the application (appAuthnPolicy) or one of the person's groups (stsAuthnPolicy) names it and its precedence is the lowest named — password, securityKey, totp, hotp, yubico-otp, recoveryCode, emailCode, emailLink or wallet, one value each. None leaves the realm's authentication policy as it is."
  })
  stsAuthnPolicySecondFactor?: (string)[];
  @attr(#{
    kind: "single",
    what: "On a NAMED authentication policy (#1237): which one applies where several are named for one sign-in — by the application (appAuthnPolicy) and by the person's groups (stsAuthnPolicy) — the lowest, from 1 to 1000, ties by name. 100 when absent."
  })
  stsAuthnPolicyPrecedence?: DirectoryInteger;
}

@entry(#{
  id: "policy.authn",
  source: "policy_kinds:authn",
  onPerson: true
})
model PolicyAuthnOnPerson {
  @attr(#{kind: "single", what: "Which emailed second factor this person opted in to: `code` or `link`. Absent: none. Set on /portal/mfa, cleared on /admin/mfa and after too many consecutive failures."})
  stsMailFactor?: string;
  @attr(#{kind: "single", what: "Consecutive failed emailed codes or links, reset by a success. Maintained by this service."})
  stsMailFactorFailures?: DirectoryInteger;
}
